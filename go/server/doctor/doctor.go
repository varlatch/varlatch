// SPDX-License-Identifier: AGPL-3.0-or-later

// Package doctor is a Go installation's health report (ADR-0059 Decision
// 8; internal docs/design/go-step6.md, decision 8 and slice 6.5): what
// `varlatchd admin doctor` reports and `varlatch doctor` fronts.
//
// Doctor reads, never writes. The host's part is read here, by the
// process the operator runs: the configuration, the data directory's and
// the key files' modes (stat only: a key file is never opened), free
// space, the clock, the backups' status files, and a short fsync probe
// whose file has no name (it never appears in the data directory). The
// server's part (readiness, the WAL and its checkpoints, the public
// certificate, the tailnet pin, custody attestations) is what the running
// varlatchd says through its control socket (Live); without a running
// varlatchd it is unknown, and nothing opens the database or takes its
// lock.
//
// Each check is pass, fail or unknown, mandatory or advisory, with what
// was seen and, when it does not pass, what to do. A mandatory failure is
// exit status 1; unknown never fails.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/diskprobe"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/maintenance"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/tailnet/closed"
	"github.com/varlatch/varlatch/go/server/watcher"
)

// Status of a check.
const (
	Pass    = "pass"
	Fail    = "fail"
	Unknown = "unknown"
)

// Class of a check: a mandatory failure fails doctor (exit 1).
const (
	Mandatory = "mandatory"
	Advisory  = "advisory"
)

// Check is one result, as the TypeScript doctor's (apps/cli/src/doctor.ts).
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Class  string `json:"class"`
	Detail string `json:"detail,omitempty"`
	Remedy string `json:"remedy,omitempty"`
}

// Facts describe the installation.
type Facts struct {
	ServerVersion  string    `json:"serverVersion"`
	SchemaVersion  int       `json:"schemaVersion"`
	DataDir        string    `json:"dataDir"`
	PublicURL      *string   `json:"publicUrl"`
	InstallationID *string   `json:"installationId"`
	Listeners      Listeners `json:"listeners"`
	// Replication is the running varlatchd's replication status (nil when off or older daemon).
	Replication *replication.Status `json:"replication,omitempty"`
}

// Listeners are the listeners the configuration opens.
type Listeners struct {
	Plain          string  `json:"plain"`
	HTTPS          *string `json:"https"`
	HTTPRedirect   *string `json:"httpRedirect"`
	TailnetPort    *int    `json:"tailnetPort"`
	TailnetBrowser *int    `json:"tailnetBrowserPort"`
}

// Report is doctor's answer. Via is "daemon" when the running varlatchd
// answered on its control socket, "offline" when none did, "unasked" when
// this user could not ask it (the data directory or its socket refused).
type Report struct {
	Via    string  `json:"via"`
	Facts  Facts   `json:"facts"`
	Checks []Check `json:"checks"`
}

// Failed reports whether a mandatory check failed.
func (r Report) Failed() bool {
	for _, c := range r.Checks {
		if c.Class == Mandatory && c.Status == Fail {
			return true
		}
	}
	return false
}

// Live is what only the running varlatchd knows, sent over its control
// socket (`varlatchd admin doctor --live`).
type Live struct {
	Schema         bool   `json:"schema"`
	KEK            bool   `json:"kek"`
	Installation   bool   `json:"installation"`
	InstallationID string `json:"installationId,omitempty"`
	// DatabaseCreatedAt is when the live database was made (schema_version;
	// a migration's import makes it then): the backups' check counts only
	// this database's archives (backup.Lifecycle).
	DatabaseCreatedAt string `json:"databaseCreatedAt,omitempty"`
	// Maintenance: a maintenance gate holds the installation.
	Maintenance bool `json:"maintenance"`
	// UpgradeHold is why an upgrade holds varlatchd (server/maintenance), ""
	// when none does.
	UpgradeHold string `json:"upgradeHold,omitempty"`
	// Storage is the engine's metrics (ADR-0059 Decision 2) and WALBound
	// its bound.
	Storage  storage.Metrics `json:"storage"`
	WALBound int64           `json:"walBound"`
	// Public is public HTTPS's report (publictls.Manager.Report); null
	// when it is off.
	Public json.RawMessage `json:"public,omitempty"`
	// Tailnet: whether the tailnet listener runs, and why its pin closes
	// tailnet access ("" when it is open).
	Tailnet       bool   `json:"tailnet"`
	TailnetClosed string `json:"tailnetClosed,omitempty"`
	// TailnetDetail says why the node's tags close access (TailnetClosed
	// tags-differ: both sets named), or why the node has not joined its
	// tailnet; TailnetWarnings what the last check
	// found that closes nothing (a self-hosted control server's DERP map
	// listing Tailscale's DERP servers).
	TailnetDetail   string   `json:"tailnetDetail,omitempty"`
	TailnetWarnings []string `json:"tailnetWarnings,omitempty"`
	// TailnetNeverJoined: the tailnet node has no identity yet (no control
	// server ever registered it).
	TailnetNeverJoined bool `json:"tailnetNeverJoined,omitempty"`
	// Custody is the attestations, CustodyError why they could not be read.
	Custody      *custody.Status `json:"custody,omitempty"`
	CustodyError string          `json:"custodyError,omitempty"`
	// BucketKeyReads is whether the backup destination's key may read
	// archives (backups.Service.KeyAccess), nil when not known or no
	// destination is configured; BucketKeyDetail what was asked and
	// answered.
	BucketKeyReads  *bool  `json:"bucketKeyReads,omitempty"`
	BucketKeyDetail string `json:"bucketKeyDetail,omitempty"`
	// Rotation is the running varlatchd's Root KEK rotation state and any
	// Organizations relabelled at start (ADR-0066 Decisions 1b and 1e);
	// RotationError says why it could not be read.
	Rotation      *RotationLive `json:"rotation,omitempty"`
	RotationError string        `json:"rotationError,omitempty"`
	// Hosted are the selected hosted backup destinations' summaries
	// (backups.Service.HostedSummaries: no credential, no URL), HostedError
	// why they could not be made.
	Hosted      []hosted.Summary `json:"hosted,omitempty"`
	HostedError string           `json:"hostedError,omitempty"`
	// BackupDestinationsFile and BackupDestination are the running
	// selection (a pair or unpair may have changed varlatchd.conf since);
	// BackupSelectionKnown says they were sent.
	BackupDestinationsFile string `json:"backupDestinationsFile,omitempty"`
	BackupDestination      string `json:"backupDestination,omitempty"`
	BackupSelectionKnown   bool   `json:"backupSelectionKnown,omitempty"`
	// Watcher is the running watcher's status (no credential), nil from a
	// varlatchd without one.
	Watcher *watcher.Status `json:"watcher,omitempty"`
	// Replication is the running varlatchd's replication status (nil when off or older daemon).
	Replication *replication.Status `json:"replication,omitempty"`
}

// RelabelledOrg is one Organization whose root_kek_version label was updated
// at start (ADR-0066 1e).
type RelabelledOrg struct {
	OrganizationID string `json:"organizationId"`
	FromVersion    int64  `json:"fromVersion"`
	ToVersion      int64  `json:"toVersion"`
}

// RotationLive is the running daemon's Root KEK rotation status for doctor.
type RotationLive struct {
	ActiveVersion   int64           `json:"activeVersion"`
	State           string          `json:"state"`
	InFlightVersion int64           `json:"inFlightVersion,omitempty"`
	InFlightState   string          `json:"inFlightState,omitempty"`
	ActiveFromNext  bool            `json:"activeFromNext,omitempty"`
	NextPresent     bool            `json:"nextPresent,omitempty"`
	NextWrong       bool            `json:"nextWrong,omitempty"`
	StrayNext       bool            `json:"strayNext,omitempty"`
	LeftoverNext    bool            `json:"leftoverNext,omitempty"`
	DropInPresent   bool            `json:"dropInPresent,omitempty"`
	LeftoverNew     bool            `json:"leftoverNew,omitempty"`
	NewFile         string          `json:"newFile,omitempty"`
	Relabelled      []RelabelledOrg `json:"relabelled,omitempty"`
}

// Thresholds.
const (
	// WALFactor: the WAL is past its bound above this many times the bound
	// (the checkpointer resets it at the bound; G9a judges a peak under
	// twice the bound).
	WALFactor = 2
	// SlowTruncate: a TRUNCATE checkpoint slower than this is reported
	// (ADR-0059 Decision 2 measured each under 50 ms on a VPS disk).
	SlowTruncate = time.Second
	// FreeMargin is the free space kept beyond a snapshot's.
	FreeMargin = 64 << 20
	// CustodyMaxAge is how old an attestation may be (the TypeScript
	// doctor's CUSTODY_MAX_AGE_DAYS).
	CustodyMaxAge = 180 * 24 * time.Hour
	// ProbeDuration is the fsync probe's length: diskprobe's default, 250
	// samples of each kind on a disk that keeps up.
	ProbeDuration = 5 * time.Second
)

// Inputs are what Run reads; the functions are the host's, and tests
// replace them.
type Inputs struct {
	Config     *config.Config
	ConfigPath string
	// Live is nil when no varlatchd answered; Unasked then says why this
	// user could not ask one ("" when none listens).
	Live    *Live
	Unasked string
	Now     func() time.Time
	// Probe measures the data directory's disk (diskprobe.Run, with an
	// unnamed file).
	Probe func(ctx context.Context, dir string) (diskprobe.Result, error)
	// Free is the space left on dir's filesystem for this process.
	Free func(dir string) (uint64, error)
	// Clock reports whether the system clock is synchronized (known false
	// when it cannot tell).
	Clock func() (synced, known bool)
	// Stat is os.Stat; Owner the file's owner (false when unknown).
	Stat func(path string) (fs.FileInfo, error)
	// HostedMeta asks a hosted backup service's GET /v1/meta (nil: the
	// network, hosted.go).
	HostedMeta func(ctx context.Context, endpoint string) error
	// Launcher reads the container launcher's version and whether the seed is
	// signed (only called when keyenv.InImage() is true).
	Launcher func(ctx context.Context) (LauncherInfo, error)
}

// LauncherInfo describes the container image's launcher (ADR-0076 Decision 11).
type LauncherInfo struct {
	Version string
	Signed  bool
}

func (in *Inputs) defaults() {
	if in.Now == nil {
		in.Now = time.Now
	}
	if in.Probe == nil {
		in.Probe = func(ctx context.Context, dir string) (diskprobe.Result, error) {
			return diskprobe.Run(ctx, diskprobe.Options{Dir: dir, Duration: ProbeDuration, Unnamed: true})
		}
	}
	if in.Free == nil {
		in.Free = freeSpace
	}
	if in.Clock == nil {
		in.Clock = clockSynced
	}
	if in.Stat == nil {
		in.Stat = os.Stat
	}
	if in.Launcher == nil {
		in.Launcher = readLauncherInfo
	}
}

// Run makes the report.
func Run(ctx context.Context, in Inputs) Report {
	in.defaults()
	cfg := in.Config
	r := Report{Via: "offline", Facts: facts(cfg, in.Live)}
	switch {
	case in.Live != nil:
		r.Via = "daemon"
	case in.Unasked != "":
		r.Via = "unasked"
	}
	add := func(c Check) {
		// Without the running varlatchd's answer: why, and what to do.
		if in.Live == nil && c.Detail == notRunning && in.Unasked != "" {
			c.Detail, c.Remedy = "varlatchd could not be asked ("+oneLine(in.Unasked)+"), so this is unknown", runAs
		}
		r.Checks = append(r.Checks, c)
	}
	add(readiness(in.Live))
	add(publicURL(cfg))
	add(dataDir(in))
	add(keyFiles(in))
	add(configFile(in))
	if c, problem := cloudSettings(cfg); problem {
		add(c)
	}
	add(diskFree(in))
	add(fsyncProbe(ctx, in))
	add(clock(in))
	add(wal(in.Live))
	add(checkpoints(in.Live))
	if cfg.PublicHTTPS != nil {
		add(certificate(cfg, in.Live))
	}
	if cfg.Tailnet != nil {
		add(tailnetPin(in.Live))
		add(tailnetControl(in))
		add(tailnetAuthKey(in))
	}
	if cfg.BackupDestinationsFile != "" {
		// A hosted named destination has its own checks in place of the
		// bucket key's, and an additional one has them beside (hosted.go).
		sel, err := selection(in)
		if err != nil || sel.S3 != nil {
			add(bucketKeyFile(in))
			add(bucketKeyRead(in))
		}
		if err == nil {
			for _, c := range hostedChecks(ctx, in, sel) {
				add(c)
			}
		}
	}
	if c, held := restoreHold(in); held {
		add(c)
	}
	add(backupsStatus(in))
	add(custodyCheck(in))
	add(watcherCheck(in))
	add(replicationCheck(in))
	add(replicationCredentialCheck(in))
	add(kekRotation(in))
	add(Check{ID: "realtime.browser", Title: "Live updates reach browsers", Status: Unknown, Class: Mandatory,
		Detail: "only a browser sees whether live updates reach it: open the dashboard and watch a change arrive"})
	var launcherSt *launcherchan.Status
	var launcherStErr error
	if keyenv.InImage() {
		launcherSt, launcherStErr = launcherchan.ReadStatusFile(in.Config.DataDir)
	}
	add(latestRelease(in, launcherSt))
	if keyenv.InImage() {
		add(launcherMode(in, launcherSt, launcherStErr))
		add(launcherVersion(ctx, in))
		add(launcherSandbox(in, launcherSt, launcherStErr))
		add(launcherRuntime(in, launcherSt, launcherStErr))
		add(launcherReleases(in, launcherSt, launcherStErr))
		add(launcherOperation(in, launcherSt, launcherStErr))
		add(launcherTrust(in, launcherSt, launcherStErr))
	}
	// What a CA, a network error or a file said may name a URL: never its
	// user name and password.
	for i := range r.Checks {
		r.Checks[i].Detail = maskUserinfo(r.Checks[i].Detail)
		r.Checks[i].Remedy = maskUserinfo(r.Checks[i].Remedy)
	}
	return r
}

// userinfo is a URL's user name and password: scheme://user[:password]@.
var userinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/?#@\s]*@`)

// maskUserinfo masks every URL's user name and password in s.
func maskUserinfo(s string) string { return userinfo.ReplaceAllString(s, "${1}[redacted]@") }

// releaseCheckMaxAge is how long a check that found no newer release is
// taken as current (the TypeScript line's RELEASE_CHECK_MAX_AGE_MS).
const releaseCheckMaxAge = 14 * 24 * time.Hour

// latestRelease is whether a newer release is known (ADR-0049), from what
// the host's `varlatch upgrade --check` recorded in the data directory; it
// contacts nobody. A known newer release fails it however old the check;
// "none newer" passes only while the check is recent.
func latestRelease(in Inputs, launcherSt *launcherchan.Status) Check {
	c := Check{ID: "release.latest", Title: "Newer release check", Status: Unknown, Class: Advisory,
		Remedy: "Run sudo varlatch upgrade --check, and schedule it (a systemd timer or cron)"}
	upgradeBy := "Upgrade with sudo varlatch upgrade"
	if keyenv.InImage() {
		if launcherSt != nil && launcherSt.Mode == "managed" {
			c.Remedy = "varlatchd checks for a newer release daily in managed mode; use Check now in the web app (Installation settings, Release) or run varlatch upgrade --check in the container to check now"
			upgradeBy = "Upgrade from the web app (Installation settings, Release) or with varlatch upgrade --remote"
		} else {
			c.Remedy = "Run varlatch upgrade --check in the container, and schedule it on the host"
			upgradeBy = "Deploy the new release's image, by its digest"
		}
	}
	rc, err := release.ReadReleaseCheck(in.Config.DataDir)
	switch {
	case errors.Is(err, fs.ErrPermission):
		c.Detail, c.Remedy = "the release check's record cannot be read as this user", runAs
		return c
	case err != nil:
		c.Detail = "the release check's record is unreadable"
		return c
	case rc == nil:
		c.Detail = "no release check is recorded"
		return c
	}
	failed := ""
	if rc.LastAttempt.Failed != nil {
		failed = "; the last check failed (" + *rc.LastAttempt.Failed + ") at " + rc.LastAttempt.CheckedAt
	}
	s := rc.LastSuccess
	if s == nil {
		c.Detail = "no successful release check is recorded" + failed
		return c
	}
	if order, ok := release.CompareVersions(s.Latest.Version, buildinfo.Version); !ok {
		c.Detail = "this varlatchd's version, " + buildinfo.Version + ", cannot be compared with " + s.Latest.Version
		return c
	} else if order > 0 {
		c.Status, c.Remedy = Fail, upgradeBy
		if !keyenv.InImage() && release.Prerelease(s.Latest.Version) && !release.Prerelease(buildinfo.Version) {
			// Found by `upgrade --check --prerelease`: a plain upgrade skips it.
			c.Remedy += " --prerelease"
		}
		c.Detail = s.Latest.Version + " is available, " + buildinfo.Version + " is running (checked " + s.CheckedAt + failed + ")"
		return c
	}
	checked, err := time.Parse(time.RFC3339, s.CheckedAt)
	if err != nil || in.Now().Sub(checked) > releaseCheckMaxAge {
		c.Detail = "the last successful release check is older than 14 days (" + s.CheckedAt + ")" + failed
		return c
	}
	c.Status, c.Remedy = Pass, ""
	c.Detail = "no release newer than " + buildinfo.Version + " as of " + s.CheckedAt + failed
	return c
}

const (
	launcherBinaryPath = "/opt/varlatch/launcher"
	launcherSeedDir    = "/opt/varlatch/seed"
	launcherRuntimeDir = "/var/lib/varlatch-runtime"
	launcherMinFree    = 70 << 20
)

func readLauncherInfo(ctx context.Context) (LauncherInfo, error) {
	if _, err := os.Lstat(launcherBinaryPath); err != nil {
		return LauncherInfo{}, err
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(lctx, launcherBinaryPath, "version").Output()
	if err != nil {
		return LauncherInfo{}, fmt.Errorf("running %s version: %w", launcherBinaryPath, err)
	}
	line := strings.TrimSpace(string(out))
	rest, ok := strings.CutPrefix(line, "launcher ")
	if !ok || rest == "" {
		return LauncherInfo{}, fmt.Errorf("unexpected launcher version output %q", line)
	}
	version, _, _ := strings.Cut(rest, " ")
	unsigned := false
	if fi, err := os.Lstat(filepath.Join(launcherSeedDir, "UNSIGNED")); err == nil && fi.Mode().IsRegular() {
		unsigned = true
	} else if err == nil {
		return LauncherInfo{}, fmt.Errorf("%s/UNSIGNED is not a regular file", launcherSeedDir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return LauncherInfo{}, err
	} else {
		bfi, berr := os.Lstat(filepath.Join(launcherSeedDir, "SEED-SHA256SUMS.sigstore.json"))
		if berr != nil || !bfi.Mode().IsRegular() {
			return LauncherInfo{}, fmt.Errorf("missing seed signature bundle and no UNSIGNED marker in %s", launcherSeedDir)
		}
	}
	return LauncherInfo{Version: version, Signed: !unsigned}, nil
}

// launcherVersion reports the container launcher's version and whether the
// image's seed is signed (ADR-0076 Decision 11). Advisory so unsigned
// development and CI images do not fail doctor's exit status.
func launcherVersion(ctx context.Context, in Inputs) Check {
	c := Check{ID: "launcher.version", Title: "Container launcher", Status: Unknown, Class: Advisory}
	info, err := in.Launcher(ctx)
	if err != nil {
		c.Detail = "the container launcher could not be queried (" + oneLine(err.Error()) + ")"
		return c
	}
	if info.Version == "" {
		c.Detail = "the container launcher reported no version"
		return c
	}
	if !info.Signed {
		c.Status = Fail
		c.Detail = fmt.Sprintf("launcher %s (seed unsigned; development image)", info.Version)
		c.Remedy = "Deploy a signed release image"
		return c
	}
	c.Status = Pass
	c.Detail = fmt.Sprintf("launcher %s (seed signed)", info.Version)
	return c
}

func launcherStatusMissing(c Check, dataDir string, st *launcherchan.Status, stErr error) (Check, bool) {
	if stErr != nil {
		c.Detail = fmt.Sprintf("%s could not be read (%s)", launcherchan.StatusFile, oneLine(stErr.Error()))
		return c, true
	}
	if st == nil {
		c.Detail = fmt.Sprintf("%s is not present in %s", launcherchan.StatusFile, dataDir)
		return c, true
	}
	return c, false
}

// launcherMode reports the container launcher's mode (managed or pinned),
// any startup refusal, and any advisory warnings (ADR-0076 Decision 11).
func launcherMode(in Inputs, st *launcherchan.Status, stErr error) Check {
	c := Check{ID: "launcher.mode", Title: "Container launcher mode", Status: Unknown, Class: Advisory}
	if c, missing := launcherStatusMissing(c, in.Config.DataDir, st, stErr); missing {
		return c
	}
	if st.Mode == "" {
		c.Detail = "the container launcher reported no mode"
		return c
	}
	if st.Refusal != nil {
		c.Status = Fail
		reason := oneLine(st.Refusal.Reason)
		if st.Refusal.Code != "" {
			c.Detail = fmt.Sprintf("mode %s; refused (%s: %s)", st.Mode, st.Refusal.Code, reason)
		} else {
			c.Detail = fmt.Sprintf("mode %s; refused (%s)", st.Mode, reason)
		}
		if st.Refusal.Remedy != "" {
			c.Remedy = oneLine(st.Refusal.Remedy)
		} else {
			c.Remedy = "Run docker exec <container> launcher status for details"
		}
		return c
	}
	if len(st.Warnings) > 0 {
		c.Status = Fail
		parts := make([]string, 0, len(st.Warnings))
		for _, w := range st.Warnings {
			parts = append(parts, oneLine(w))
		}
		c.Detail = fmt.Sprintf("mode %s; warnings: %s", st.Mode, strings.Join(parts, "; "))
		c.Remedy = "Resolve the launcher warnings (for example remove VARLATCH_RELEASES_ADOPT after adoption)"
		return c
	}
	c.Status = Pass
	switch st.Mode {
	case "managed":
		c.Detail = "managed (in-container upgrades enabled)"
	case "pinned":
		c.Detail = "pinned (upgrades deploy a new image by digest)"
	default:
		c.Detail = st.Mode
	}
	if st.SeedNotice != "" {
		c.Detail += "; " + oneLine(st.SeedNotice)
	}
	return c
}

// launcherSandbox reads launcher-status.json from the data directory for an
// advisory launcher.sandbox check (ADR-0076 Decision 11).
func launcherSandbox(in Inputs, st *launcherchan.Status, stErr error) Check {
	c := Check{ID: "launcher.sandbox", Title: "Container launcher sandbox", Status: Unknown, Class: Advisory}
	if c, missing := launcherStatusMissing(c, in.Config.DataDir, st, stErr); missing {
		return c
	}
	if st.Sandbox.Active {
		if st.Sandbox.ABI >= 3 {
			c.Status = Pass
			c.Detail = fmt.Sprintf("Landlock ABI %d active (mode %s)", st.Sandbox.ABI, st.Mode)
			return c
		}
		c.Status = Fail
		c.Detail = fmt.Sprintf("Landlock ABI %d active (ABI 3 or later is required for managed mode)", st.Sandbox.ABI)
		c.Remedy = "Run on Linux 6.2 or later with Landlock enabled to use managed mode"
		return c
	}
	c.Status = Fail
	reason := st.Sandbox.Reason
	if reason == "" {
		reason = "unavailable"
	}
	c.Detail = fmt.Sprintf("Landlock sandbox inactive (%s)", oneLine(reason))
	c.Remedy = "Enable Landlock (Linux 6.2+ with landlock LSM and Docker Engine 23.0+) to protect the runtime volume and use managed mode"
	return c
}

// launcherRuntime reports the /var/lib/varlatch-runtime volume's mount,
// separateness, writability, executability and free space (ADR-0076 Decision 11).
func launcherRuntime(in Inputs, st *launcherchan.Status, stErr error) Check {
	c := Check{ID: "launcher.runtime", Title: "Container runtime volume", Status: Unknown, Class: Advisory}
	if c, missing := launcherStatusMissing(c, in.Config.DataDir, st, stErr); missing {
		return c
	}
	rt := st.Runtime
	if st.Mode == "pinned" && !rt.Mounted {
		c.Status = Pass
		c.Detail = "not mounted (not required in pinned mode)"
		return c
	}
	var free uint64
	freeKnown := false
	if rt.FreeBytes != nil {
		free = *rt.FreeBytes
		freeKnown = true
	} else if rt.Mounted {
		if b, err := in.Free(launcherRuntimeDir); err == nil {
			free = b
			freeKnown = true
		}
	}
	var problems []string
	if !rt.Mounted {
		problems = append(problems, "not mounted")
	}
	if !rt.Separate {
		problems = append(problems, "not on a separate filesystem from the data volume")
	}
	if !rt.Writable {
		problems = append(problems, "not writable")
	}
	if !rt.Executable {
		problems = append(problems, "not executable (mounted noexec)")
	}
	if freeKnown && free < launcherMinFree {
		problems = append(problems, fmt.Sprintf("only %s free (need at least %s for a release)", size(free), size(launcherMinFree)))
	}
	if len(problems) > 0 {
		c.Status = Fail
		c.Detail = strings.Join(problems, "; ")
		if rt.Reason != "" {
			c.Detail += " (" + oneLine(rt.Reason) + ")"
		}
		c.Remedy = "Mount a dedicated, writable, executable volume at /var/lib/varlatch-runtime with at least 70 MiB free"
		return c
	}
	c.Status = Pass
	if freeKnown {
		c.Detail = fmt.Sprintf("mounted, separate, writable, executable (%s free)", size(free))
	} else {
		c.Detail = "mounted, separate, writable, executable"
	}
	return c
}

// launcherReleases reports the launcher's release slots: current, previous,
// seed, floor, and undone versions (ADR-0076 Decision 11).
func launcherReleases(in Inputs, st *launcherchan.Status, stErr error) Check {
	c := Check{ID: "launcher.releases", Title: "Container launcher releases", Status: Unknown, Class: Advisory}
	if c, missing := launcherStatusMissing(c, in.Config.DataDir, st, stErr); missing {
		return c
	}
	orNone := func(s string) string {
		if s == "" {
			return "none"
		}
		return s
	}
	seed := orNone(st.SeedVersion)
	if st.Mode == "pinned" && (st.Record == nil || !st.Record.Present) {
		c.Status = Pass
		c.Detail = fmt.Sprintf("seed %s (pinned mode; no managed runtime record)", seed)
		return c
	}
	if st.Record == nil || !st.Record.Present || !st.Record.Usable {
		c.Status = Fail
		reason := "missing"
		if st.Record != nil && st.Record.Reason != "" {
			reason = oneLine(st.Record.Reason)
		} else if st.Record != nil && st.Record.Present && !st.Record.Usable {
			reason = "unusable"
		}
		c.Detail = fmt.Sprintf("runtime record %s (seed %s)", reason, seed)
		c.Remedy = "Inspect /var/lib/varlatch-runtime with docker exec <container> launcher status"
		return c
	}
	rec := st.Record
	undone := "none"
	if len(rec.Undone) > 0 {
		undone = strings.Join(rec.Undone, ", ")
	}
	c.Detail = fmt.Sprintf("current %s, previous %s, seed %s, floor %s, undone %s",
		orNone(rec.Current), orNone(rec.Previous), seed, orNone(rec.Floor), undone)
	var acceptProblem string
	var acceptRemedy string
	if a := st.Accept; a != nil && a.Version != "" {
		switch {
		case !a.Valid:
			c.Detail += fmt.Sprintf(", accept %s (invalid)", oneLine(a.Version))
			acceptProblem = "invalid"
			acceptRemedy = "Remove VARLATCH_RELEASES_ACCEPT or set it to a valid release version and restart"
		case a.Used:
			if a.OperationID != "" {
				c.Detail += fmt.Sprintf(", accept %s (used by %s)", oneLine(a.Version), oneLine(a.OperationID))
			} else {
				c.Detail += fmt.Sprintf(", accept %s (used)", oneLine(a.Version))
			}
			acceptProblem = "used"
			acceptRemedy = fmt.Sprintf("VARLATCH_RELEASES_ACCEPT=%s stays spent (removing it does not retry); if the attempt ended before stopping, run `docker exec <container> launcher clear-accept %s` to re-arm it, otherwise remove the variable and wait for a newer release", oneLine(a.Version), oneLine(a.Version))
		default:
			c.Detail += fmt.Sprintf(", accept %s (armed, unused)", oneLine(a.Version))
		}
	}
	if len(rec.Undone) > 0 {
		c.Status = Fail
		c.Remedy = "Undone releases are not offered again until cleared: once what went wrong is put right, run `docker exec <container> launcher clear-undone <version>`"
		return c
	}
	if acceptProblem != "" {
		c.Status = Fail
		c.Remedy = acceptRemedy
		return c
	}
	c.Status = Pass
	return c
}

// launcherOperation reports the active or most recent container upgrade or
// rollback operation (ADR-0076 Decision 11).
func launcherOperation(in Inputs, st *launcherchan.Status, stErr error) Check {
	c := Check{ID: "launcher.operation", Title: "Container launcher operation", Status: Unknown, Class: Advisory}
	if c, missing := launcherStatusMissing(c, in.Config.DataDir, st, stErr); missing {
		return c
	}
	if op := st.Operation; op != nil {
		kind := op.Kind
		if kind == "" {
			kind = "upgrade"
		}
		detail := fmt.Sprintf("%s %s -> %s in phase %s (age %ds)", kind, op.From, op.To, op.Phase, op.AgeSeconds)
		if op.Blocked {
			if op.BlockedReason != "" {
				detail += "; blocked: " + oneLine(op.BlockedReason)
			} else {
				detail += "; blocked"
			}
			c.Status = Fail
			c.Detail = detail
			c.Remedy = "Run docker exec <container> launcher status and resolve the blocked operation"
			return c
		}
		if op.Overrun {
			detail += "; phase deadline overrun"
		}
		if op.UndoReason != "" {
			detail += "; undoing: " + oneLine(op.UndoReason)
		}
		if op.FinalizationError != "" {
			detail += "; finalization pending: " + oneLine(op.FinalizationError)
		}
		if op.Overrun || op.FinalizationError != "" {
			c.Status = Fail
			c.Detail = detail
			c.Remedy = "Inspect the container logs and launcher status"
			return c
		}
		c.Status = Pass
		c.Detail = detail
		return c
	}
	if lo := st.LastOperation; lo != nil {
		kind := lo.Kind
		if kind == "" {
			kind = "upgrade"
		}
		detail := fmt.Sprintf("idle; last %s %s -> %s ended %s", kind, lo.From, lo.To, lo.Outcome)
		if lo.Reason != "" {
			detail += " (" + oneLine(lo.Reason) + ")"
		}
		if lo.SnapshotArchiveID != "" {
			detail += "; snapshot " + lo.SnapshotArchiveID
		}
		c.Detail = detail
		switch lo.Outcome {
		case "committed", "done", "cancelled":
			c.Status = Pass
		default:
			c.Status = Fail
			c.Remedy = "Check the launcher logs and outcome reason before retrying"
		}
		return c
	}
	c.Status = Pass
	c.Detail = "idle (no operation recorded)"
	return c
}

// launcherTrust reports the launcher's Sigstore verification trust root state
// (ADR-0076 Decisions 10 & 11). Until L5 adds TUF updates, this reports
// "built-in root".
func launcherTrust(in Inputs, st *launcherchan.Status, stErr error) Check {
	c := Check{ID: "launcher.trust", Title: "Container launcher trust root", Status: Unknown, Class: Advisory}
	if c, missing := launcherStatusMissing(c, in.Config.DataDir, st, stErr); missing {
		return c
	}
	if st.Unsigned && !st.Signed {
		c.Status = Fail
		detail := "unsigned development image (signature verification disabled)"
		if st.Trust != nil && st.Trust.Detail != "" {
			detail = oneLine(st.Trust.Detail)
		}
		if st.Trust != nil && st.Trust.Version > 0 {
			detail += fmt.Sprintf(" (TUF v%d)", st.Trust.Version)
		}
		if st.Trust != nil && st.Trust.ExpiresAt != "" {
			detail += ", expires " + st.Trust.ExpiresAt
		}
		c.Detail = detail
		c.Remedy = "Deploy a signed release image"
		return c
	}
	if st.Trust == nil {
		c.Status = Pass
		c.Detail = "built-in root"
		return c
	}
	detail := st.Trust.Detail
	if detail == "" {
		detail = st.Trust.Source
	}
	if detail == "" {
		detail = "built-in root"
	}
	if strings.HasPrefix(detail, "unusable trust state:") {
		c.Status = Fail
		c.Detail = oneLine(detail)
		c.Remedy = "Inspect /var/lib/varlatch-runtime/trust or deploy a newer image with a clean runtime volume"
		return c
	}
	if st.Trust.Version > 0 {
		detail += fmt.Sprintf(" (TUF v%d)", st.Trust.Version)
	}
	if st.Trust.ExpiresAt != "" {
		detail += ", expires " + st.Trust.ExpiresAt
		if exp, err := time.Parse(time.RFC3339, st.Trust.ExpiresAt); err == nil && !exp.After(in.Now()) {
			c.Status = Fail
			c.Detail = detail + " (expired)"
			c.Remedy = "Refresh the trust root or deploy a newer image"
			return c
		}
	}
	c.Status = Pass
	c.Detail = detail
	return c
}

func facts(cfg *config.Config, live *Live) Facts {
	f := Facts{ServerVersion: buildinfo.Version, SchemaVersion: db.SchemaVersion, DataDir: cfg.DataDir, Listeners: Listeners{Plain: cfg.Listen}}
	if cfg.PublicURL != nil {
		s := origin(cfg.PublicURL)
		f.PublicURL = &s
	}
	if live != nil && live.InstallationID != "" {
		id := live.InstallationID
		f.InstallationID = &id
	}
	if live != nil && live.Replication != nil && live.Replication.Enabled {
		f.Replication = live.Replication
	}
	if p := cfg.PublicHTTPS; p != nil {
		f.Listeners.HTTPS = &p.Listen
		if p.RedirectListen != "" {
			f.Listeners.HTTPRedirect = &p.RedirectListen
		}
	}
	if t := cfg.Tailnet; t != nil {
		f.Listeners.TailnetPort = &t.Port
		if t.HTTPSPort != 0 {
			f.Listeners.TailnetBrowser = &t.HTTPSPort
		}
	}
	return f
}

// origin is u's scheme, host and port: never a path, a query or userinfo.
func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

const notRunning = "varlatchd did not answer on its control socket, so this is unknown"
const startIt = "Start varlatchd (sudo systemctl start varlatchd; journalctl -u varlatchd says why it stopped), then run doctor again"
const runAs = "Run doctor as root (sudo varlatch doctor), or as the user varlatchd runs as where the configuration names root_kek_file"

func readiness(live *Live) Check {
	c := Check{ID: "secret-plane.ready", Title: "Server readiness (schema, Root KEK, installation)", Class: Mandatory}
	switch {
	case live == nil:
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
	case live.UpgradeHold == maintenance.UpgradeJournalMissing:
		c.Status, c.Detail = Fail, "an upgrade holds varlatchd, and its journal, which says when it is over, is gone: nothing but /healthz is served"
		c.Remedy = "Once no varlatch upgrade runs: sudo systemctl restart varlatchd (it serves the database in place)"
	case live.UpgradeHold == maintenance.UpgradeJournalUnreadable:
		c.Status, c.Detail = Fail, "an upgrade holds varlatchd, and its journal, which says when it is over, cannot be read: nothing but /healthz is served"
		c.Remedy = "Run sudo varlatch upgrade: it says what to do with the journal"
	case live.UpgradeHold != "":
		c.Status, c.Detail = Fail, "an upgrade that is not over holds varlatchd: nothing but /healthz is served"
		c.Remedy = "When no varlatch upgrade runs: sudo varlatch upgrade finishes or undoes it"
	case live.Maintenance:
		c.Status, c.Detail = Fail, "a maintenance gate holds the installation: nothing but /healthz is served"
		c.Remedy = "Wait for the backup or upgrade holding it, or end it: `varlatchd admin maintenance status`, then `end <lease id>`"
	case !live.Installation:
		c.Status, c.Detail, c.Remedy = Fail, "the installation is not initialized", "Run `varlatch setup` on this host"
	case !live.Schema:
		c.Status, c.Detail = Fail, fmt.Sprintf("the database's schema is not one this varlatchd (schema %d) can serve", db.SchemaVersion)
		c.Remedy = "Run the varlatchd release that matches the database, or restore a backup"
	case !live.KEK:
		c.Status, c.Detail = Fail, "the Root KEK does not open this installation's canary"
		c.Remedy = "root_kek_file must hold this installation's Root KEK: restore it from its off-host copy"
	default:
		c.Status, c.Detail = Pass, "schema, Root KEK and installation are ready"
	}
	return c
}

func publicURL(cfg *config.Config) Check {
	c := Check{ID: "config.public-url", Title: "Public URL", Class: Mandatory}
	if cfg.PublicURL == nil {
		c.Status, c.Detail = Fail, "public_url is not set: enrollment links and the dashboard's passkeys need it"
		c.Remedy = "Set public_url in varlatchd.conf to the exact origin people reach Varlatch at, such as https://varlatch.example.com"
		return c
	}
	c.Status, c.Detail = Pass, origin(cfg.PublicURL)
	return c
}

// statFailure is a check's answer to a stat it could not make.
func statFailure(c Check, what, path string, err error) Check {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		c.Status, c.Detail = Fail, what+" "+path+" is missing"
	case errors.Is(err, fs.ErrPermission):
		c.Status, c.Detail, c.Remedy = Unknown, what+" "+path+" cannot be looked at by this user", "Run doctor as root: sudo varlatch doctor"
	default:
		c.Status, c.Detail = Unknown, what+" "+path+": "+err.Error()
	}
	return c
}

func dataDir(in Inputs) Check {
	dir := in.Config.DataDir
	c := Check{ID: "files.data-dir", Title: "Data directory", Class: Mandatory}
	info, err := in.Stat(dir)
	if err != nil {
		c = statFailure(c, "the data directory", dir, err)
		if c.Status == Fail {
			c.Remedy = "Set data_dir to the installation's data directory, or restore it from a backup (varlatch setup --restore)"
		}
		return c
	}
	switch {
	case !info.IsDir():
		c.Status, c.Detail, c.Remedy = Fail, dir+" is not a directory", "Set data_dir to the installation's data directory"
	case info.Mode().Perm()&0o077 != 0:
		c.Status, c.Detail = Fail, fmt.Sprintf("%s is open to its group or others (mode %04o): it holds the database", dir, info.Mode().Perm())
		c.Remedy = "chmod 0700 " + dir
	default:
		c.Status, c.Detail = Pass, fmt.Sprintf("%s (mode %04o)", dir, info.Mode().Perm())
	}
	return c
}

// keyFile is one key file doctor looks at.
type keyFile struct{ what, path, remedy string }

func keyFiles(in Inputs) Check {
	cfg := in.Config
	c := Check{ID: "files.keys", Title: "Key files (Root KEK, backup key)", Class: Mandatory}
	files := []keyFile{{"the Root KEK file", cfg.RootKEKFile, "Put the Root KEK back from its off-host copy (varlatchd admin kek restore), mode 0600, owned by the service"}}
	if cfg.BackupKeyFile != "" {
		files = append(files, keyFile{"the backup key file", cfg.BackupKeyFile, "Put the backup key back from its off-host copy, mode 0600, or set backup_key_file to where it is"})
	}
	var seen, unknown, failed []string
	var remedies []string
	for _, f := range files {
		if cfg.KeyProtection != nil {
			f.remedy = "Encrypt both keys again on this host, from your off-host escrow: \"Putting a key back on a protected installation\" in docs/operations/key-rotation.md"
		}
		if credential(f.path) {
			// A systemd credential: its directory is the unit's, open to
			// root, and there only while the unit runs and loads it.
			_, err := in.Stat(f.path)
			switch {
			case errors.Is(err, fs.ErrPermission):
				unknown = append(unknown, f.what+" is a systemd credential, visible to the unit (and root) only")
				remedies = append(remedies, "Run doctor as root: sudo varlatch doctor")
				continue
			case errors.Is(err, fs.ErrNotExist):
				failed = append(failed, f.what+" "+f.path+" is missing: the unit is not running, or does not load that credential")
				remedies = append(remedies, "Check the unit's LoadCredential= (systemctl cat varlatchd) and start it")
				continue
			}
		}
		stat := in.Stat
		if cfg.KeyProtection != nil {
			stat = os.Lstat // the encrypted key reader never follows symlinks
		}
		info, err := stat(f.path)
		if err != nil {
			s := statFailure(Check{}, f.what, f.path, err)
			if s.Status == Fail {
				failed = append(failed, s.Detail)
				remedies = append(remedies, f.remedy)
			} else {
				unknown = append(unknown, s.Detail)
				if s.Remedy != "" {
					remedies = append(remedies, s.Remedy)
				}
			}
			continue
		}
		switch {
		case !info.Mode().IsRegular():
			failed = append(failed, f.what+" "+f.path+" is not a regular file")
			remedies = append(remedies, f.remedy)
		case info.Mode().Perm()&0o077 != 0:
			failed = append(failed, fmt.Sprintf("%s %s is readable by its group or others (mode %04o)", f.what, f.path, info.Mode().Perm()))
			remedies = append(remedies, "chmod 0600 "+f.path)
		default:
			owner := "owner unknown"
			if uid := keyprotect.OwnerUID(info); uid >= 0 {
				owner = fmt.Sprintf("uid %d", uid)
			}
			source := "plain-text file, at-rest protection: file mode only"
			switch {
			case cfg.KeyProtection != nil:
				if keyprotect.OwnerUID(info) != 0 || info.Mode().Perm() != 0o600 {
					failed = append(failed, f.path+" requires root ownership and mode 0600")
					remedies = append(remedies, "Check ownership and permissions of "+f.path)
					continue
				}
				source = "encrypted systemd credential (" + cfg.KeyProtection.WithKey + ")"
				if cfg.KeyProtection.PCRs != "" {
					source += " PCRs " + cfg.KeyProtection.PCRs
				}
				if plain := strings.TrimSuffix(f.path, ".cred"); plain != f.path {
					if _, err := os.Lstat(plain); !errors.Is(err, fs.ErrNotExist) {
						failed = append(failed, "check for leftover plaintext at "+plain)
						remedies = append(remedies, "Check the conversion and verify the protected keys before removing plaintext")
					}
				}
			case onTmpfs(f.path):
				source = "file on tmpfs"
			case credential(f.path):
				source = "systemd credential"
			}
			seen = append(seen, fmt.Sprintf("%s (%s, mode %04o, %s)", f.path, owner, info.Mode().Perm(), source))
		}
	}
	if cfg.KeyProtection != nil {
		seen = append(seen, "Keep off-host escrow for both keys. A replacement host needs it.")
	}
	switch {
	case len(failed) > 0:
		c.Status, c.Detail = Fail, strings.Join(append(failed, seen...), "; ")
	case len(unknown) > 0:
		c.Status, c.Detail = Unknown, strings.Join(append(unknown, seen...), "; ")
	default:
		c.Status, c.Detail = Pass, strings.Join(seen, ", ")
	}
	c.Remedy = strings.Join(unique(remedies), "; ")
	return c
}

// credential is whether path is a systemd credential (the unit's own).
func credential(path string) bool {
	return strings.HasPrefix(path, "/run/credentials/") || strings.Contains(path, "/credentials/")
}

func unique(in []string) []string {
	var out []string
	for _, s := range in {
		if !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func configFile(in Inputs) Check {
	c := Check{ID: "files.config", Title: "Configuration file", Class: Advisory}
	if in.ConfigPath == "" {
		c.Status, c.Detail = Unknown, "the configuration file's path is not known"
		return c
	}
	info, err := in.Stat(in.ConfigPath)
	if err != nil {
		return statFailure(c, "the configuration file", in.ConfigPath, err)
	}
	if info.Mode().Perm()&0o022 != 0 {
		c.Status, c.Detail = Fail, fmt.Sprintf("%s is writable by its group or others (mode %04o): whoever can change it chooses the server's keys and listeners", in.ConfigPath, info.Mode().Perm())
		c.Remedy = "chmod 0644 " + in.ConfigPath + " (owned by root)"
		return c
	}
	c.Status, c.Detail = Pass, fmt.Sprintf("%s (mode %04o)", in.ConfigPath, info.Mode().Perm())
	return c
}

// cloudSettings fails when a managed container's Cloud settings
// (lib/clouddir) cannot be used; problem is whether there is anything to say.
func cloudSettings(cfg *config.Config) (c Check, problem bool) {
	err := cfg.CloudError
	if err == nil {
		err = backup.CloudProblem()
	}
	if err == nil {
		return c, false
	}
	return Check{ID: "files.cloud", Title: "Cloud settings", Class: Advisory, Status: Fail,
		Detail: oneLine(err.Error()) + ": varlatchd runs without them, so nothing goes to the hosted destination and the watcher they set up",
		Remedy: "docker exec -i <container> varlatchd admin backup pair: it resets the files' modes before it reads a Pairing Code (end it there to keep the current pairing). Then restart the container"}, true
}

// FreeSpace is the space this process may still use on dir's filesystem,
// as the disk check measures it.
func FreeSpace(dir string) (uint64, error) { return freeSpace(dir) }

// databaseBytes is the database's size with its WAL: what a snapshot
// copies.
func databaseBytes(in Inputs) int64 {
	var n int64
	for _, suffix := range []string{"", "-wal"} {
		if info, err := in.Stat(in.Config.DatabasePath() + suffix); err == nil {
			n += info.Size()
		}
	}
	return n
}

func diskFree(in Inputs) Check {
	c := Check{ID: "disk.free", Title: "Free space for a snapshot", Class: Mandatory}
	free, err := in.Free(in.Config.DataDir)
	if err != nil {
		c.Status, c.Detail = Unknown, "the data directory's free space cannot be read: "+err.Error()
		return c
	}
	need := uint64(databaseBytes(in)) + FreeMargin
	detail := fmt.Sprintf("%s free; the database is %s, and a snapshot needs as much again (plus %s)", size(free), size(uint64(databaseBytes(in))), size(FreeMargin))
	if free < need {
		c.Status, c.Detail = Fail, detail
		c.Remedy = "Free space on the data directory's filesystem, or grow it: a backup's snapshot, and the WAL, need room"
		return c
	}
	c.Status, c.Detail = Pass, detail
	return c
}

func size(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KiB", n>>10)
	}
}

func fsyncProbe(ctx context.Context, in Inputs) Check {
	c := Check{ID: "disk.fsync", Title: "Disk fsync latency (p99 under 10 ms)", Class: Advisory}
	res, err := in.Probe(ctx, in.Config.DataDir)
	switch {
	case errors.Is(err, fs.ErrPermission):
		c.Status, c.Detail, c.Remedy = Unknown, "the probe cannot write a temporary file in the data directory as this user", "Run doctor as root: sudo varlatch doctor"
	case errors.Is(err, diskprobe.ErrTooFewSamples):
		// A disk that cannot sync 100 times of each kind in the probe's
		// time is slow by any measure.
		c.Status, c.Detail = Fail, oneLine(err.Error())
		c.Remedy = "Every write waits for this disk's fsync: put the data directory on a local disk (network block storage is not supported), or expect slow writes"
	case err != nil:
		c.Status, c.Detail = Unknown, "the fsync probe did not run: "+err.Error()
	case !res.Pass:
		c.Status, c.Detail = Fail, res.String()
		c.Remedy = "Every write waits for this disk's fsync: put the data directory on a local disk (network block storage is not supported), or expect slow writes"
	default:
		c.Status, c.Detail = Pass, res.String()
	}
	return c
}

func clock(in Inputs) Check {
	c := Check{ID: "clock.sync", Title: "System clock synchronized", Class: Advisory}
	synced, known := in.Clock()
	switch {
	case !known:
		c.Status, c.Detail = Unknown, "the clock's synchronization cannot be read on this system"
	case !synced:
		c.Status, c.Detail = Fail, "the system clock is not synchronized: credential lifetimes, approvals and audit times rely on it"
		c.Remedy = "Turn time synchronization on: sudo timedatectl set-ntp true"
	default:
		c.Status, c.Detail = Pass, "synchronized"
	}
	return c
}

func wal(live *Live) Check {
	c := Check{ID: "storage.wal", Title: "Write-ahead log within its bound", Class: Mandatory}
	if live == nil {
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
		return c
	}
	detail := fmt.Sprintf("the WAL is %s; its bound is %s", size(uint64(live.Storage.WALBytes)), size(uint64(live.WALBound)))
	if live.WALBound > 0 && live.Storage.WALBytes > WALFactor*live.WALBound {
		c.Status, c.Detail = Fail, detail+fmt.Sprintf(" (more than %d times: checkpoints cannot reset it)", WALFactor)
		if live.Storage.TruncatesDelayed > 0 {
			c.Detail += "; a snapshot held a checkpoint off"
		}
		c.Remedy = "A long reader holds the WAL: let a running backup finish (varlatchd admin backup status), then look at the checkpoint check; restart varlatchd if it stays"
		return c
	}
	c.Status, c.Detail = Pass, detail
	return c
}

func checkpoints(live *Live) Check {
	c := Check{ID: "storage.checkpoints", Title: "TRUNCATE checkpoints", Class: Advisory}
	if live == nil {
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
		return c
	}
	m := live.Storage
	if m.Truncates == 0 && m.CheckpointErrors == 0 {
		c.Status, c.Detail = Pass, "none since varlatchd started"
		return c
	}
	detail := fmt.Sprintf("%d since start; the last took %s (%s), the slowest %s", m.Truncates, m.LastTruncate.Duration.Round(time.Millisecond),
		m.LastTruncate.Trigger, m.MaxTruncate.Round(time.Millisecond))
	var problems []string
	if m.LastTruncate.Duration > SlowTruncate || m.MaxTruncate > SlowTruncate {
		problems = append(problems, fmt.Sprintf("slower than %s", SlowTruncate))
	}
	if m.TruncatesBusy > 0 {
		problems = append(problems, fmt.Sprintf("%d returned busy (the WAL was not reset)", m.TruncatesBusy))
	}
	if m.CheckpointErrors > 0 {
		problems = append(problems, fmt.Sprintf("%d failed (last: %s)", m.CheckpointErrors, oneLine(m.LastCheckpointErr)))
	}
	if len(problems) > 0 {
		c.Status, c.Detail = Fail, detail+": "+strings.Join(problems, "; ")
		c.Remedy = "Every TRUNCATE waits for the disk: compare with the fsync check; a slow disk makes every write wait"
		return c
	}
	c.Status, c.Detail = Pass, detail
	return c
}

// publicReport is the part of publictls's report doctor reads.
type publicReport struct {
	Status      string `json:"status"`
	Certificate *struct {
		NotAfter   string `json:"notAfter"`
		RenewAfter string `json:"renewAfter"`
		Issuer     string `json:"issuer"`
	} `json:"certificate"`
	LastError   *string `json:"lastError"`
	Failures    int     `json:"failures"`
	NextAttempt *string `json:"nextAttempt"`
}

func certificate(cfg *config.Config, live *Live) Check {
	host := cfg.PublicHTTPS.Host
	c := Check{ID: "public.certificate", Title: "Public HTTPS certificate", Class: Mandatory}
	if live == nil {
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
		return c
	}
	var p publicReport
	if len(live.Public) == 0 || json.Unmarshal(live.Public, &p) != nil {
		c.Status, c.Detail = Unknown, "varlatchd did not report its certificate"
		return c
	}
	remedy := fmt.Sprintf("Check that %s resolves to this host and that ports 80 and 443 reach varlatchd (listen_https, listen_http_redirect); varlatchd tries again by itself", host)
	var parts []string
	if p.Certificate != nil {
		parts = append(parts, fmt.Sprintf("valid until %s (%s), renewal from %s", p.Certificate.NotAfter, p.Certificate.Issuer, p.Certificate.RenewAfter))
	}
	if p.Failures > 0 {
		s := fmt.Sprintf("%d failed attempts in a row", p.Failures)
		if p.LastError != nil {
			s += ", the last: " + oneLine(*p.LastError)
		}
		if p.NextAttempt != nil {
			s += "; next attempt " + *p.NextAttempt
		}
		parts = append(parts, s)
	}
	switch {
	case p.Status == "expired":
		c.Status = Fail
		parts = append([]string{"the certificate for " + host + " expired: nothing is served over HTTPS"}, parts...)
		c.Remedy = remedy
	case p.Status == "pending" && p.Failures > 0:
		c.Status = Fail
		parts = append([]string{"no certificate for " + host + " yet: nothing is served over HTTPS"}, parts...)
		c.Remedy = remedy
	case p.Status == "pending":
		c.Status = Unknown
		parts = append([]string{"the first certificate for " + host + " is being obtained"}, parts...)
	case p.Status == "renewal-due" && p.Failures > 0:
		c.Status, c.Remedy = Fail, remedy
	default:
		c.Status = Pass
	}
	c.Detail = strings.Join(parts, "; ")
	return c
}

// What a node that has not joined does with its state directory: one that
// never joined reads a new auth key only without it; any other's is its
// identity, and stays.
const (
	newKey       = "The node never joined: a new auth key (tailnet_auth_key_file) is read only while it has no state, so stop varlatchd, move <data_dir>/tailnet away, and start varlatchd"
	keepIdentity = "Keep <data_dir>/tailnet: it is the node's identity, which a new auth key does not replace"
)

func tailnetPin(live *Live) Check {
	c := Check{ID: "tailnet.pin", Title: "Tailnet pin", Class: Mandatory}
	switch {
	case live == nil:
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
	case !live.Tailnet:
		c.Status, c.Detail = Unknown, "varlatchd runs no tailnet listener"
	case live.TailnetClosed == closed.TagsDiffer:
		// The node's tags, not its pin: a self-hosted control server's
		// pre-auth key gave it others than tailnet_tags.
		c.Status, c.Detail = Fail, "tailnet access is closed: "+live.TailnetDetail
		c.Remedy = "Give the node exactly tailnet_tags in Headscale (headscale nodes tag -i <node id> -t <tailnet_tags>), or enrol it again with a pre-auth key tagged with them; access reopens at the next check"
	case live.TailnetClosed == closed.WaitingForControl, live.TailnetClosed == closed.LoginNeeded, live.TailnetClosed == closed.JoinRefused:
		// Not on its tailnet since varlatchd started: nothing to re-pin.
		c.Status, c.Detail = Fail, "tailnet access is closed: "+live.TailnetDetail
		state := keepIdentity
		if live.TailnetNeverJoined {
			state = newKey
		}
		switch live.TailnetClosed {
		case closed.WaitingForControl:
			c.Remedy = "Check that this host reaches the tailnet's control server; the listener then opens with no restart. After 5 minutes of this, the control server may also be refusing the node: check the auth key and the control server. " + state
		case closed.LoginNeeded:
			c.Remedy = "Approve the node, or extend its key, in the tailnet's admin console. " + state
		default:
			c.Remedy = "Check the auth key (expired, used or revoked?) and the control server's own log, put it right, then restart varlatchd. " + state
		}
	case live.TailnetClosed == closed.NotEnrolled:
		// The first moments of a new node, as at setup's end: no pin yet, so
		// nothing to re-pin.
		c.Status, c.Detail = Fail, "tailnet access is closed: the node has not joined its tailnet yet (its pin is recorded when it does)"
		c.Remedy = "Wait a moment, then run doctor again: the listener opens by itself when the node joins. A node that does not join says why here and in varlatchd's log"
	case live.TailnetClosed == closed.PinUnknown:
		// Nothing observed to compare the pin with: a re-pin offers nothing.
		c.Status, c.Detail = Fail, "tailnet access is closed: the node does not know its tailnet now, so its pin cannot be checked"
		c.Remedy = "Check that this host reaches the tailnet's control server, and varlatchd's log; access reopens by itself once the node is on its pinned tailnet again"
	case live.TailnetClosed != "":
		c.Status, c.Detail = Fail, "tailnet access is closed: "+live.TailnetClosed
		c.Remedy = "Run `sudo varlatch tailnet repin` on this host: it shows the pinned and the observed tailnet, and offers what can be re-pinned"
	default:
		c.Status, c.Detail = Pass, "the node is on its pinned tailnet"
	}
	return c
}

// tailnetControl is the coordination server's: Tailscale's, or a
// self-hosted one (tailnet_control_url), whose DERP map should list only
// its own DERP servers (ADR-0059 amendment 11): one listing Tailscale's is
// said, as the operator's to change; nothing closes for it.
func tailnetControl(in Inputs) Check {
	c := Check{ID: "tailnet.control", Title: "Tailnet control server", Class: Advisory}
	t := in.Config.Tailnet
	switch {
	case t.ControlURL == "":
		c.Status, c.Detail = Pass, "Tailscale's coordination server"
	case in.Live == nil:
		c.Status, c.Detail, c.Remedy = Unknown, "a self-hosted control server ("+t.ControlURL+"); "+notRunning, startIt
	case len(in.Live.TailnetWarnings) > 0:
		c.Status, c.Detail = Fail, strings.Join(in.Live.TailnetWarnings, " ")
		c.Remedy = "Set Headscale's derp.urls and derp.paths to your own DERP servers only (its embedded DERP server, or yours), then restart Headscale"
	default:
		c.Status, c.Detail = Pass, "a self-hosted control server ("+t.ControlURL+"), its DERP map naming none of Tailscale's DERP servers"
	}
	return c
}

func backupsStatus(in Inputs) Check {
	cfg := in.Config
	c := Check{ID: "backups.status", Title: "Backups", Class: Advisory}
	remedy := "Set backup_key_file, backup_interval and a destination (backup_destinations_file): `varlatch setup`'s backup step"
	switch {
	case cfg.BackupKeyFile == "":
		c.Status, c.Detail, c.Remedy = Fail, "no backup_key_file: varlatchd makes no scheduled backup, so nothing protects this installation's data", remedy
		return c
	case cfg.BackupInterval == 0:
		c.Status, c.Detail, c.Remedy = Fail, "backup_interval = off: no scheduled backup", remedy
		return c
	}
	// This database's archives only, when a varlatchd says which it is:
	// an earlier one's (a migration rolled back, then made again) neither
	// makes the backups recent nor stands for the newest.
	var life backup.Lifecycle
	if in.Live != nil && in.Live.InstallationID != "" {
		life.InstallationID = in.Live.InstallationID
		if t, err := time.Parse(time.RFC3339Nano, in.Live.DatabaseCreatedAt); err == nil {
			life.Since = t
		}
	}
	// A hosted delivery stands as its progress record has it (ADR-0040), as
	// in `backup status`. The remote check that counts is of this database's
	// copies at the configured destination.
	destination := ""
	if cfg.BackupDestinationsFile != "" {
		destination = cfg.BackupDestination
	}
	st, err := backup.ReadStatusAdjusted(cfg.DataDir, in.Now(), life, destination, hosted.NamedStatusAdjust(cfg.DataDir, cfg.BackupDestinationsFile, cfg.BackupDestination))
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			c.Status, c.Detail, c.Remedy = Unknown, "the backups' status cannot be read by this user", "Run doctor as root: sudo varlatch doctor"
			return c
		}
		c.Status, c.Detail = Unknown, "the backups' status cannot be read: "+oneLine(err.Error())
		return c
	}
	var problems []string
	if cfg.BackupDestinationsFile == "" {
		problems = append(problems, "no destination: archives stay on this host, lost with it")
	}
	problems = append(problems, st.Warnings...)
	// The hosted deliveries lost at the service, records that cannot be read,
	// and an unfinished unpair: a selected destination whose newest copy is gone, or an unpair to
	// finish, fails this check; a loss a newer copy stands in for, or at a
	// destination not selected now, is a warning in its detail, which fails
	// nothing (doctor has no warning status).
	hf := hosted.DoctorFindings(cfg.DataDir, cfg.BackupDestinationsFile, cfg.BackupDestination, doctorStateDir(in))
	problems = append(problems, hf.Problems...)
	warnings := ""
	if len(hf.Warnings) > 0 {
		warnings = "; warning: " + strings.Join(hf.Warnings, "; warning: ")
	}
	byVersion := newestArchivesByVersion(st.Archives)
	if len(problems) > 0 {
		detail := strings.Join(problems, "; ") + warnings
		if byVersion != "" {
			detail += "; " + byVersion
		}
		if cfg.BackupDestinationsFile != "" && len(problems) == 1 && (problems[0] == backup.RemoteCheckPending || problems[0] == backup.NoRemoteCheck) {
			verifyCmd := "`sudo varlatch admin backup verify-remote`"
			if keyenv.InImage() {
				verifyCmd = "`docker exec -it <container> varlatchd admin backup verify-remote`"
			}
			c.Status, c.Detail, c.Remedy = Fail, detail, "Run "+verifyCmd+" with a key that can read the bucket"
			if sel, err := selection(in); err == nil && sel.Hosted != nil {
				// The hosted form: a Delivery Credential never reads.
				base := strings.TrimSuffix(verifyCmd, "`")
				c.Remedy = "Run " + base + " --archive <id> --download-token-file <file>` with a Download Token, or " + base + " --archive <id> --read-key-file <file>` with the Archive Read Key"
			}
			return c
		}
		c.Status, c.Detail, c.Remedy = Fail, detail, "See `varlatchd admin backup status`; "+remedy
		return c
	}
	if n := len(st.Archives); n > 0 {
		newest := st.Archives[0] // newest first
		for _, a := range st.Archives {
			if life.At(in.Now()).Holds(a) {
				newest = a
				break
			}
		}
		detail := fmt.Sprintf("%d archives; the newest %s, %s%s", n, newest.ArchiveID, newest.CreatedAt, warnings)
		if byVersion != "" {
			detail += "; " + byVersion
		}
		c.Status, c.Detail = Pass, detail
		return c
	}
	c.Status, c.Detail = Pass, "no archive yet"+warnings
	return c
}

// doctorStateDir is where an unpair's detach record is: varlatchd.conf's
// directory, else the destinations file's.
func doctorStateDir(in Inputs) string {
	if in.ConfigPath != "" {
		return clouddir.Dir(filepath.Dir(in.ConfigPath))
	}
	if in.Config.BackupDestinationsFile != "" {
		return filepath.Dir(in.Config.BackupDestinationsFile)
	}
	return ""
}

// newestArchivesByVersion names the newest retained archive per Root KEK
// version (ADR-0066 1d): Varlatch never claims an old key is safe to discard;
// it only lists which archives still need which version.
func newestArchivesByVersion(archives []backup.StatusRecord) string {
	if len(archives) == 0 {
		return ""
	}
	newest := map[int]backup.StatusRecord{}
	for _, a := range archives {
		for _, v := range a.RequiredKeyVersions {
			if prev, ok := newest[v]; !ok || a.CreatedAt > prev.CreatedAt {
				newest[v] = a
			}
		}
	}
	if len(newest) == 0 {
		return ""
	}
	vers := make([]int, 0, len(newest))
	for v := range newest {
		vers = append(vers, v)
	}
	slices.Sort(vers)
	parts := make([]string, 0, len(vers))
	for _, v := range vers {
		a := newest[v]
		parts = append(parts, fmt.Sprintf("v%d %s (%s)", v, a.ArchiveID, a.CreatedAt))
	}
	return "newest retained archive per Root KEK version: " + strings.Join(parts, ", ")
}

// leftoverNewRemedy says how to remove a leftover root-kek.new: finish removes
// it on a host, and only once root-kek holds the active version; in the image
// /keys is read-only, so `admin kek promote`, run in a one-off container with
// the host keys directory mounted read-write, removes it, again only once
// root-kek holds the active version (it may be the one copy).
func leftoverNewRemedy(offline bool) string {
	if keyenv.InImage() {
		return "Run `varlatchd admin kek rotate status`: if it shows `Active key in:` root-kek, stop the container and run `varlatchd admin kek promote` in a one-off container with your host keys directory mounted read-write (the command is in docs/operations/key-rotation.md, and `rotate finish` prints it), which removes root-kek.new once root-kek holds the active version; otherwise keep it and follow the status's next action"
	}
	if offline {
		return "Run `varlatchd admin kek rotate status`, then `varlatchd admin kek rotate finish` to remove it"
	}
	return "Run `varlatchd admin kek rotate finish` to remove it"
}

// kekRotation checks Root KEK rotation state, leftover/stray next-key files,
// unfinished rotations, and Organizations relabelled at start (ADR-0066 1b, 1e).
func kekRotation(in Inputs) Check {
	c := Check{ID: "kek.rotation", Title: "Root KEK rotation", Class: Advisory}
	if in.Live == nil {
		if nextPath := in.Config.NextRootKEKFile(); nextPath != "" {
			if _, err := in.Stat(nextPath); err == nil {
				c.Status = Fail
				c.Detail = fmt.Sprintf("root-kek-next (%s) is present while varlatchd is not running", nextPath)
				c.Remedy = "Run `varlatchd admin kek rotate status` to inspect any open or leftover rotation"
				return c
			}
		}
		if in.Config.RootKEKFile != "" {
			newPath := in.Config.RootKEKFile + ".new"
			if _, err := in.Stat(newPath); err == nil {
				c.Status = Fail
				c.Detail = fmt.Sprintf("a leftover %s from an interrupted `rotate finish` is present while varlatchd is not running", newPath)
				c.Remedy = leftoverNewRemedy(true)
				return c
			}
		}
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
		return c
	}
	r := in.Live.Rotation
	if r == nil {
		c.Status = Unknown
		if in.Live.RotationError != "" {
			c.Detail = "Root KEK rotation status could not be read: " + in.Live.RotationError
		} else {
			c.Detail = "Root KEK rotation status was not reported by varlatchd"
		}
		c.Remedy = "Run `varlatchd admin kek rotate status`"
		return c
	}
	var problems, remedies []string
	switch {
	case r.InFlightState == "aborting":
		problems = append(problems, fmt.Sprintf("Root KEK rotation from version %d to %d is aborting", r.ActiveVersion, r.InFlightVersion))
		remedies = append(remedies, "Run `varlatchd admin kek rotate status` and let varlatchd finish aborting (or run `varlatchd admin kek rotate abort`)")
	case r.State != "" && r.State != "idle":
		problems = append(problems, fmt.Sprintf("Root KEK rotation from version %d to %d is %s", r.ActiveVersion, r.InFlightVersion, r.State))
		remedies = append(remedies, "Run `varlatchd admin kek rotate status`")
	case r.InFlightState == "pending" && !r.NextPresent:
		problems = append(problems, fmt.Sprintf("Root KEK version %d is pending, but root-kek-next is missing", r.InFlightVersion))
		remedies = append(remedies, fmt.Sprintf("Restore Root KEK version %d from escrow or run `varlatchd admin kek rotate abort`", r.InFlightVersion))
	case r.InFlightState == "pending" && r.NextWrong:
		problems = append(problems, fmt.Sprintf("Root KEK version %d is pending, but root-kek-next does not match it", r.InFlightVersion))
		remedies = append(remedies, fmt.Sprintf("Replace root-kek-next with version %d or run `varlatchd admin kek rotate abort`", r.InFlightVersion))
	case r.InFlightState == "pending":
		problems = append(problems, fmt.Sprintf("Root KEK version %d is pending (not yet rewrapped)", r.InFlightVersion))
		remedies = append(remedies, "Run `varlatchd admin kek rotate run` to complete or `varlatchd admin kek rotate abort` to cancel")
	case r.ActiveFromNext:
		problems = append(problems, fmt.Sprintf("Root KEK rotation switched to version %d, but the active key still comes from root-kek-next", r.ActiveVersion))
		remedies = append(remedies, fmt.Sprintf("Run `varlatchd admin backup run` to deliver an archive under version %d, then run `varlatchd admin kek rotate finish`", r.ActiveVersion))
	case r.LeftoverNext || (r.DropInPresent && !r.StrayNext):
		problems = append(problems, fmt.Sprintf("Root KEK rotation to version %d left root-kek-next or its rotation drop-in behind", r.ActiveVersion))
		remedies = append(remedies, "Run `varlatchd admin kek rotate finish` to clean up")
	case r.StrayNext || r.DropInPresent:
		problems = append(problems, "stray root-kek-next or rotation drop-in found with no pending rotation")
		remedies = append(remedies, "Run `varlatchd admin kek rotate abort` to remove it")
	}
	if r.LeftoverNew {
		problems = append(problems, fmt.Sprintf("a leftover %s from an interrupted `rotate finish` is present", r.NewFile))
		remedies = append(remedies, leftoverNewRemedy(false))
	}
	var relabelledNote string
	if len(r.Relabelled) > 0 {
		ids := make([]string, 0, len(r.Relabelled))
		for _, o := range r.Relabelled {
			ids = append(ids, fmt.Sprintf("%s (%d->%d)", o.OrganizationID, o.FromVersion, o.ToVersion))
		}
		relabelledNote = fmt.Sprintf("%d Organization(s) were relabelled at last start: %s (inspect `installation.kek_version_relabelled` audit events; if this followed a rollback to an earlier release, no further action is needed)", len(r.Relabelled), strings.Join(ids, ", "))
	}
	if len(problems) > 0 {
		c.Status = Fail
		if relabelledNote != "" {
			problems = append(problems, relabelledNote)
		}
		c.Detail = strings.Join(problems, "; ")
		c.Remedy = strings.Join(remedies, "; ")
		return c
	}
	c.Status = Pass
	if relabelledNote != "" {
		c.Detail = fmt.Sprintf("idle on Root KEK version %d; %s", r.ActiveVersion, relabelledNote)
	} else {
		c.Detail = fmt.Sprintf("idle on Root KEK version %d", r.ActiveVersion)
	}
	return c
}

// restoreHold is the restore's hold, when one stands (backup.Hold): read
// from the data directory, so doctor says so with varlatchd stopped too. A
// directory this user cannot read says nothing.
func restoreHold(in Inputs) (Check, bool) {
	// Lstat: a link there, dangling or not, holds.
	if _, err := os.Lstat(filepath.Join(in.Config.DataDir, backup.HoldFile)); err != nil {
		return Check{}, false
	}
	c := Check{ID: "restore.hold", Title: "Restored, not resumed yet", Status: Fail, Class: Advisory,
		Remedy: "Put right what changed since the archive was made (revoked credentials, removed people, rotated values, cancelled deletions), then run `varlatchd admin restore resume`"}
	const off = "its background work (sync, webhooks, audit export, organization deletion) does not run"
	switch h, err := backup.ReadHold(in.Config.DataDir); {
	case err != nil:
		c.Detail = "the restore hold cannot be read, so the installation stays held: " + off
	case h == nil:
		return Check{}, false
	default:
		c.Detail = fmt.Sprintf("restored from the archive %s at %s and held: %s", h.ArchiveID, h.RestoredAt, off)
	}
	return c, true
}

func custodyCheck(in Inputs) Check {
	c := Check{ID: "custody.attestations", Title: "Off-host recovery key copies (operator attestation)", Class: Advisory}
	remedy := "Store the Root KEK and the backup key off this host, then record it: `varlatchd admin custody attest --key <root-kek|backup-key> --method <how>`"
	live := in.Live
	switch {
	case live == nil:
		c.Status, c.Detail = Unknown, notRunning
		return c
	case live.Custody == nil:
		c.Status, c.Detail = Unknown, "attestations could not be read"
		if live.CustodyError != "" {
			c.Detail += ": " + oneLine(live.CustodyError)
		}
		return c
	}
	var problems, claims []string
	for _, key := range custody.Keys {
		a := live.Custody.Attestations[key]
		if a == nil {
			if key == "root-kek" {
				problems = append(problems, fmt.Sprintf("no attestation for Root KEK version %d", live.Custody.RootKEKVersion))
			} else {
				problems = append(problems, "no attestation for the backup key")
			}
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, a.At)
		if err == nil && in.Now().Sub(at) > CustodyMaxAge {
			problems = append(problems, fmt.Sprintf("%s attested %d days ago (%s): confirm again", key, int(in.Now().Sub(at).Hours()/24), a.Method))
			continue
		}
		claims = append(claims, fmt.Sprintf("%s attested %s (%s)", key, firstN(a.At, 10), a.Method))
	}
	if len(problems) > 0 {
		c.Status, c.Detail, c.Remedy = Fail, strings.Join(append(problems, claims...), "; "), remedy
		return c
	}
	c.Status, c.Detail = Pass, strings.Join(claims, "; ")
	return c
}

func firstN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// oneLine is s as one line of at most 300 bytes.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut-- // never inside a character
		}
		s = s[:cut] + "…"
	}
	return s
}
