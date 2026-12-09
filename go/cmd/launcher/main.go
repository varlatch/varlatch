// SPDX-License-Identifier: AGPL-3.0-or-later

// Command launcher is the single-container image's PID 1 supervisor, sandbox
// stub, shim, health probe, and status reporter (ADR-0076 slices L1 + L2a).
//
// Multi-call by argv[0]:
//
//   - launcher serve [--config <file>]   verify the release (seed or recorded
//     current), enforce the Landlock sandbox and runtime volume rules, bind
//     the read-only health/status socket, and supervise varlatchd over the
//     private channel as PID 1.
//   - launcher health                    query the running launcher's health
//     socket and exit 0 (healthy) or 1 (unhealthy).
//   - launcher status [--json]           print mode, sandbox, runtime volume,
//     record summary, child state, and any refusal with what to do.
//   - launcher restore [--config <file>] <opID>  with the container stopped,
//     restore the pre-upgrade snapshot for <opID> using its verified release,
//     rewrite record.current under the exclusive lock, mark the restored-from
//     release undone, and preserve the floor and history.
//   - launcher version | --launcher-version  print the launcher's version (and
//     whether the seed is unsigned).
//   - launcher __sandbox-exec ...        internal child stub mode: apply
//     Landlock, close extra descriptors, and execveat the verified binary fd.
//   - launcher <other args...>           forward to the verified active
//     varlatchd unchanged (e.g. `docker run IMAGE --version` or `admin ...`),
//     taking the operation lock shared if the runtime volume is mounted.
//   - varlatchd ...                      shim: take the operation lock shared
//     (if mounted), verify the active release's varlatchd, and execveat it
//     keeping the lock descriptor open across the exec.
//   - varlatch ...                       shim: same for the varlatch CLI.
//
// The launcher does not open the database, does not read keys, and opens no
// outbound network connection.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/config"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 64
	exitConfig = 78

	defaultSeedDir             = "/opt/varlatch/seed"
	defaultOptDir              = "/opt/varlatch"
	defaultTrustedRoot         = "/opt/varlatch/trusted_root.json"
	defaultRuntimeDir          = managedbackup.ContainerRuntimeDir
	defaultDataDir             = managedbackup.ContainerDataDir
	defaultConfDir             = managedbackup.ContainerConfDir
	defaultKeysDir             = managedbackup.ContainerKeysDir
	defaultStopGrace           = 20 * time.Second
	defaultChannelStartTimeout = 30 * time.Second
	defaultHealthPollInterval  = 5 * time.Second
	defaultAdminStepTimeout    = 30 * time.Second
	maxAdminStepOutput         = 256 << 10

	envReleasesAdopt      = "VARLATCH_RELEASES_ADOPT"
	envReleasesAccept     = "VARLATCH_RELEASES_ACCEPT"
	envReleasesPrerelease = "VARLATCH_RELEASES_PRERELEASE"
)

// Paths holds the filesystem paths, runtime settings, and test seams the
// launcher reads. Tests replace these to run without touching container paths.
type Paths struct {
	SeedDir              string
	OptDir               string
	TrustedRoot          string
	RuntimeDir           string
	DataDir              string
	ConfDir              string
	KeysDir              string
	ConfPath             string
	Arch                 string
	MinFloor             string
	LauncherVersion      string
	StopGrace            time.Duration
	ChannelStartTimeout  time.Duration
	HealthPollInterval   time.Duration
	Deadlines            PhaseDeadlines
	HealthSocketOverride string
	// Stdio is inherited by supervised children; nil entries fall back to
	// os.Stdin, os.Stdout, os.Stderr.
	Stdio [3]*os.File

	// Optional overrides for tests (nil in production).
	StubExeOverride         string
	StubPrefixArgs          []string
	ProbeLandlock           func(sandboxPolicy) launcherchan.SandboxStatus
	CheckRuntimeVolume      func(runtimeDir, dataDir string) launcherchan.RuntimeStatus
	Env                     func(string) string
	Now                     func() time.Time
	KillOtherProcesses      func(childPID int) error
	CrashHook               func(point string) bool
	Snapshotter             Snapshotter
	Engine                  opEngine
	ChildStarter            childStarter
	SyncRecordFile          func(path string) error
	SyncRecordDir           func(dir string) error
	FreeSpace               func(path string) (uint64, error)
	DurabilityRetryInterval time.Duration
	RequestRescanInterval   time.Duration
	// ExitOnRefusal makes runServe return exitConfig immediately after
	// recording a refusal instead of staying alive in waitRefused (tests).
	ExitOnRefusal bool
	// DisableSystemRuntimeInSandbox omits read-only system runtime files from
	// the Landlock ruleset when testing strict path denial (tests).
	DisableSystemRuntimeInSandbox bool
	// TUFRoot and TUFRepoURL override the built-in Sigstore TUF root and mirror
	// URL in unit tests (never set in production).
	TUFRoot    []byte
	TUFRepoURL string
}

func defaultPaths() Paths {
	return Paths{
		SeedDir:             defaultSeedDir,
		OptDir:              defaultOptDir,
		TrustedRoot:         defaultTrustedRoot,
		RuntimeDir:          defaultRuntimeDir,
		DataDir:             defaultDataDir,
		ConfDir:             defaultConfDir,
		KeysDir:             defaultKeysDir,
		ConfPath:            config.DefaultPath,
		Arch:                runtime.GOARCH,
		MinFloor:            BuiltinMinimumFloor,
		LauncherVersion:     buildinfo.LauncherVersion,
		StopGrace:           defaultStopGrace,
		ChannelStartTimeout: defaultChannelStartTimeout,
		HealthPollInterval:  defaultHealthPollInterval,
	}
}

func (p Paths) withDefaults(confPath string) Paths {
	if p.Arch == "" {
		p.Arch = runtime.GOARCH
	}
	if p.StopGrace <= 0 {
		p.StopGrace = defaultStopGrace
	}
	if p.ChannelStartTimeout <= 0 {
		p.ChannelStartTimeout = defaultChannelStartTimeout
	}
	if p.HealthPollInterval <= 0 {
		p.HealthPollInterval = defaultHealthPollInterval
	}
	if p.ConfPath == "" {
		p.ConfPath = config.DefaultPath
	}
	if p.DataDir == "" {
		p.DataDir = defaultDataDir
	}
	if p.KeysDir == "" {
		p.KeysDir = defaultKeysDir
	}
	if p.OptDir == "" {
		if p.SeedDir != "" {
			p.OptDir = filepath.Dir(p.SeedDir)
		} else {
			p.OptDir = defaultOptDir
		}
	}
	if p.ConfDir == "" {
		if confPath != "" {
			p.ConfDir = filepath.Dir(confPath)
		} else {
			p.ConfDir = defaultConfDir
		}
	}
	if p.MinFloor == "" {
		p.MinFloor = BuiltinMinimumFloor
	}
	if p.LauncherVersion == "" {
		p.LauncherVersion = buildinfo.LauncherVersion
	}
	return p
}

func (p Paths) getenv(key string) string {
	if p.Env != nil {
		return p.Env(key)
	}
	return os.Getenv(key)
}

func (p Paths) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p Paths) probeSandbox(policy sandboxPolicy) launcherchan.SandboxStatus {
	if p.ProbeLandlock != nil {
		return p.ProbeLandlock(policy)
	}
	return probeLandlock(policy)
}

func (p Paths) checkRuntime() launcherchan.RuntimeStatus {
	if p.CheckRuntimeVolume != nil {
		return p.CheckRuntimeVolume(p.RuntimeDir, p.DataDir)
	}
	return checkRuntimeVolume(p.RuntimeDir, p.DataDir)
}

func (p Paths) freeSpace(path string) (uint64, error) {
	if p.FreeSpace != nil {
		return p.FreeSpace(path)
	}
	return freeSpaceBytes(path)
}

func (p Paths) sandboxPolicy(required bool) sandboxPolicy {
	return sandboxPolicy{
		DataDir:              p.DataDir,
		ConfDir:              p.ConfDir,
		KeysDir:              p.KeysDir,
		OptDir:               p.OptDir,
		RuntimeDir:           p.RuntimeDir,
		Required:             required,
		IncludeSystemRuntime: !p.DisableSystemRuntimeInSandbox,
	}
}

func main() {
	os.Exit(run(os.Args, defaultPaths(), os.Stdout, os.Stderr))
}

func run(argv []string, paths Paths, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "launcher: missing argv[0]")
		return exitUsage
	}
	paths = paths.withDefaults(paths.ConfPath)

	switch filepath.Base(argv[0]) {
	case "varlatchd":
		return runShim(paths, "varlatchd", argv, stderr)
	case "varlatch":
		return runShim(paths, "varlatch", argv, stderr)
	case "launcher":
		return runLauncher(paths, argv[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "launcher: unknown invocation name %q (expected launcher, varlatchd, or varlatch)\n", argv[0])
		return exitUsage
	}
}

func runLauncher(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: launcher serve [--config <file>] | launcher health | launcher status [--json] | launcher restore [--config <file>] <opID> | launcher clear-undone <version> | launcher clear-accept <version> | launcher version | launcher <varlatchd args...>")
		return exitUsage
	}
	switch args[0] {
	case sandboxSubcommand:
		return runSandboxStub(args[1:], stderr)
	case "health":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "Usage: launcher health")
			return exitUsage
		}
		return runHealth(paths, stdout, stderr)
	case "status":
		return runStatus(paths, args[1:], stdout, stderr)
	case "restore":
		return runRestore(paths, args[1:], stdout, stderr)
	case "clear-undone":
		return runClearUndone(paths, args[1:], stdout, stderr)
	case "clear-accept":
		return runClearAccept(paths, args[1:], stdout, stderr)
	case "dev-op":
		return runDevOp(paths, args[1:], stdout, stderr)
	case "version", "--launcher-version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "Usage: launcher version")
			return exitUsage
		}
		return runVersion(paths, stdout, stderr)
	case "serve":
		return runServe(paths, args, stdout, stderr)
	default:
		// Forward all other arguments (including `--version` and `admin ...`)
		// unchanged to the verified active varlatchd so `docker run IMAGE ...`
		// preserves existing container behavior.
		return runOneOff(paths, args, stderr)
	}
}

func runVersion(paths Paths, stdout, stderr io.Writer) int {
	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitConfig
	}
	if unsigned {
		fmt.Fprintf(stdout, "launcher %s (unsigned)\n", paths.LauncherVersion)
		return exitOK
	}
	fmt.Fprintf(stdout, "launcher %s\n", paths.LauncherVersion)
	return exitOK
}

// configPathFromArgs extracts --config <path> (or --config=<path>) from args,
// falling back to defaultPath.
func configPathFromArgs(args []string, defaultPath string) string {
	path := defaultPath
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			path = args[i+1]
			i++
			continue
		}
		if v, ok := strings.CutPrefix(args[i], "--config="); ok {
			path = v
		}
	}
	return path
}

// loadReleasesMode reads only the `releases` key of confPath using
// go/server/config's parser. Absent or "pinned" returns ReleasesPinned;
// "managed" returns ReleasesManaged; any other value is refused.
func loadReleasesMode(confPath string) (string, error) {
	mode, err := config.LoadReleases(confPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return config.ReleasesPinned, nil
		}
		return "", fmt.Errorf("reading releases mode from %s: %w", confPath, err)
	}
	switch mode {
	case "", config.ReleasesPinned:
		return config.ReleasesPinned, nil
	case config.ReleasesManaged:
		return config.ReleasesManaged, nil
	default:
		return "", fmt.Errorf("unsupported releases mode %q in %s", mode, confPath)
	}
}

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil)).With("component", "launcher")
}

// startDecision describes the evaluated outcome of mode × record × ADOPT ×
// sandbox × runtime volume before any child starts.
type startDecision struct {
	mode            string
	acceptEnv       string
	sandbox         launcherchan.SandboxStatus
	runtime         launcherchan.RuntimeStatus
	record          *Record
	recordSummary   *launcherchan.RecordSummary
	seed            *verifiedSeed
	target          *verifiedSeed // verified binary to execute (seed or recorded current)
	seedNotice      string
	warnings        []string
	sandboxRequired bool
	channelRequired bool
	needsRecovery   bool
	refusal         *launcherchan.RefusalStatus
	stayRefused     bool // true for managed or record-backed refusals (Decision 3/5)
}

func (d *startDecision) closeFiles() {
	if d.target != nil && d.target.file != nil {
		_ = d.target.file.Close()
		d.target.file = nil
	}
	if d.seed != nil && d.seed.file != nil {
		_ = d.seed.file.Close()
		d.seed.file = nil
	}
}

// evaluateStart decides whether and what to run, performing adoption when
// requested in managed mode with no record.
func evaluateStart(paths Paths, confPath string, dataDir *dataDirHandle, log *slog.Logger) *startDecision {
	paths = paths.withDefaults(confPath)
	d := &startDecision{}

	mode, err := loadReleasesMode(confPath)
	if err != nil {
		d.mode = "unknown"
		d.refusal = &launcherchan.RefusalStatus{
			Code:   "invalid-mode",
			Reason: err.Error(),
			Remedy: "Set `releases = pinned` or `releases = managed` (or omit `releases`) in " + confPath + ".",
		}
		return d
	}
	d.mode = mode

	// Inspect runtime volume and record.json.
	d.runtime = paths.checkRuntime()
	rec, recErr := readRecord(paths.RuntimeDir, paths.LauncherVersion)
	d.record = rec
	d.recordSummary = summarizeRecord(rec, recErr)

	adopt := strings.TrimSpace(paths.getenv(envReleasesAdopt))
	accept := strings.TrimSpace(paths.getenv(envReleasesAccept))
	d.acceptEnv = accept
	recordPresent := rec != nil || recErr != nil

	// Sandbox is required whenever mode is managed OR a record exists (Decision 2 & 3).
	// Probe only checks kernel ABI and ruleset creation; sandbox.Active remains
	// false until the child stub confirms landlock_restrict_self succeeded.
	d.sandboxRequired = (mode == config.ReleasesManaged) || recordPresent
	pol := paths.sandboxPolicy(d.sandboxRequired)
	d.sandbox = paths.probeSandbox(pol)
	d.sandbox.Required = d.sandboxRequired
	d.sandbox.Active = false

	// Best-effort read of the seed for version/signing metadata.
	seedMeta, seedErr := verifySeed(paths, "")
	if seedErr == nil {
		d.seed = seedMeta
	}

	if d.sandboxRequired {
		d.stayRefused = true
	}

	// --- Case 1: mode == pinned, no record ---
	if mode == config.ReleasesPinned && !recordPresent {
		if adopt != "" {
			d.warnings = append(d.warnings, fmt.Sprintf("%s=%q is ignored in pinned mode; remove it from the container environment", envReleasesAdopt, adopt))
		}
		if accept != "" {
			d.warnings = append(d.warnings, fmt.Sprintf("%s=%q is ignored in pinned mode; remove it from the container environment", envReleasesAccept, accept))
		}
		if seedErr != nil {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "seed-verification-failed",
				Reason: "seed verification failed: " + seedErr.Error(),
				Remedy: "Redeploy a valid, signed Varlatch container image.",
			}
			return d
		}
		target, err := verifySeed(paths, "varlatchd")
		if err != nil {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "seed-verification-failed",
				Reason: "seed verification failed: " + err.Error(),
				Remedy: "Redeploy a valid, signed Varlatch container image.",
			}
			return d
		}
		d.target = target
		d.channelRequired = false
		return d
	}

	// --- Sandbox ABI >= 3 gate (required for both managed and pinned-with-record) ---
	if !d.sandbox.Available || d.sandbox.ABI < requiredLandlockABI {
		reason := d.sandbox.Reason
		if reason == "" {
			reason = fmt.Sprintf("Landlock ABI %d is below required ABI %d", d.sandbox.ABI, requiredLandlockABI)
		}
		var remedy string
		if mode == config.ReleasesPinned && recordPresent {
			remedy = "Restore Landlock ABI 3+ on the host (Linux 6.2+ with landlock LSM and Docker Engine 23.0+), or unmount /var/lib/varlatch-runtime accepting that its floor and release history will be lost."
		} else {
			remedy = "Switch `releases = pinned` in " + confPath + ", or run on Linux 6.2+ with Landlock LSM enabled and Docker Engine 23.0+."
		}
		d.sandbox.Active = false
		d.sandbox.Reason = reason
		d.refusal = &launcherchan.RefusalStatus{
			Code:   "sandbox-unavailable",
			Reason: fmt.Sprintf("cannot establish Landlock ABI %d sandbox: %s", requiredLandlockABI, reason),
			Remedy: remedy,
		}
		return d
	}

	// --- Runtime volume separation/writability/exec/fsync gate (required whenever mode is managed OR a record exists) ---
	if d.runtime.Mounted && d.runtime.Separate && d.runtime.Writable && d.runtime.Executable && d.runtime.Reason == "" {
		syncDir := paths.SyncRecordDir
		if syncDir == nil {
			syncDir = fsyncDir
		}
		if err := syncDir(paths.RuntimeDir); err != nil {
			d.runtime.Reason = fmt.Sprintf("%s does not support directory fsync (required for durable release records): %v", paths.RuntimeDir, err)
		}
	}
	if !d.runtime.Mounted || !d.runtime.Separate || !d.runtime.Writable || !d.runtime.Executable || d.runtime.Reason != "" {
		reason := d.runtime.Reason
		if reason == "" {
			reason = "runtime volume /var/lib/varlatch-runtime is not ready"
		}
		var prefix, remedy string
		if mode == config.ReleasesPinned && recordPresent {
			prefix = "pinned mode with a managed record refused: "
			remedy = "Mount a separate, writable, executable volume at /var/lib/varlatch-runtime (separate from /var/lib/varlatch), or unmount /var/lib/varlatch-runtime accepting that its floor and release history will be lost."
		} else {
			prefix = "managed mode refused: "
			remedy = "Mount a separate, writable, executable volume at /var/lib/varlatch-runtime (for example `-v varlatch-runtime:/var/lib/varlatch-runtime`), or set `releases = pinned` in " + confPath + "."
		}
		d.refusal = &launcherchan.RefusalStatus{
			Code:   "runtime-volume-invalid",
			Reason: prefix + reason,
			Remedy: remedy,
		}
		return d
	}

	// --- Unusable record refuses in BOTH pinned and managed modes (never fall back to seed) ---
	if recErr != nil {
		d.refusal = &launcherchan.RefusalStatus{
			Code:   recErr.code,
			Reason: recErr.reason,
			Remedy: recErr.remedy,
		}
		return d
	}

	// --- Case 2: mode == pinned, usable record (Decision 2: pinned on a managed installation's volumes) ---
	if mode == config.ReleasesPinned && rec != nil {
		if adopt != "" {
			d.warnings = append(d.warnings, fmt.Sprintf("%s=%q is ignored because a record already exists; remove it from the container environment", envReleasesAdopt, adopt))
		}
		if accept != "" {
			d.warnings = append(d.warnings, fmt.Sprintf("%s=%q is ignored in pinned mode; remove it from the container environment", envReleasesAccept, accept))
		}
		// Decision 2 / S4: in pinned mode with an in-progress operation, check
		// that the image seed matches the release recovery will start BEFORE
		// recovery starts any server (rec.Current for upgrade/rollback, op.To
		// for an interrupted restore at PhaseRestored/PhaseCommitted; at
		// PhaseRestoring recovery starts no server and always blocks).
		if rec.Operation != nil {
			if rec.Operation.Kind == OpKindRestore && rec.Operation.Phase == PhaseRestoring {
				d.needsRecovery = true
				d.channelRequired = true
				return d
			}
			wantRel := rec.Current
			restoreOpID := ""
			if rec.Operation.Kind == OpKindRestore {
				restoreOpID = rec.Operation.SnapshotOperationID
				if rec.Operation.Phase == PhaseRestored && rec.Operation.ToRelease != nil {
					wantRel = rec.Operation.ToRelease
				}
			}
			if seedErr != nil {
				remedy := "Deploy the image whose seed is " + wantRel.Version + "."
				if restoreOpID != "" {
					remedy = fmt.Sprintf("Deploy the image whose seed is %s, or stop the container and re-run `launcher restore %s`.", wantRel.Version, restoreOpID)
				}
				d.refusal = &launcherchan.RefusalStatus{
					Code:   "seed-verification-failed",
					Reason: "seed verification failed: " + seedErr.Error(),
					Remedy: remedy,
				}
				return d
			}
			if !releaseFilesMatch(seedMeta, wantRel) {
				var reason, remedy string
				if restoreOpID != "" {
					reason = fmt.Sprintf("pinned mode with an interrupted restore to %s requires the image seed (%s) to match restore target (%s) in version and binary hashes",
						wantRel.Version, seedMeta.version, wantRel.Version)
					remedy = fmt.Sprintf("Deploy the image whose seed is %s with matching binaries, set `releases = managed` in %s, or stop the container and re-run `launcher restore %s`.",
						wantRel.Version, confPath, restoreOpID)
				} else {
					cmp, ok := release.CompareVersions(seedMeta.version, wantRel.Version)
					if ok && cmp > 0 {
						remedy = fmt.Sprintf("Deploy the image whose seed is %s, or set `releases = managed` in %s (where a newer seed is an image operation).", wantRel.Version, confPath)
					} else {
						remedy = fmt.Sprintf("Deploy the image whose seed is %s with matching binaries, or set `releases = managed` in %s.", wantRel.Version, confPath)
					}
					reason = fmt.Sprintf("pinned mode with a managed record requires the image seed (%s) to match recorded current (%s) in version and binary hashes", seedMeta.version, wantRel.Version)
				}
				d.refusal = &launcherchan.RefusalStatus{
					Code:   "pinned-seed-mismatch",
					Reason: reason,
					Remedy: remedy,
				}
				return d
			}
			d.needsRecovery = true
			d.channelRequired = true
			return d
		}
		// Verify that the recorded current itself still verifies (and respects unsigned rule, floor, and minimumLauncher).
		recCheck, err := verifyRecordedRelease(paths, rec, "varlatchd")
		if err != nil {
			d.recordSummary.Usable = false
			d.recordSummary.Reason = err.Error()
			if errors.Is(err, errMinimumLauncher) {
				d.refusal = &launcherchan.RefusalStatus{
					Code:   "minimum-launcher",
					Reason: err.Error(),
					Remedy: "Update the image to a release whose launcher satisfies minimumLauncher using the verified digest in varlatchd-image.txt or the Release tab.",
				}
				return d
			}
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "record-unverified",
				Reason: "recorded current release failed verification: " + err.Error(),
				Remedy: "Inspect /var/lib/varlatch-runtime or re-adopt with a clean runtime volume.",
			}
			return d
		}
		_ = recCheck.file.Close()

		if seedErr != nil {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "seed-verification-failed",
				Reason: "seed verification failed: " + seedErr.Error(),
				Remedy: "Deploy the image whose seed is " + rec.Current.Version + ".",
			}
			return d
		}
		if !releaseFilesMatch(seedMeta, rec.Current) {
			cmp, ok := release.CompareVersions(seedMeta.version, rec.Current.Version)
			var remedy string
			if ok && cmp > 0 {
				remedy = fmt.Sprintf("Deploy the image whose seed is %s, or set `releases = managed` in %s (where a newer seed is an image operation).", rec.Current.Version, confPath)
			} else {
				remedy = fmt.Sprintf("Deploy the image whose seed is %s with matching binaries, or set `releases = managed` in %s.", rec.Current.Version, confPath)
			}
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "pinned-seed-mismatch",
				Reason: fmt.Sprintf("pinned mode with a managed record requires the image seed (%s) to match recorded current (%s) in version and binary hashes", seedMeta.version, rec.Current.Version),
				Remedy: remedy,
			}
			return d
		}
		target, err := verifySeed(paths, "varlatchd")
		if err != nil {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "seed-verification-failed",
				Reason: "seed verification failed: " + err.Error(),
				Remedy: "Redeploy the image whose seed is " + rec.Current.Version + ".",
			}
			return d
		}
		d.target = target
		d.channelRequired = true
		return d
	}

	// --- Case 3: mode == managed ---
	// Runtime volume was already verified above.

	// --- Case 3a: mode == managed, no record -> requires explicit adoption (Decision 9) ---
	if rec == nil {
		if adopt == "" {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "adoption-required",
				Reason: "managed mode has no record in /var/lib/varlatch-runtime/record.json; no record always requires explicit adoption",
				Remedy: "For a new installation with an empty data directory, set VARLATCH_RELEASES_ADOPT=new once. For an existing installation (or after losing the runtime volume), set VARLATCH_RELEASES_ADOPT=seed once. Remove VARLATCH_RELEASES_ADOPT after startup.",
			}
			return d
		}
		if adopt != "new" && adopt != "seed" {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "adoption-invalid",
				Reason: fmt.Sprintf("invalid %s=%q (expected \"new\" or \"seed\")", envReleasesAdopt, adopt),
				Remedy: "Set VARLATCH_RELEASES_ADOPT=new for a fresh empty data directory, or VARLATCH_RELEASES_ADOPT=seed to adopt an existing database.",
			}
			return d
		}
		adopted, refusal := performAdoption(paths, confPath, adopt, dataDir, log)
		if refusal != nil {
			d.refusal = refusal
			return d
		}
		rec = adopted
		d.record = rec
		d.recordSummary = summarizeRecord(rec, nil)
		// Re-verify seed metadata if not already loaded.
		if d.seed == nil {
			if sm, err := verifySeed(paths, ""); err == nil {
				d.seed = sm
			}
		}
	} else if adopt != "" {
		d.warnings = append(d.warnings, fmt.Sprintf("%s=%q is ignored because a record already exists; remove it from the container environment", envReleasesAdopt, adopt))
	}
	if accept != "" {
		if !release.ValidVersion(accept) {
			d.warnings = append(d.warnings, fmt.Sprintf("%s=%q is not a valid release version and will be refused for irreversible upgrades", envReleasesAccept, accept))
		} else if used := findAcceptedUse(rec, accept); used != nil {
			d.warnings = append(d.warnings, fmt.Sprintf("%s=%s was already used (operation %s); remove it from the container environment", envReleasesAccept, accept, orNone(used.OperationID)))
		}
	}

	// --- Case 3b: mode == managed, usable record ---
	if rec.Operation != nil {
		d.needsRecovery = true
		d.channelRequired = true
		return d
	}
	// Compare image seed against recorded current and report newer/older seed.
	if d.seed != nil {
		if cmp, ok := release.CompareVersions(d.seed.version, rec.Current.Version); ok {
			if cmp > 0 {
				d.seedNotice = fmt.Sprintf("image seed %s is newer than recorded current %s (image operations are not yet supported by this launcher)", d.seed.version, rec.Current.Version)
			} else if cmp < 0 {
				d.seedNotice = fmt.Sprintf("image seed %s is older than recorded current %s and is ignored", d.seed.version, rec.Current.Version)
			}
		}
	}

	target, err := verifyRecordedRelease(paths, rec, "varlatchd")
	if err != nil {
		d.recordSummary.Usable = false
		d.recordSummary.Reason = err.Error()
		if errors.Is(err, errMinimumLauncher) {
			d.refusal = &launcherchan.RefusalStatus{
				Code:   "minimum-launcher",
				Reason: err.Error(),
				Remedy: "Update the image to a release whose launcher satisfies minimumLauncher using the verified digest in varlatchd-image.txt or the Release tab.",
			}
			return d
		}
		d.refusal = &launcherchan.RefusalStatus{
			Code:   "record-unverified",
			Reason: "recorded current release failed verification: " + err.Error(),
			Remedy: "Do not fall back to the seed automatically; inspect /var/lib/varlatch-runtime or replace the runtime volume and adopt with VARLATCH_RELEASES_ADOPT=seed.",
		}
		return d
	}
	d.target = target
	d.channelRequired = true
	return d
}

// performAdoption executes Decision 9 adoption (`new` or `seed`), copies the
// verified seed into releases/<version>/, and writes record.json atomically.
func performAdoption(paths Paths, confPath, adopt string, dataDir *dataDirHandle, log *slog.Logger) (*Record, *launcherchan.RefusalStatus) {
	opLock, err := acquireExclusiveOpLock(paths.RuntimeDir)
	if err != nil {
		return nil, &launcherchan.RefusalStatus{
			Code:   "adoption-lock-failed",
			Reason: "taking exclusive operation lock for adoption: " + err.Error(),
			Remedy: "Wait for any running command holding /var/lib/varlatch-runtime/operation.lock to finish, then restart.",
		}
	}
	defer opLock.Close()

	if adopt == "new" {
		if dataDir == nil {
			return nil, &launcherchan.RefusalStatus{
				Code:   "adoption-data-unreadable",
				Reason: fmt.Sprintf("cannot inspect data directory %s for VARLATCH_RELEASES_ADOPT=new", paths.DataDir),
				Remedy: "Verify /var/lib/varlatch is mounted and readable by uid 65532.",
			}
		}
		empty, err := dataDir.isEmpty()
		if err != nil {
			return nil, &launcherchan.RefusalStatus{
				Code:   "adoption-data-unreadable",
				Reason: "checking whether data directory is empty: " + err.Error(),
				Remedy: "Check permissions on /var/lib/varlatch.",
			}
		}
		if !empty {
			return nil, &launcherchan.RefusalStatus{
				Code:   "adoption-not-empty",
				Reason: fmt.Sprintf("VARLATCH_RELEASES_ADOPT=new refused because data directory %s is not empty", paths.DataDir),
				Remedy: "Use VARLATCH_RELEASES_ADOPT=seed to adopt an existing installation, or start with an empty data directory.",
			}
		}
	}

	// Verify seed (and keep open varlatchd fd for ADOPT=seed's sandboxed schema check).
	seed, err := verifySeed(paths, "varlatchd")
	if err != nil {
		return nil, &launcherchan.RefusalStatus{
			Code:   "seed-verification-failed",
			Reason: "cannot adopt: seed verification failed: " + err.Error(),
			Remedy: "Deploy a valid, signed Varlatch container image.",
		}
	}
	defer func() {
		if seed.file != nil {
			_ = seed.file.Close()
		}
	}()

	if err := checkMinimumLauncher(seed.minimumLauncher, paths.LauncherVersion); err != nil {
		return nil, &launcherchan.RefusalStatus{
			Code:   "adoption-minimum-launcher",
			Reason: "cannot adopt seed " + seed.version + ": " + err.Error(),
			Remedy: "Update the image to a release whose launcher is at least " + seed.minimumLauncher + ".",
		}
	}

	// Compute floor = max(built-in minimum, seed's securityFloor if present).
	floor, err := computeFloor(paths.MinFloor, derefString(seed.manifest.SecurityFloor))
	if err != nil {
		return nil, &launcherchan.RefusalStatus{
			Code:   "adoption-floor-error",
			Reason: "computing release floor: " + err.Error(),
			Remedy: "Deploy a supported Varlatch launcher image.",
		}
	}
	if cmp, ok := release.CompareVersions(seed.version, floor); !ok || cmp < 0 {
		return nil, &launcherchan.RefusalStatus{
			Code:   "adoption-below-floor",
			Reason: fmt.Sprintf("cannot adopt seed %s: below minimum floor %s", seed.version, floor),
			Remedy: "Deploy an image at or above " + floor + ".",
		}
	}

	if adopt == "seed" {
		if refusal := checkSeedOpensDatabase(paths, confPath, seed, log); refusal != nil {
			return nil, refusal
		}
	}

	recorded, err := publishSeedToRuntime(paths, seed)
	if err != nil {
		return nil, &launcherchan.RefusalStatus{
			Code:   "adoption-publish-failed",
			Reason: "publishing seed into runtime volume: " + err.Error(),
			Remedy: "Check free space and permissions on /var/lib/varlatch-runtime.",
		}
	}

	rec := &Record{
		Format:   RecordFormat,
		Launcher: paths.LauncherVersion,
		Current:  recorded,
		Floor:    floor,
	}
	if err := writeRecordDurably(paths.RuntimeDir, rec, paths.LauncherVersion, nil); err != nil {
		return nil, &launcherchan.RefusalStatus{
			Code:   "adoption-record-failed",
			Reason: "writing record.json: " + err.Error(),
			Remedy: "Check free space and permissions on /var/lib/varlatch-runtime.",
		}
	}
	log.Info("adopted seed release into runtime volume",
		"adopt", adopt,
		"version", rec.Current.Version,
		"floor", rec.Floor,
		"signed", rec.Current.Verification.Signed,
	)
	return rec, nil
}

type schemaStatusJSON struct {
	Binary struct {
		SchemaVersion  int64 `json:"schemaVersion"`
		CompatibleFrom int64 `json:"compatibleFrom"`
	} `json:"binary"`
	Database *struct {
		SchemaVersion  int64 `json:"schemaVersion"`
		CompatibleFrom int64 `json:"compatibleFrom"`
	} `json:"database"`
	Opens        bool `json:"opens"`
	NeedsUpgrade bool `json:"needsUpgrade"`
}

// checkSeedOpensDatabase runs the verified seed's `admin schema status --json`
// under the required Landlock sandbox and refuses when a migration would be
// needed or the seed cannot open the database as it is (ADR-0076 Decision 9).
func checkSeedOpensDatabase(paths Paths, confPath string, seed *verifiedSeed, log *slog.Logger) *launcherchan.RefusalStatus {
	ctx, cancel := context.WithTimeout(context.Background(), defaultAdminStepTimeout)
	defer cancel()

	argv := []string{"/opt/varlatch/varlatchd", "admin", "schema", "status", "--json", "--config", confPath}
	policy := paths.sandboxPolicy(true)
	stdout, stderr, exitCode, err := runSandboxedCommand(ctx, paths, seed.file, argv, os.Environ(), policy, maxAdminStepOutput)
	if err != nil {
		return &launcherchan.RefusalStatus{
			Code:   "adoption-schema-check-failed",
			Reason: fmt.Sprintf("running seed admin schema status failed: %v", err),
			Remedy: "Inspect the container logs and ensure /etc/varlatch/varlatchd.conf, /keys, and /var/lib/varlatch are readable.",
		}
	}
	if exitCode != 0 {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(stdout))
		}
		return &launcherchan.RefusalStatus{
			Code:   "adoption-schema-check-failed",
			Reason: fmt.Sprintf("seed admin schema status exited %d: %s", exitCode, detail),
			Remedy: "Fix the configuration or database error before adopting with VARLATCH_RELEASES_ADOPT=seed.",
		}
	}

	var st schemaStatusJSON
	if err := json.Unmarshal(stdout, &st); err != nil {
		return &launcherchan.RefusalStatus{
			Code:   "adoption-schema-check-failed",
			Reason: fmt.Sprintf("parsing seed admin schema status output: %v", err),
			Remedy: "Ensure the image seed is a supported Varlatch release.",
		}
	}
	if st.Database == nil {
		return &launcherchan.RefusalStatus{
			Code:   "adoption-no-database",
			Reason: "VARLATCH_RELEASES_ADOPT=seed found no database in " + paths.DataDir,
			Remedy: "For a fresh installation with an empty data directory, set VARLATCH_RELEASES_ADOPT=new instead; otherwise check that your data volume is mounted at /var/lib/varlatch.",
		}
	}
	if st.NeedsUpgrade {
		return &launcherchan.RefusalStatus{
			Code:   "adoption-schema-upgrade-needed",
			Reason: fmt.Sprintf("seed %s (schema %d) would require a schema migration on database schema %d; adoption does not migrate schemas", seed.version, st.Binary.SchemaVersion, st.Database.SchemaVersion),
			Remedy: "Deploy the image in `pinned` mode first (or upgrade the database schema for this release), then switch to `releases = managed` with VARLATCH_RELEASES_ADOPT=seed.",
		}
	}
	if !st.Opens {
		return &launcherchan.RefusalStatus{
			Code:   "adoption-schema-incompatible",
			Reason: fmt.Sprintf("seed %s (schema %d) cannot open database schema %d (compatible from %d)", seed.version, st.Binary.SchemaVersion, st.Database.SchemaVersion, st.Database.CompatibleFrom),
			Remedy: "Deploy an image whose seed release can open this database schema before adopting.",
		}
	}
	log.Info("adoption schema check passed",
		"seedVersion", seed.version,
		"binarySchema", st.Binary.SchemaVersion,
		"databaseSchema", st.Database.SchemaVersion,
	)
	return nil
}

func runServe(paths Paths, args []string, stdout, stderr io.Writer) int {
	log := newLogger(stdout)
	fail := func(code int, msg string, attrs ...any) int {
		log.Error(msg, attrs...)
		fmt.Fprintf(stderr, "launcher: %s\n", msg)
		return code
	}

	if err := disableDumps(); err != nil {
		return fail(exitFail, "could not set PR_SET_DUMPABLE to 0: "+err.Error())
	}

	confPath := configPathFromArgs(args[1:], paths.ConfPath)
	paths = paths.withDefaults(confPath)

	// Open the data directory once for hostile-path I/O (Decision 3).
	var dataDir *dataDirHandle
	if dh, err := openDataDir(paths.DataDir); err == nil {
		dataDir = dh
		defer dataDir.Close()
	}

	dec := evaluateStart(paths, confPath, dataDir, log)
	defer dec.closeFiles()

	seedVer := ""
	signed := false
	if dec.seed != nil {
		seedVer = dec.seed.version
		signed = dec.seed.signed
	}
	if dec.target != nil {
		signed = dec.target.signed
	}

	for _, w := range dec.warnings {
		log.Warn(w, "mode", dec.mode)
	}
	if dec.seedNotice != "" {
		log.Info(dec.seedNotice, "mode", dec.mode)
	}

	if dec.refusal != nil {
		rep := HealthReport{
			Healthy:         false,
			State:           "refused",
			LauncherVersion: paths.LauncherVersion,
			Mode:            dec.mode,
			Signed:          signed,
			Unsigned:        !signed && dec.seed != nil,
			SeedVersion:     seedVer,
			SeedNotice:      dec.seedNotice,
			Sandbox:         dec.sandbox,
			Runtime:         dec.runtime,
			Record:          dec.recordSummary,
			Accept:          acceptStatusOf(dec.acceptEnv, dec.record),
			Child:           launcherchan.ChildStatus{State: "none", Healthy: false},
			Refusal:         dec.refusal,
			Warnings:        dec.warnings,
		}
		log.Error(dec.refusal.Reason,
			"code", dec.refusal.Code,
			"remedy", dec.refusal.Remedy,
			"mode", dec.mode,
		)
		fmt.Fprintf(stderr, "launcher: %s\n", dec.refusal.Reason)
		if dec.refusal.Remedy != "" {
			fmt.Fprintf(stderr, "launcher: to do: %s\n", dec.refusal.Remedy)
		}

		// Persist launcher-status.json best-effort even on refusal.
		if dataDir != nil {
			if b, err := json.MarshalIndent(rep, "", "  "); err == nil {
				_ = dataDir.writeStatusAtomic(append(b, '\n'))
			}
		}

		if dec.stayRefused && !paths.ExitOnRefusal {
			hs, err := startHealthServer(paths, rep, dataDir)
			if err != nil {
				log.Error("could not bind health socket while refused", "error", err)
				return exitConfig
			}
			defer hs.Close()
			return waitRefused(log)
		}
		return exitConfig
	}

	if dec.mode == config.ReleasesManaged || dec.needsRecovery {
		return runManagedServe(paths, confPath, args, dec, dataDir, seedVer, signed, log, stderr)
	}

	// N1 + S2: In pinned mode on a managed runtime volume (dec.record != nil,
	// even with Operation cleared), take the shared operation lock, confirm
	// record.json and runtime dir durability, re-read and re-verify the record
	// under that lock, and hold the shared lock until varlatchd holds
	// varlatchd.lock (OnChannelReady). A concurrent `launcher restore` cannot
	// slip in between record read and child data-lock acquisition.
	var (
		pinnedStartLock     *os.File
		releaseStartLockOne sync.Once
	)
	releasePinnedStartLock := func() {
		releaseStartLockOne.Do(func() {
			if pinnedStartLock != nil {
				_ = pinnedStartLock.Close()
				pinnedStartLock = nil
			}
		})
	}
	defer releasePinnedStartLock()

	refusePinnedStart := func(code, reason, remedy string) int {
		rep := HealthReport{
			Healthy:         false,
			State:           "refused",
			LauncherVersion: paths.LauncherVersion,
			Mode:            dec.mode,
			Signed:          signed,
			Unsigned:        !signed && dec.seed != nil,
			SeedVersion:     seedVer,
			SeedNotice:      dec.seedNotice,
			Sandbox:         dec.sandbox,
			Runtime:         dec.runtime,
			Record:          dec.recordSummary,
			Accept:          acceptStatusOf(dec.acceptEnv, dec.record),
			Child:           launcherchan.ChildStatus{State: "none", Healthy: false},
			Refusal: &launcherchan.RefusalStatus{
				Code:   code,
				Reason: reason,
				Remedy: remedy,
			},
			Warnings: dec.warnings,
		}
		log.Error(reason, "code", code, "remedy", remedy, "mode", dec.mode)
		fmt.Fprintf(stderr, "launcher: %s\n", reason)
		if remedy != "" {
			fmt.Fprintf(stderr, "launcher: to do: %s\n", remedy)
		}
		if dataDir != nil {
			if b, err := json.MarshalIndent(rep, "", "  "); err == nil {
				_ = dataDir.writeStatusAtomic(append(b, '\n'))
			}
		}
		if !paths.ExitOnRefusal {
			hsRef, err := startHealthServer(paths, rep, dataDir)
			if err != nil {
				log.Error("could not bind health socket while refused", "error", err)
				return exitConfig
			}
			defer hsRef.Close()
			return waitRefused(log)
		}
		return exitConfig
	}

	if dec.record != nil {
		retryInterval := paths.DurabilityRetryInterval
		if retryInterval <= 0 {
			retryInterval = 5 * time.Second
		}
		sigCh := make(chan os.Signal, 4)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		defer signal.Stop(sigCh)
		var hsDur *healthServer
		for {
			lk, lerr := acquireSharedOpLock(paths.RuntimeDir)
			if lerr != nil {
				if hsDur != nil {
					hsDur.Close()
				}
				return refusePinnedStart(
					"operation-lock-held",
					"cannot start pinned container while another launcher operation holds operation.lock: "+lerr.Error(),
					"Wait for the running launcher operation (such as `launcher restore`) to finish, then restart the container.",
				)
			}
			durErr := syncRecordAndDir(paths.RuntimeDir, paths.SyncRecordFile, paths.SyncRecordDir)
			if durErr == nil {
				freshRec, rerr := readRecord(paths.RuntimeDir, paths.LauncherVersion)
				if rerr != nil || freshRec == nil || freshRec.Current == nil {
					_ = lk.Close()
					if hsDur != nil {
						hsDur.Close()
					}
					reason := "record.json is missing or unusable while starting pinned container"
					if rerr != nil {
						reason = "re-reading record.json under operation.lock failed: " + rerr.Error()
					}
					return refusePinnedStart("record-unreadable", reason,
						"Inspect /var/lib/varlatch-runtime/record.json and restart.")
				}
				if freshRec.Operation != nil {
					_ = lk.Close()
					if hsDur != nil {
						hsDur.Close()
					}
					dec.record = freshRec
					dec.recordSummary = summarizeRecord(freshRec, nil)
					dec.needsRecovery = true
					dec.channelRequired = true
					return runManagedServe(paths, confPath, args, dec, dataDir, seedVer, signed, log, stderr)
				}
				recCheck, verr := verifyRecordedRelease(paths, freshRec, "varlatchd")
				if verr != nil {
					_ = lk.Close()
					if hsDur != nil {
						hsDur.Close()
					}
					dec.record = freshRec
					dec.recordSummary = summarizeRecord(freshRec, nil)
					dec.recordSummary.Usable = false
					dec.recordSummary.Reason = verr.Error()
					if errors.Is(verr, errMinimumLauncher) {
						return refusePinnedStart("minimum-launcher", verr.Error(),
							"Update the image to a release whose launcher satisfies minimumLauncher using the verified digest in varlatchd-image.txt or the Release tab.")
					}
					return refusePinnedStart("record-unverified", "recorded current release failed verification: "+verr.Error(),
						"Inspect /var/lib/varlatch-runtime or re-adopt with a clean runtime volume.")
				}
				_ = recCheck.file.Close()
				if dec.seed == nil || !releaseFilesMatch(dec.seed, freshRec.Current) {
					_ = lk.Close()
					if hsDur != nil {
						hsDur.Close()
					}
					dec.record = freshRec
					dec.recordSummary = summarizeRecord(freshRec, nil)
					seedV := "unknown"
					if dec.seed != nil {
						seedV = dec.seed.version
					}
					return refusePinnedStart(
						"pinned-seed-mismatch",
						fmt.Sprintf("pinned mode with a managed record requires the image seed (%s) to match recorded current (%s) in version and binary hashes", seedV, freshRec.Current.Version),
						fmt.Sprintf("Deploy the image whose seed is %s, or set `releases = managed` in %s.", freshRec.Current.Version, confPath),
					)
				}
				dec.record = freshRec
				dec.recordSummary = summarizeRecord(freshRec, nil)
				pinnedStartLock = lk
				break
			}
			_ = lk.Close()
			log.Error("cannot confirm managed record durability at pinned start; starting no child and retrying", "error", durErr)
			fmt.Fprintf(stderr, "launcher: %v\n", durErr)
			if hsDur == nil {
				rep := HealthReport{
					Healthy:         false,
					State:           "blocked",
					LauncherVersion: paths.LauncherVersion,
					Mode:            dec.mode,
					Signed:          dec.target.signed,
					Unsigned:        !dec.target.signed,
					SeedVersion:     seedVer,
					Sandbox:         dec.sandbox,
					Runtime:         dec.runtime,
					Record:          dec.recordSummary,
					Child:           launcherchan.ChildStatus{State: "none"},
					Refusal: &launcherchan.RefusalStatus{
						Code:   "durability-uncertain",
						Reason: "record durability could not be confirmed at start: " + durErr.Error(),
						Remedy: "Inspect runtime volume storage health and /var/lib/varlatch-runtime/record.json.",
					},
				}
				hsDur, _ = startHealthServer(paths, rep, dataDir)
			}
			if paths.ExitOnRefusal {
				if hsDur != nil {
					hsDur.Close()
				}
				return exitConfig
			}
			t := time.NewTimer(retryInterval)
			select {
			case <-sigCh:
				t.Stop()
				if hsDur != nil {
					hsDur.Close()
				}
				return exitOK
			case <-t.C:
			}
		}
		if hsDur != nil {
			hsDur.Close()
		}
	}

	if !dec.target.signed {
		log.Warn("running unsigned development release; Sigstore signature verification is disabled because UNSIGNED marker is present",
			"launcherVersion", paths.LauncherVersion,
			"version", dec.target.version,
			"mode", dec.mode,
		)
	}

	initialHealth := HealthReport{
		Healthy:         false,
		State:           "starting",
		LauncherVersion: paths.LauncherVersion,
		Arch:            paths.Arch,
		Mode:            dec.mode,
		Signed:          dec.target.signed,
		Unsigned:        !dec.target.signed,
		SeedVersion:     seedVer,
		SeedNotice:      dec.seedNotice,
		Sandbox:         dec.sandbox,
		Runtime:         dec.runtime,
		Record:          dec.recordSummary,
		Accept:          acceptStatusOf(dec.acceptEnv, dec.record),
		Child: launcherchan.ChildStatus{
			State:   "starting",
			Version: dec.target.version,
			Healthy: false,
		},
		Warnings: dec.warnings,
	}
	hs, err := startHealthServer(paths, initialHealth, dataDir)
	if err != nil {
		return fail(exitFail, "could not bind health socket: "+err.Error())
	}
	defer hs.Close()

	childArgv := append([]string{"/opt/varlatch/varlatchd"}, args...)
	log.Info("starting varlatchd",
		"launcherVersion", paths.LauncherVersion,
		"version", dec.target.version,
		"mode", dec.mode,
		"signed", dec.target.signed,
		"sandboxProbeABI", dec.sandbox.ABI,
		"channelRequired", dec.channelRequired,
	)

	policy := paths.sandboxPolicy(dec.sandboxRequired)
	code, err := superviseChild(superviseOpts{
		Paths:               paths,
		BinaryFile:          dec.target.file,
		Argv:                childArgv,
		Env:                 os.Environ(),
		Sandbox:             policy,
		UseSandboxStub:      true,
		UseChannel:          true,
		RequireChannel:      dec.channelRequired,
		ExpectedVersion:     dec.target.version,
		ChannelStartTimeout: paths.ChannelStartTimeout,
		HealthPollInterval:  paths.HealthPollInterval,
		StopGrace:           paths.StopGrace,
		Log:                 log,
		StatusFunc:          hs.current,
		OnSandboxConfirmed: func(c sandboxConfirm) {
			hs.Update(func(r *HealthReport) {
				r.Sandbox.Active = c.Active
				if c.ABI > 0 {
					r.Sandbox.ABI = c.ABI
				}
				if c.Active {
					r.Sandbox.Available = true
					r.Sandbox.Reason = ""
				} else {
					r.Sandbox.Available = false
					if c.Error != "" {
						r.Sandbox.Reason = c.Error
					}
				}
			})
			if c.Active {
				log.Info("Landlock sandbox active for child", "abi", c.ABI, "required", dec.sandboxRequired, "mode", dec.mode)
			} else if !dec.sandboxRequired {
				log.Warn("Landlock sandbox unavailable; running best-effort in pinned mode", "reason", c.Error, "abi", c.ABI, "mode", dec.mode)
			}
		},
		OnStarted: func(pid int) {
			hs.Update(func(r *HealthReport) {
				r.PID = pid
				r.Child.PID = pid
				if !dec.channelRequired {
					// Pinned mode without a record preserves L1 liveness
					// semantics unless/until the child speaks the channel.
					r.Healthy = true
					r.State = "serving"
					r.Child.State = "serving"
					r.Child.Healthy = true
					r.Child.HealthDetail = "process alive"
				} else {
					r.Healthy = false
					r.State = "held"
					r.Child.State = "held"
				}
			})
		},
		OnChannelReady: func(rep launcherchan.ReadyReport) {
			// varlatchd now holds varlatchd.lock; release the shared startup
			// operation lock.
			releasePinnedStartLock()
			now := time.Now().UTC().Format(time.RFC3339)
			log.Info("child ready over private channel; sent open",
				"version", rep.Version,
				"schemaVersion", rep.SchemaVersion,
				"healthy", rep.Healthy,
			)
			hs.UpdateUnlessStopping(func(r *HealthReport) {
				r.Healthy = rep.Healthy
				r.State = "serving"
				r.Child.State = "serving"
				r.Child.Version = rep.Version
				r.Child.SchemaVersion = rep.SchemaVersion
				r.Child.ChannelActive = true
				r.Child.Healthy = rep.Healthy
				r.Child.HealthDetail = "ok"
				r.Child.LastCheckAt = now
			})
		},
		OnChannelHealth: func(hc launcherchan.HealthCheck, herr error) {
			now := time.Now().UTC().Format(time.RFC3339)
			hs.UpdateUnlessStopping(func(r *HealthReport) {
				r.Healthy = herr == nil && hc.Healthy
				r.Child.Healthy = r.Healthy
				r.Child.ChannelActive = true
				if hc.Version != "" {
					r.Child.Version = hc.Version
				}
				if hc.SchemaVersion > 0 {
					r.Child.SchemaVersion = hc.SchemaVersion
				}
				if herr != nil {
					r.Child.HealthDetail = herr.Error()
				} else {
					r.Child.HealthDetail = hc.Detail
				}
				r.Child.LastCheckAt = now
			})
		},
		OnChannelFallback: func(reason string) {
			log.Info("child did not speak private channel in pinned mode; keeping L1 process-liveness health", "reason", reason)
		},
		OnStopping: func() {
			hs.Update(func(r *HealthReport) {
				r.Healthy = false
				r.State = "stopping"
				r.Child.State = "stopping"
				r.Child.Healthy = false
			})
		},
	})
	dec.target.file = nil // closed by superviseChild

	var sbErr *sandboxFailureError
	if errors.As(err, &sbErr) {
		var remedy string
		if dec.mode == config.ReleasesPinned && dec.record != nil {
			remedy = "Restore Landlock ABI 3+ enforcement on the host (Linux 6.2+ with landlock LSM and a seccomp profile permitting landlock_restrict_self), or unmount /var/lib/varlatch-runtime accepting that its floor and release history will be lost."
		} else {
			remedy = "Switch `releases = pinned` in " + confPath + ", or run on Linux 6.2+ with Landlock LSM enabled and a seccomp profile permitting landlock_restrict_self."
		}
		refusal := &launcherchan.RefusalStatus{
			Code:   "sandbox-unavailable",
			Reason: fmt.Sprintf("cannot establish Landlock ABI %d sandbox: %s", requiredLandlockABI, sbErr.reason),
			Remedy: remedy,
		}
		hs.Update(func(r *HealthReport) {
			r.Healthy = false
			r.State = "refused"
			r.PID = 0
			r.Sandbox.Active = false
			r.Sandbox.Available = false
			if sbErr.abi > 0 {
				r.Sandbox.ABI = sbErr.abi
			}
			r.Sandbox.Reason = sbErr.reason
			r.Child.State = "none"
			r.Child.PID = 0
			r.Child.Healthy = false
			r.Refusal = refusal
		})
		log.Error(refusal.Reason, "code", refusal.Code, "remedy", refusal.Remedy, "mode", dec.mode)
		fmt.Fprintf(stderr, "launcher: %s\n", refusal.Reason)
		if refusal.Remedy != "" {
			fmt.Fprintf(stderr, "launcher: to do: %s\n", refusal.Remedy)
		}
		if !paths.ExitOnRefusal {
			return waitRefused(log)
		}
		return exitConfig
	}

	var chanErr *channelFailureError
	if errors.As(err, &chanErr) {
		refusal := &launcherchan.RefusalStatus{
			Code:   "channel-protocol-failed",
			Reason: chanErr.reason,
			Remedy: "Ensure the release supports the launcher v1 private channel protocol, or switch `releases = pinned` in " + confPath + ".",
		}
		hs.Update(func(r *HealthReport) {
			r.Healthy = false
			r.State = "refused"
			r.PID = 0
			r.Child.State = "exited"
			r.Child.PID = 0
			r.Child.Healthy = false
			r.Refusal = refusal
		})
		log.Error(refusal.Reason, "code", refusal.Code, "remedy", refusal.Remedy)
		fmt.Fprintf(stderr, "launcher: %s\n", refusal.Reason)
		if !paths.ExitOnRefusal {
			return waitRefused(log)
		}
		return exitConfig
	}

	hs.Update(func(r *HealthReport) {
		r.Healthy = false
		r.State = "exited"
		r.PID = 0
		r.Child.State = "exited"
		r.Child.PID = 0
		r.Child.Healthy = false
	})
	if err != nil {
		return fail(exitFail, "failed to run varlatchd: "+err.Error())
	}
	return code
}

// resolveShimTarget verifies and returns the active release binary for shims
// (`varlatchd`, `varlatch`) and operator one-offs (`launcher <args>`).
func resolveShimTarget(paths Paths, confPath, targetBinary string) (*verifiedSeed, error) {
	mode, err := loadReleasesMode(confPath)
	if err != nil {
		return nil, err
	}
	rec, recErr := readRecord(paths.RuntimeDir, paths.LauncherVersion)
	if recErr != nil {
		return nil, recErr
	}

	if rec != nil {
		if rec.Operation != nil && !phaseBeforeStopping(rec.Operation.Phase) {
			return nil, fmt.Errorf("operation %s is in progress (phase %s); wait for recovery to finish", rec.Operation.ID, rec.Operation.Phase)
		}
		if mode == config.ReleasesManaged {
			return verifyRecordedRelease(paths, rec, targetBinary)
		}
		// pinned with a record: allow seed only if it matches record.current
		// and record.current itself verifies (Decision 2).
		recCheck, err := verifyRecordedRelease(paths, rec, targetBinary)
		if err != nil {
			return nil, fmt.Errorf("recorded current release failed verification: %w", err)
		}
		_ = recCheck.file.Close()

		seed, err := verifySeed(paths, targetBinary)
		if err != nil {
			return nil, fmt.Errorf("seed verification failed: %w", err)
		}
		if !releaseFilesMatch(seed, rec.Current) {
			_ = seed.file.Close()
			return nil, fmt.Errorf("pinned mode with a managed record requires image seed (%s) to match recorded current (%s) in version and binary hashes", seed.version, rec.Current.Version)
		}
		return seed, nil
	}

	// No record present.
	if mode == config.ReleasesManaged {
		return nil, errors.New("managed mode has no record in /var/lib/varlatch-runtime/record.json; adopt the installation first")
	}
	return verifySeed(paths, targetBinary)
}

func runOneOff(paths Paths, args []string, stderr io.Writer) int {
	confPath := configPathFromArgs(args[1:], paths.ConfPath)
	paths = paths.withDefaults(confPath)

	lockFile, err := acquireSharedOpLock(paths.RuntimeDir)
	if err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitFail
	}
	if lockFile != nil {
		defer lockFile.Close()
	}

	target, err := resolveShimTarget(paths, confPath, "varlatchd")
	if err != nil {
		fmt.Fprintf(stderr, "launcher: %v\n", err)
		return exitConfig
	}
	defer func() {
		if target.file != nil {
			_ = target.file.Close()
		}
	}()

	if !target.signed {
		fmt.Fprintf(stderr, "launcher: WARNING: running unsigned development release (%s)\n", target.version)
	}

	childArgv := append([]string{"/opt/varlatch/varlatchd"}, args...)
	log := newLogger(io.Discard)
	code, err := superviseChild(superviseOpts{
		Paths:          paths,
		BinaryFile:     target.file,
		Argv:           childArgv,
		Env:            os.Environ(),
		UseSandboxStub: false, // operator-invoked one-off runs with host authority (e.g. restore --in /in/...)
		UseChannel:     false,
		StopGrace:      paths.StopGrace,
		Log:            log,
	})
	target.file = nil
	if err != nil {
		fmt.Fprintf(stderr, "launcher: failed to run varlatchd: %v\n", err)
		return exitFail
	}
	return code
}

func runShim(paths Paths, targetName string, argv []string, stderr io.Writer) int {
	confPath := paths.ConfPath
	if targetName == "varlatchd" && len(argv) > 1 {
		confPath = configPathFromArgs(argv[1:], paths.ConfPath)
	}
	paths = paths.withDefaults(confPath)

	lockFile, err := acquireSharedOpLock(paths.RuntimeDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", targetName, err)
		return exitFail
	}
	if lockFile != nil {
		if err := clearCloexec(int(lockFile.Fd())); err != nil {
			_ = lockFile.Close()
			fmt.Fprintf(stderr, "%s: keeping operation lock across exec: %v\n", targetName, err)
			return exitFail
		}
	}

	target, err := resolveShimTarget(paths, confPath, targetName)
	if err != nil {
		if lockFile != nil {
			_ = lockFile.Close()
		}
		fmt.Fprintf(stderr, "%s: %v\n", targetName, err)
		return exitConfig
	}

	if !target.signed {
		fmt.Fprintf(stderr, "%s: WARNING: running unsigned development release (%s)\n", targetName, target.version)
	}

	err = execVerifiedFD(int(target.file.Fd()), argv, os.Environ())
	runtime.KeepAlive(lockFile)
	runtime.KeepAlive(target.file)
	if lockFile != nil {
		_ = lockFile.Close()
	}
	_ = target.file.Close()
	fmt.Fprintf(stderr, "%s: exec verified binary: %v\n", targetName, err)
	return exitFail
}
