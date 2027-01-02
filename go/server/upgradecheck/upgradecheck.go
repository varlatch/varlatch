// SPDX-License-Identifier: AGPL-3.0-or-later

// Package upgradecheck is the Release tab's pre-flight (ADR-0065 Decisions
// 3, 4 and 8, phase 1): what stands between this installation and the
// release the host's check verified, line by line, each pass, fail or
// unknown, each failure with what to do. It judges; it upgrades nothing.
// The host's records it reads (the release check, the verified target) are
// display state that varlatchd can write: an upgrade verifies the release
// again from scratch, and the engine refuses for itself what this says.
//
// On a systemd host the seventh line (phase 2) is the host helper's: it
// is installed, accepts requests, and its heartbeat comes from the last
// release check. The image has no helper (phase 3), so no such line. The
// upgrade button is offered only when every line passes (All).
package upgradecheck

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// Deployment is how varlatchd runs, known, not chosen (Decision 8): from
// the systemd unit install.sh --server installs, or as the single-container
// image (which sets VARLATCH_IMAGE).
type Deployment string

const (
	Systemd Deployment = "systemd"
	Image   Deployment = "image"
)

// The checklist's windows (Decision 8): a daily check and its slack, and a
// day for the last delivery.
const (
	CheckMaxAge    = 36 * time.Hour
	DeliveryMaxAge = 24 * time.Hour
	// FreeMargin is the free space kept beyond the snapshot and the copy
	// (the doctor's disk check's margin).
	FreeMargin = 64 << 20
	// RuntimeReleaseReserve is the space reserved on the container runtime
	// volume for the verified release binaries (~70 MiB, ADR-0076 "Space")
	// alongside the snapshot copy.
	RuntimeReleaseReserve = 70 << 20
)

// Status is a line's outcome.
type Status string

const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Unknown Status = "unknown"
	// Warn is a line that does not block once the admin confirms it: only
	// the backup line of a managed container without a usable off-site
	// destination (the upgrade then goes without an off-site copy).
	Warn Status = "warn"
)

// Line is one line of the checklist.
type Line struct {
	ID     string
	Status Status
	Title  string
	Detail string
	// Remedy is what to do, "" when the line passes.
	Remedy string
}

// The lines' ids, in the order the tab shows them.
const (
	LineReleaseCheck = "release-check"
	LineBackup       = "backup"
	LineCustody      = "custody"
	LineDisk         = "disk"
	LineInTheWay     = "in-the-way"
	LineRollbackSafe = "rollback-safe"
	LineHelper       = "helper"
	LineLauncher     = "launcher"
)

// HeartbeatSlack is how much earlier than the release check's last attempt
// the helper's heartbeat may be and still count as that check's: the same
// run records both, the heartbeat after the check.
const HeartbeatSlack = 10 * time.Minute

// Helper is the host helper's record of itself (upgrade-request/
// helper.json), display state.
type Helper struct {
	// Err is a record that cannot be read; Present whether there is one.
	Err     error
	Present bool
	Enabled bool
	Version string
	At      time.Time
	// Problem is why its last run could not take a request, one of
	// upgraderequest.HelperProblems, "" for none.
	Problem string
}

// problemText is the helper's problems, as the tab words them.
var problemText = map[string]string{
	"data-directory": "varlatchd's configuration named no data directory it could use",
	"take":           "a directory on the way (the data directory's upgrade-request directory, or /var/lib/varlatch-upgrade/taken) is not what it must be",
}

// Backups is what the server knows of its backups.
type Backups struct {
	// Err is a status that could not be read.
	Err error
	// Destination is the configured backup_destination, "" for none.
	Destination string
	// HostedOnly is whether that destination is the hosted backup service
	// alone: the one-click upgrade then asks for a read credential
	// (ADR-0040).
	HostedOnly bool
	// HostedOnlyErr is why HostedOnly could not be decided (the backup
	// destinations cannot be read): the release answer says so, and the
	// dashboard shows it instead of a one-click upgrade.
	HostedOnlyErr error
	// Offsite is what a managed container upgrade can do with the off-site
	// destination (go/lib/managedbackup, the launcher's own rule): usable,
	// or none, hosted-only or upload-only, when the upgrade goes ahead only
	// after the admin confirms upgrading without an off-site copy. "" outside
	// a managed container, or when ManagedDestinationErr is set.
	Offsite managedbackup.Offsite
	// ManagedDestinationErr explains why the destination's configuration
	// cannot be used for a managed container upgrade (for example a
	// destinations file or credentials inside the data volume): a mistake to
	// correct, never waived.
	ManagedDestinationErr string
	// Last is when the newest backup of this installation was made, zero
	// for none; Delivered when its upload completed, zero for not.
	Last, Delivered time.Time
}

// PreviousSnapshot is the pre-upgrade snapshot from the last committed
// container upgrade, surfaced when rollback cannot run (ADR-0076 L4).
type PreviousSnapshot struct {
	OperationID string
	ArchiveID   string
	SHA256      string
	Path        string
	Class       string
}

// Launcher is the container launcher's authoritative state received over the
// private channel (ADR-0076 Decisions 2, 6, 11).
type Launcher struct {
	Mode             string // "managed" or "pinned"
	Version          string
	Arch             string
	Signed           bool
	SandboxOK        bool
	SandboxABI       int
	SandboxWhy       string
	RuntimeOK        bool
	RuntimeFree      *uint64
	RuntimeWhy       string
	RecordOK         bool
	RecordWhy        string
	Current          string
	Previous         string
	Floor            string
	Undone           []string
	Trust            string
	TrustSource      string
	TrustVersion     int
	TrustExpiresAt   string
	AcceptVersion    string
	AcceptValid      bool
	AcceptUsed       bool
	AcceptOpID       string
	AcceptUsedAt     string
	PreviousSnapshot *PreviousSnapshot
	OpActive         bool
	OpKind           string
	OpFrom           string
	OpTo             string
	OpPhase          string
	OpBlocked        bool
	OpBlockedWhy     string
	Warnings         []string
}

// Accepts reports whether VARLATCH_RELEASES_ACCEPT is set to version, valid,
// and not yet consumed by an irreversible upgrade.
func (la *Launcher) Accepts(version string) bool {
	return la != nil && la.Mode == "managed" && version != "" && la.AcceptValid && !la.AcceptUsed && la.AcceptVersion == version
}

// Custody is whether each key has a Custody Attestation (ADR-0035 D9).
type Custody struct {
	Err            error
	RootKEKVersion int64
	RootKEK        bool
	BackupKey      bool
}

// Disk is the data directory's free space and the database's size with its
// log, as the doctor's disk check measures them.
type Disk struct {
	Err      error
	Free     uint64
	Database int64
}

// Host is what varlatchd knows of its host, read when the tab asks.
type Host struct {
	Deployment Deployment
	// Schema is this varlatchd's schema version.
	Schema int64
	Backups
	Custody Custody
	Disk    Disk
	// Upgrade is root's upgrade journal (/etc/varlatch/upgrade.json), nil
	// for none; UpgradeErr one that cannot be read.
	Upgrade    *upgradejournal.Journal
	UpgradeErr error
	// RestoreHeld is a restore's hold; Maintenance a maintenance gate.
	RestoreHeld bool
	Maintenance bool
	// WindowOpen is whether a migration's rollback window is open;
	// WindowErr a migration journal that cannot be read.
	WindowOpen bool
	WindowErr  error
	// KeyRotationOpen is whether a Root KEK rotation is open or unfinished
	// (ADR-0066 1e); KeyRotationSummary describes what remains; KeyRotationErr
	// is a rotation status that could not be read.
	KeyRotationOpen    bool
	KeyRotationSummary string
	KeyRotationErr     error
	// Helper is the web upgrade's host helper (systemd only).
	Helper Helper
	// Launcher is the container launcher's state (container image only).
	Launcher *Launcher
	// OutboundGitHubRefused is true when varlatchd's outbound policy denies
	// reaching GitHub for release checks/downloads (so offline `--from-dir`
	// upload or a newer image is the guided path).
	OutboundGitHubRefused bool
}

// IsManagedContainer reports whether h is a container installation running in
// launcher-managed mode.
func (h Host) IsManagedContainer() bool {
	return h.Deployment == Image && h.Launcher != nil && h.Launcher.Mode == "managed"
}

// Input is everything Judge reads.
type Input struct {
	Now time.Time
	// Running is this varlatchd's release.
	Running string
	// Check is the release check's record, nil for none.
	Check *release.ReleaseCheck
	// Target is the verified target's record, nil for none; TargetErr one
	// that cannot be read.
	Target    *release.Target
	TargetErr error
	// Path is the recorded way to the newer release, nil for none.
	Path *release.ReleasePath
	Host Host
}

// Report is the judgement: the target the tab offers (nil when the check
// recorded none for the newer release), whether it is rollback-safe for
// this release (nil until it is verified), and the checklist (nil when no
// newer release is known).
type Report struct {
	Target       *release.Target
	RollbackSafe *bool
	Lines        []Line
	// Path is the releases to go through to the newer one, oldest first;
	// nil when it is the next one, or when they are not known.
	Path []Step
	// Together is the releases one approval can cover, oldest first: the
	// start of Path, up to the first that needs more than that approval.
	// nil when there are fewer than two.
	Together []release.PathStep
}

// Newer is the newer release the check found, "" for none.
func Newer(check *release.ReleaseCheck, running string) string {
	if check == nil || check.LastSuccess == nil {
		return ""
	}
	if order, ok := release.CompareVersions(check.LastSuccess.Latest.Version, running); ok && order > 0 {
		return check.LastSuccess.Latest.Version
	}
	return ""
}

// Judge is the pre-flight.
func Judge(in Input) Report {
	newer := Newer(in.Check, in.Running)
	if newer == "" {
		return Report{}
	}
	var r Report
	if t := in.Target; t != nil && t.Version == newer {
		r.Target = t
		if t.Verified != nil {
			safe := bounded(in, t.Verified)
			r.RollbackSafe = &safe
		}
	}
	r.Path = pathTo(in, newer)
	r.Together = together(in, r.Path)
	// What an upgrade from here goes to; every line but the check's own is
	// about that release.
	step, to := r.Next(), newer
	if len(r.Path) > 0 {
		to = step.Version
	}
	r.Lines = []Line{
		checkLine(in, newer, r.Target),
		backupLine(in),
		custodyLine(in),
		diskLine(in),
		inTheWayLine(in, to, step),
		rollbackLine(in, to, step),
	}
	if len(r.Path) > 0 {
		l := &r.Lines[len(r.Lines)-1]
		l.Detail = fmt.Sprintf("%s is the first of the %d releases up to %s. %s", to, len(r.Path), newer, l.Detail)
	}
	if in.Host.Deployment == Systemd {
		r.Lines = append(r.Lines, helperLine(in))
	} else if in.Host.IsManagedContainer() {
		r.Lines = append(r.Lines, launcherLine(in, step))
	}
	return r
}

// Next is the release an upgrade goes to now: the first on the way to the
// newer one, or the newer one itself. nil when it is not known.
func (r Report) Next() *release.Target {
	if len(r.Path) > 0 {
		return &release.Target{Version: r.Path[0].Version, Verified: &r.Path[0].Verified}
	}
	return r.Target
}

// Offers is whether the one-click upgrade to version is offered: every line
// passes, and they are about that release.
func (r Report) Offers(version string) bool {
	next := r.Next()
	return r.All() && next != nil && next.Version == version
}

// bounded is whether going from the running release to one that declares v
// keeps the way back without a restore, as `varlatch upgrade` judges it.
func bounded(in Input, v *release.VerifiedTarget) bool {
	if !v.Declaration().SafeFor(in.Running, in.Host.Schema) {
		return false
	}
	if !in.Host.IsManagedContainer() {
		return true
	}
	above := func(floor string) bool {
		cmp, ok := release.CompareVersions(floor, in.Running)
		return floor != "" && ok && cmp > 0
	}
	return !(v.EndsRollbackWindow && in.Host.WindowOpen) && !above(in.Host.Launcher.Floor) && (v.SecurityFloor == nil || !above(*v.SecurityFloor))
}

// Step is a release on the way to the newer one.
type Step struct {
	release.PathStep
	// RollbackSafe is whether going back from it to the one before it needs
	// no restore: the next one as this installation judges it, a later one
	// as it declares itself.
	RollbackSafe bool
}

// pathTo is the releases to go through to newer; nil when newer is the next
// one, when the recorded way does not lead there, or when the operator
// accepted the jump on the container. One undone here before stays on it: it is
// not offered (inTheWayLine), and nothing is offered in its place.
func pathTo(in Input, newer string) []Step {
	between := in.Path.Between(in.Running, newer)
	if len(between) < 2 {
		return nil
	}
	if la := in.Host.Launcher; in.Host.IsManagedContainer() && la.Accepts(newer) {
		return nil
	}
	path := make([]Step, len(between))
	for i, s := range between {
		safe := s.Verified.Declaration().KeepsWayBack() && !(in.Host.IsManagedContainer() && in.Host.WindowOpen && s.Verified.EndsRollbackWindow)
		if i == 0 {
			safe = bounded(in, &s.Verified)
		}
		path[i] = Step{PathStep: s, RollbackSafe: safe}
	}
	return path
}

// together is the releases on path that one approval can cover: each keeps the
// way back without a restore, was not undone here before, has a known
// SHA256SUMS digest and, in a managed container, runs with this launcher. On a
// systemd host, none without the host helper, and none when each upgrade needs
// a read credential, or when that is not known: one is held for one request.
func together(in Input, path []Step) []release.PathStep {
	h := in.Host
	var covers func(s Step) bool
	switch {
	case h.IsManagedContainer():
		covers = func(s Step) bool {
			if m := s.Verified.MinimumLauncher; m != nil {
				if cmp, ok := release.CompareVersions(h.Launcher.Version, *m); !ok || cmp < 0 {
					return false
				}
			}
			return !slices.Contains(h.Launcher.Undone, s.Version)
		}
	case h.Deployment == Systemd && !h.Backups.HostedOnly && h.Backups.HostedOnlyErr == nil && h.UpgradeErr == nil && h.Helper.Present && h.Helper.Enabled:
		covers = func(s Step) bool {
			return !h.Upgrade.Undid(s.Version) && !(s.Verified.EndsRollbackWindow && (h.WindowOpen || h.WindowErr != nil))
		}
	default:
		return nil
	}
	var out []release.PathStep
	for _, s := range path {
		if !s.RollbackSafe || s.SumsSHA256 == "" || !covers(s) || len(out) == upgraderequest.MaxPlanSteps {
			break
		}
		out = append(out, s.PathStep)
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// JudgeTarget evaluates the host/container pre-flight lines for an explicit
// target version (used by `varlatch upgrade --remote <version>` and
// `--rollback` in managed container mode even when release-check.json is
// absent or names a different version).
func JudgeTarget(in Input, version string) []Line {
	// A release on the way to the newest is judged by what it declares
	// itself, not by what the newest one does.
	target := in.Target
	if between := in.Path.Between(in.Running, version); len(between) > 0 && (target == nil || target.Version != version) {
		target = &release.Target{Version: version, Verified: &between[len(between)-1].Verified}
	}
	lines := []Line{
		backupLine(in),
		custodyLine(in),
		diskLine(in),
		inTheWayLine(in, version, target),
	}
	if in.Host.IsManagedContainer() {
		var tgt *release.Target
		if target != nil && target.Version == version {
			tgt = target
		}
		lines = append(lines, launcherLine(in, tgt))
	}
	return lines
}

// All is whether the report offers one click: a checklist whose every line
// passes, with either the host helper (systemd) or the container launcher
// (managed container) among them.
func (r Report) All() bool {
	return r.AllWith(false)
}

// AllWith is All for a request that does or does not carry the admin's
// confirmation to upgrade without an off-site copy: with it, the backup
// line must warn (no usable off-site destination) and every other line
// pass; without it, every line must pass.
func (r Report) AllWith(withoutOffsite bool) bool {
	ready := false
	for _, l := range r.Lines {
		if !LinePasses(l, withoutOffsite) {
			return false
		}
		ready = ready || l.ID == LineHelper || l.ID == LineLauncher
	}
	return ready && r.Target != nil && r.Target.Verified != nil && (!withoutOffsite || OffsiteWaivable(r.Lines))
}

// LinePasses reports whether l lets an upgrade through: it passes, or it is
// the backup line warning that there is no usable off-site destination and
// the request confirms upgrading without an off-site copy.
func LinePasses(l Line, withoutOffsite bool) bool {
	if l.ID == LineBackup && withoutOffsite {
		return l.Status == Warn
	}
	return l.Status == Pass
}

// OffsiteWaivable reports whether lines carry the backup line's warning: no
// usable off-site destination, so an upgrade goes ahead only with the
// admin's confirmation to go without an off-site copy.
func OffsiteWaivable(lines []Line) bool {
	for _, l := range lines {
		if l.ID == LineBackup {
			return l.Status == Warn
		}
	}
	return false
}

// Line 7 (container managed mode): the container launcher is ready in managed
// mode with Landlock ABI 3+, runtime volume, usable record and trust root
// (ADR-0076 Decisions 8, 10, 11).
func launcherLine(in Input, target *release.Target) Line {
	l := Line{ID: LineLauncher, Title: "The container launcher is ready in managed mode"}
	la := in.Host.Launcher
	if la == nil || la.Mode != "managed" {
		l.Status = Fail
		l.Detail = "The container launcher is not in managed mode."
		l.Remedy = "Set releases = managed in varlatchd.conf and adopt the installation (VARLATCH_RELEASES_ADOPT=seed)"
		return l
	}
	var problems, remedies []string
	if !la.SandboxOK || la.SandboxABI < 3 {
		why := la.SandboxWhy
		if why == "" {
			why = fmt.Sprintf("Landlock ABI %d (ABI 3 or later is required)", la.SandboxABI)
		}
		problems = append(problems, "sandbox: "+why)
		remedies = append(remedies, "Run on Linux 6.2+ with Landlock enabled and Docker Engine 23.0+")
	}
	if !la.RuntimeOK {
		why := la.RuntimeWhy
		if why == "" {
			why = "runtime volume not ready"
		}
		problems = append(problems, "runtime volume: "+why)
		remedies = append(remedies, "Mount a writable, executable named volume at /var/lib/varlatch-runtime")
	}
	if !la.RecordOK {
		why := la.RecordWhy
		if why == "" {
			why = "record unusable or missing"
		}
		problems = append(problems, "record: "+why)
		remedies = append(remedies, "Inspect `docker exec <container> launcher status` and /var/lib/varlatch-runtime/record.json")
	}
	if target != nil && target.Verified != nil && target.Verified.MinimumLauncher != nil {
		minL := *target.Verified.MinimumLauncher
		if cmp, ok := release.CompareVersions(la.Version, minL); !ok || cmp < 0 {
			problems = append(problems, fmt.Sprintf("release %s requires launcher %s or newer (running %s)", target.Version, minL, la.Version))
			hint := "update the image to " + target.Version
			if target.Verified.Image != "" {
				hint = fmt.Sprintf("update the image to %s (%s)", target.Version, target.Verified.Image)
			}
			remedies = append(remedies, hint)
		}
	}
	trust := la.Trust
	if la.TrustSource == "tuf" && la.TrustVersion > 0 {
		trust = fmt.Sprintf("TUF root v%d", la.TrustVersion)
		if la.TrustExpiresAt != "" {
			trust += " (expires " + la.TrustExpiresAt + ")"
		}
	} else if trust == "" {
		trust = "built-in root"
	}
	if len(problems) > 0 {
		l.Status = Fail
		l.Detail = "Mode managed (" + strings.Join(problems, "; ") + "); trust " + trust + "."
		l.Remedy = strings.Join(remedies, "; ")
		return l
	}
	ver := la.Version
	if ver == "" {
		ver = "unknown"
	}
	recPart := "record current " + la.Current
	if la.Floor != "" {
		recPart += " (floor " + la.Floor + ")"
	}
	l.Status = Pass
	l.Detail = fmt.Sprintf("Mode managed (launcher %s), Landlock ABI %d active, runtime volume ready, %s, trust %s.", ver, la.SandboxABI, recPart, trust)
	if len(la.Warnings) > 0 {
		l.Detail += " Warning: " + strings.Join(la.Warnings, "; ") + "."
	}
	return l
}

// Line 7: the host helper is installed, accepts requests, could take the
// last request, and its heartbeat comes from the last release check.
func helperLine(in Input) Line {
	l := Line{ID: LineHelper, Title: "The host helper is installed and answered at the last release check"}
	enable := "To upgrade from here, install it on the host: sudo varlatch upgrade --enable-web (docs: Upgrading from the web app). Or upgrade with the commands below."
	h := in.Host.Helper
	switch {
	case h.Err != nil:
		l.Status, l.Detail, l.Remedy = Unknown, "Its record cannot be read: "+h.Err.Error(), "Run sudo varlatch upgrade --enable-web again"
	case !h.Present:
		l.Status, l.Detail, l.Remedy = Fail, "The host helper is not installed: this installation shows upgrade commands only", enable
	case !h.Enabled:
		l.Status, l.Detail, l.Remedy = Fail, "The host helper was turned off (sudo varlatch upgrade --disable-web)", enable
	case h.Problem != "":
		why, ok := problemText[h.Problem]
		if !ok {
			why = h.Problem
		}
		l.Status, l.Detail = Fail, "The host helper could not take the last request ("+Ago(in.Now, h.At)+"): "+why+". It tries again until the request expires."
		l.Remedy = "Read why: sudo journalctl -u varlatch-upgrade.service. Put it right, then clear this with a release check: sudo systemctl start varlatch-release-check.service"
	case in.Now.Sub(h.At) > CheckMaxAge:
		l.Status, l.Detail, l.Remedy = Fail, "The host helper last answered "+Ago(in.Now, h.At), "Run sudo systemctl enable --now varlatch-release-check.timer (or sudo varlatch upgrade --enable-web again)"
	default:
		attempt, ok := time.Time{}, false
		if in.Check != nil {
			attempt, ok = parse(in.Check.LastAttempt.CheckedAt)
		}
		if ok && h.At.Before(attempt.Add(-HeartbeatSlack)) {
			l.Status, l.Detail, l.Remedy = Fail, "The last release check ("+Ago(in.Now, attempt)+") ran without the host helper, which last answered "+Ago(in.Now, h.At),
				"Run the release check through the helper's timer: sudo systemctl start varlatch-release-check.service"
			return l
		}
		l.Status, l.Detail = Pass, "Version "+h.Version+", last answered "+Ago(in.Now, h.At)
	}
	return l
}

// command is a host command as this installation runs it.
func command(d Deployment, cmd string) string {
	if d == Image {
		return "docker exec <container> " + cmd
	}
	return "sudo " + cmd
}

// Ago is how long before now t is, in words: "3 days ago".
func Ago(now, t time.Time) string {
	d := now.Sub(t)
	plural := func(n int64, unit string) string {
		if n == 1 {
			return "1 " + unit + " ago"
		}
		return fmt.Sprintf("%d %ss ago", n, unit)
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int64(d/time.Minute), "minute")
	case d < 48*time.Hour:
		return plural(int64(d/time.Hour), "hour")
	}
	return plural(int64(d/(24*time.Hour)), "day")
}

func parse(at string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, at)
	return t, err == nil
}

// failureText is the release check's failures, as the tab words them.
var failureText = map[string]string{
	"unreachable":     "GitHub could not be reached",
	"rate-limited":    "GitHub's rate limit was reached",
	"not-found":       "the repository has no published release",
	"invalid-answer":  "GitHub's answer was not a release",
	"not-verified":    "its SHA256SUMS is NOT signed by the release workflow for its tag, or a file does not match it: do not install it, and verify the release by hand",
	"invalid-release": "its release.json or varlatchd-image.txt is not this release's",
}

// targetFailureText is the target's failures, which overlap the check's.
func targetFailureText(f string) string {
	if f == "not-found" {
		return "a file the verification needs is missing from the release"
	}
	if t, ok := failureText[f]; ok {
		return t
	}
	return f
}

// Line 1: the host's release check ran in the last 36 hours and verified
// the target.
func checkLine(in Input, newer string, target *release.Target) Line {
	l := Line{ID: LineReleaseCheck, Title: "The host's release check ran in the last 36 hours and verified " + newer}
	again := "Run it again: " + command(in.Host.Deployment, "varlatch upgrade --check")
	if in.Host.IsManagedContainer() {
		again = "Run it again: use Check now above, or run " + command(Image, "varlatch upgrade --check")
	}
	schedule := "Schedule it on the host: install the release check's timer and service units, or its cron line, from Upgrading (Scheduling the release check), then run " +
		command(in.Host.Deployment, "varlatch upgrade --check") + " once"
	if in.Host.Deployment == Image {
		if in.Host.IsManagedContainer() {
			schedule = "In managed mode varlatchd runs the release check daily; to run it now, use Check now above, or run " + command(Image, "varlatch upgrade --check")
		} else {
			schedule = "Schedule " + command(Image, "varlatch upgrade --check") + " on the Docker host (a timer or a cron line, Upgrading: Scheduling the release check), then run it once"
		}
	}
	attempt, ok := time.Time{}, false
	if in.Check != nil {
		attempt, ok = parse(in.Check.LastAttempt.CheckedAt)
	}
	switch {
	case in.Check == nil || !ok:
		l.Status, l.Detail, l.Remedy = Fail, "The release check has never run on this host.", schedule
	case in.Now.Sub(attempt) > CheckMaxAge:
		l.Status, l.Detail, l.Remedy = Fail, "The release check last ran "+Ago(in.Now, attempt)+".", schedule
	case in.Check.LastAttempt.Failed != nil:
		l.Status, l.Detail, l.Remedy = Fail, "The last release check, "+Ago(in.Now, attempt)+", failed: "+failureText[*in.Check.LastAttempt.Failed]+".", again
		if in.Host.IsManagedContainer() && (in.Host.OutboundGitHubRefused || *in.Check.LastAttempt.Failed == "unreachable") {
			l.Remedy = "GitHub is unreachable or denied by the outbound policy. Stage an offline release with `varlatch upgrade --remote --from-dir <dir>` or deploy a newer container image"
		}
	case in.TargetErr != nil:
		l.Status, l.Detail, l.Remedy = Fail, "The record of the release check's verification cannot be read.", again
	case target == nil:
		l.Status, l.Detail = Fail, "The release check found "+newer+" but recorded no verification of it (a varlatch before this release ran it)."
		l.Remedy = again + ", with the varlatch installed beside this varlatchd"
	case target.Failed != nil:
		l.Status, l.Detail = Fail, "The release check could not verify "+newer+": "+targetFailureText(*target.Failed)+"."
		l.Remedy = again
		if *target.Failed == "not-verified" {
			l.Remedy = "Verifying a release shows how to check it by hand; report it if it does not verify"
		}
	default:
		verified, vok := parse(target.CheckedAt)
		if !vok || in.Now.Sub(verified) > CheckMaxAge {
			l.Status, l.Detail, l.Remedy = Fail, "The release check last verified "+newer+" "+Ago(in.Now, verified)+".", again
			break
		}
		l.Status = Pass
		l.Detail = "It ran " + Ago(in.Now, attempt) + " and verified " + newer + "'s signed SHA256SUMS, release.json and image."
	}
	return l
}

// OffsiteWarning is what the backup line says, and the Release tab's
// confirmation repeats, when a managed upgrade would go without an off-site
// copy: what is still protected, and what is not.
const OffsiteWarning = managedbackup.OffsiteWarning

// Line 2: an off-site backup destination is configured, and its last
// delivery succeeded in the last 24 hours. In a managed container without a
// usable off-site destination (none, hosted-only or upload-only) the line
// warns instead: the upgrade can go ahead without an off-site copy once the
// admin confirms it.
func backupLine(in Input) Line {
	b := in.Host.Backups
	d := in.Host.Deployment
	l := Line{ID: LineBackup, Title: "Off-site backup: a destination, and a delivery in the last 24 hours"}
	run := command(d, adminCommand(d, "admin backup run"))
	managed := in.Host.IsManagedContainer()
	switch {
	case managed && b.ManagedDestinationErr != "":
		l.Status, l.Detail = Fail, b.ManagedDestinationErr
		l.Remedy = "Put backup_destinations_file and its write credentials file on the read-only configuration mount (/etc/varlatch) or the keys mount (/keys), outside /var/lib/varlatch and /var/lib/varlatch-runtime, then recreate the container"
	case managed && b.Offsite.Waivable():
		l.Status = Warn
		l.Detail = b.Offsite.Reason(b.Destination) + ". The upgrade can go ahead without an off-site copy once you confirm it. " + OffsiteWarning
		l.Remedy = "To keep an off-site copy, configure an S3-compatible destination whose key can read back (backup_destinations_file on the read-only configuration or keys mount) and recreate the container; or confirm the upgrade without one"
	case b.Destination == "":
		l.Status, l.Detail = Fail, "No backup destination is configured (backup_destination)."
		l.Remedy = "Configure one, your own S3-compatible bucket or B2 (Backup and recovery: S3-compatible destinations), then restart varlatchd and run " + run
	case b.Err != nil:
		l.Status, l.Detail = Unknown, "The backup status cannot be read: "+b.Err.Error()+"."
	case b.Last.IsZero():
		l.Status, l.Detail, l.Remedy = Fail, "No backup has been taken yet.", "Run "+run
	case b.Delivered.IsZero():
		l.Status, l.Detail = Fail, "The last backup, "+Ago(in.Now, b.Last)+", was not delivered to "+b.Destination+"."
		l.Remedy = command(d, adminCommand(d, "admin backup test-bucket")) + " says why; then run " + run
	case in.Now.Sub(b.Delivered) > DeliveryMaxAge:
		l.Status, l.Detail, l.Remedy = Fail, "The last delivery to "+b.Destination+" was "+Ago(in.Now, b.Delivered)+".", "Run "+run
	default:
		l.Status, l.Detail = Pass, "The last backup was delivered to "+b.Destination+" "+Ago(in.Now, b.Delivered)+"."
	}
	return l
}

// adminCommand is a backup or restore command: the host's varlatch runs
// it on a systemd host, varlatchd in the container.
func adminCommand(d Deployment, cmd string) string {
	if d == Image {
		return "varlatchd " + cmd
	}
	return "varlatch " + cmd
}

// Line 3: both keys have a Custody Attestation.
func custodyLine(in Input) Line {
	c := in.Host.Custody
	l := Line{ID: LineCustody, Title: "Both keys have a Custody Attestation"}
	var missing []string
	if !c.RootKEK {
		missing = append(missing, fmt.Sprintf("the Root KEK (version %d)", c.RootKEKVersion))
	}
	if !c.BackupKey {
		missing = append(missing, "the Backup Encryption Key")
	}
	switch {
	case c.Err != nil:
		l.Status, l.Detail = Unknown, "The Custody Attestations cannot be read: "+c.Err.Error()+"."
	case len(missing) > 0:
		has := "has"
		if len(missing) > 1 {
			has = "have"
		}
		text := strings.Join(missing, " and ")
		l.Status, l.Detail = Fail, strings.ToUpper(text[:1])+text[1:]+" "+has+" no Custody Attestation: without a copy off the host, a backup helps nobody."
		l.Remedy = "Keep a copy of each key off the host, then record it: " + command(in.Host.Deployment, "varlatchd admin custody attest --key <root-kek|backup-key> --method <copy|passphrase-escrow|shamir-split>")
	default:
		l.Status, l.Detail = Pass, "Both keys have a Custody Attestation."
	}
	return l
}

// Line 4: free space for the snapshot and the database copy, about twice
// the database.
func diskLine(in Input) Line {
	k := in.Host.Disk
	l := Line{ID: LineDisk, Title: "Free space for the snapshot and the database copy"}
	if k.Err != nil {
		l.Status, l.Detail = Unknown, "The data directory's free space cannot be read: "+k.Err.Error()+"."
		return l
	}
	need := 2*uint64(k.Database) + FreeMargin
	l.Detail = fmt.Sprintf("%s free on data volume; the database is %s, and an upgrade needs about twice that (the snapshot and the copy, plus %s).", size(k.Free), size(uint64(k.Database)), size(FreeMargin))
	if !in.Host.IsManagedContainer() {
		l.Detail = fmt.Sprintf("%s free; the database is %s, and an upgrade needs about twice that (the snapshot and the copy, plus %s).", size(k.Free), size(uint64(k.Database)), size(FreeMargin))
	}
	var remedies []string
	if k.Free < need {
		remedies = append(remedies, "Free space on the data directory's filesystem, or grow it")
	}
	if in.Host.IsManagedContainer() && in.Host.Launcher != nil {
		if rf := in.Host.Launcher.RuntimeFree; rf != nil {
			rtNeed := uint64(k.Database) + RuntimeReleaseReserve
			l.Detail += fmt.Sprintf(" Runtime volume: %s free (needs %s for the release and snapshot copy).", size(*rf), size(rtNeed))
			if *rf < rtNeed {
				remedies = append(remedies, "Free space on the runtime volume (/var/lib/varlatch-runtime), or grow it")
			}
		} else {
			l.Detail += " Runtime volume free space is unknown."
		}
	}
	if len(remedies) > 0 {
		l.Status, l.Remedy = Fail, strings.Join(remedies, "; ")
		return l
	}
	l.Status = Pass
	return l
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

// Line 5: no upgrade, rollback, restore hold, maintenance or rollback
// window in the way, and newer is not a version the host undid after its
// stop, or rolled back from (Decision 6).
func inTheWayLine(in Input, newer string, target *release.Target) Line {
	h := in.Host
	l := Line{ID: LineInTheWay, Title: "No upgrade, rollback, restore hold, maintenance or rollback window in the way"}
	var details, remedies []string
	unknown := false
	switch j := h.Upgrade; {
	case h.UpgradeErr != nil:
		details = append(details, "The upgrade journal cannot be read.")
		remedies = append(remedies, "sudo varlatch upgrade says what to do with it")
	case j.Pending():
		what := "upgrade"
		if j.Kind == upgradejournal.Rollback {
			what = "rollback"
		}
		if j.State == upgradejournal.Failed {
			details = append(details, fmt.Sprintf("The %s from %s to %s could not be undone.", what, j.From, j.To))
		} else {
			details = append(details, fmt.Sprintf("The %s from %s to %s is not over (its last step is %q).", what, j.From, j.To, string(j.Step)))
		}
		remedies = append(remedies, "sudo varlatch upgrade finishes or undoes it")
	case j.Undid(newer):
		// Decision 6, by the rule the host helper refuses by: root's
		// journal, which varlatchd cannot write.
		what := "The host undid an upgrade to " + newer + " after it stopped Varlatch for it"
		if j.Kind == upgradejournal.Rollback {
			what = "The host rolled back from " + newer
		}
		details = append(details, what+": an undone version is not offered again from the web.")
		remedies = append(remedies, "Read why (sudo cat /etc/varlatch/upgrade.json); once it is put right, upgrade by hand: sudo varlatch upgrade "+newer+", which writes a new journal and clears this")
	}
	if h.IsManagedContainer() && h.Launcher != nil {
		la := h.Launcher
		if la.OpActive {
			what := la.OpKind
			if what == "" {
				what = "operation"
			}
			if la.OpBlocked {
				details = append(details, fmt.Sprintf("A launcher %s (%s -> %s) is blocked: %s.", what, la.OpFrom, la.OpTo, la.OpBlockedWhy))
				remedies = append(remedies, "Inspect `docker exec <container> launcher status` and fix what blocks recovery")
			} else {
				details = append(details, fmt.Sprintf("A launcher %s (%s -> %s) is in progress (phase %s).", what, la.OpFrom, la.OpTo, la.OpPhase))
				remedies = append(remedies, "Wait for the current launcher operation to finish")
			}
		}
		if newer != "" && slices.Contains(la.Undone, newer) {
			details = append(details, "The launcher undid an upgrade to "+newer+": it is not offered again until cleared.")
			remedy := "Inspect why (`docker exec <container> launcher status`); once put right, run `docker exec <container> launcher clear-undone " + newer + "`"
			if newest := Newer(in.Check, in.Running); newest != "" && newest != newer {
				// A step on the way: the releases after it go through it.
				remedy += ". If " + newer + " itself keeps failing, VARLATCH_RELEASES_ACCEPT=" + newest + " on the container skips it; going back then means restoring a backup"
				if la.AcceptVersion == newest && la.AcceptUsed {
					remedy += ". That acceptance was already used: `docker exec <container> launcher clear-accept " + newest + "` re-arms it"
				}
			}
			remedies = append(remedies, remedy)
		}
		if newer != "" && la.Floor != "" {
			if cmp, ok := release.CompareVersions(newer, la.Floor); ok && cmp < 0 {
				details = append(details, fmt.Sprintf("%s is below the launcher security floor %s.", newer, la.Floor))
				remedies = append(remedies, "Upgrade to a release at or above "+la.Floor)
			}
		}
	}
	if h.RestoreHeld {
		details = append(details, "This installation was restored from an archive and is held.")
		remedies = append(remedies, "Put right what changed since the archive, then run "+command(h.Deployment, adminCommand(h.Deployment, "admin restore resume")))
	}
	if h.Maintenance {
		details = append(details, "Installation maintenance is active.")
		remedies = append(remedies, command(h.Deployment, "varlatchd admin maintenance status")+" says whose it is")
	}
	if h.KeyRotationErr != nil {
		unknown = true
		details = append(details, "Root KEK rotation state cannot be read: "+h.KeyRotationErr.Error()+".")
	} else if h.KeyRotationOpen {
		detail := "A Root KEK rotation is open or unfinished."
		if h.KeyRotationSummary != "" {
			detail = "A Root KEK rotation is open (" + h.KeyRotationSummary + ")."
		}
		details = append(details, detail)
		remedies = append(remedies, command(h.Deployment, "varlatchd admin kek rotate status")+" shows what is left to finish or abort it")
	}
	if target != nil && target.Verified != nil && target.Verified.EndsRollbackWindow {
		switch {
		case h.WindowErr != nil:
			unknown = true
			details = append(details, "The migration journal cannot be read, so it is not known whether "+target.Version+" ends an open rollback window.")
		case h.WindowOpen:
			if h.IsManagedContainer() && h.Launcher.Accepts(target.Version) {
				// Accepted via VARLATCH_RELEASES_ACCEPT; rollbackLine surfaces
				// the irreversibility and two-approval warning.
			} else if h.IsManagedContainer() {
				details = append(details, target.Version+" ends the migration's rollback window, which is still open.")
				remedies = append(remedies, fmt.Sprintf("Set VARLATCH_RELEASES_ACCEPT=%s as a Coolify field or Compose variable, then restart the container, or end the window first: %s", target.Version, command(h.Deployment, "varlatch migrate --finish")))
			} else {
				details = append(details, target.Version+" ends the migration's rollback window, which is still open.")
				remedies = append(remedies, "Upgrade from the host, which asks you to confirm it, or end the window first: sudo varlatch migrate --finish")
			}
		}
	}
	switch {
	case len(remedies) > 0:
		l.Status = Fail
	case unknown:
		l.Status = Unknown
	default:
		l.Status, l.Detail = Pass, "No upgrade or rollback is under way, and nothing holds the installation."
		return l
	}
	l.Detail, l.Remedy = strings.Join(details, " "), strings.Join(remedies, "; ")
	return l
}

// Line 6: the target declares itself rollback-safe for the installed
// release (Decision 4), as `varlatch upgrade` judges it. In launcher-managed
// container mode, an irreversible step may proceed once VARLATCH_RELEASES_ACCEPT
// names the target version and is unused (ADR-0076 Decisions 4 & 6).
func rollbackLine(in Input, newer string, target *release.Target) Line {
	l := Line{ID: LineRollbackSafe, Title: newer + " is rollback-safe for " + in.Running}
	if target == nil || target.Verified == nil {
		l.Status, l.Detail = Unknown, "Not known until the release check verifies "+newer+"."
		return l
	}
	v := target.Verified
	d := v.Declaration()
	floorAboveFrom := false
	effectiveFloor := ""
	if in.Host.IsManagedContainer() {
		if in.Host.Launcher != nil && in.Host.Launcher.Floor != "" {
			effectiveFloor = in.Host.Launcher.Floor
		}
		if v.SecurityFloor != nil {
			if effectiveFloor == "" {
				effectiveFloor = *v.SecurityFloor
			} else if cmp, ok := release.CompareVersions(*v.SecurityFloor, effectiveFloor); ok && cmp > 0 {
				effectiveFloor = *v.SecurityFloor
			}
		}
		if effectiveFloor != "" {
			if cmp, ok := release.CompareVersions(effectiveFloor, in.Running); ok && cmp > 0 {
				floorAboveFrom = true
			}
		}
	}
	endsOpenWindow := in.Host.IsManagedContainer() && v.EndsRollbackWindow && in.Host.WindowOpen

	if d.SafeFor(in.Running, in.Host.Schema) && !floorAboveFrom && !endsOpenWindow {
		l.Status, l.Detail = Pass, newer+" declares itself rollback-safe for "+in.Running+", which opens the upgraded database: going back needs no restore."
		return l
	}

	var why string
	var nonManagedRemedy string
	switch {
	case v.Previous == nil || v.Previous.Version != in.Running:
		checked := "no earlier release"
		if v.Previous != nil {
			checked = v.Previous.Version
		}
		why = newer + " was checked against " + checked + ", not " + in.Running + ": upgrade one release at a time."
		nonManagedRemedy = "Upgrade one release at a time, oldest first: each step is rollback-safe where its release declares it"
	case !v.RollbackSafe:
		why = newer + " does not declare itself rollback-safe for " + in.Running + ": going back means restoring the pre-upgrade snapshot, which loses every change made after it."
		nonManagedRemedy = "Read the release notes, and upgrade from the host, which asks you to confirm it"
	case v.CompatibleFrom > in.Host.Schema:
		why = fmt.Sprintf("Once upgraded, the database needs a varlatchd of schema %d or later, which %s (schema %d) is not: going back means restoring the pre-upgrade snapshot.", v.CompatibleFrom, in.Running, in.Host.Schema)
		nonManagedRemedy = "Read the release notes, and upgrade from the host, which asks you to confirm it"
	case endsOpenWindow:
		why = newer + " ends the migration's rollback window, which is still open: going back means restoring the pre-upgrade snapshot."
		nonManagedRemedy = "Read the release notes, and upgrade from the host, which asks you to confirm it"
	default:
		why = fmt.Sprintf("The security floor (%s) is above %s, so going back cannot run %s without restoring a backup.", effectiveFloor, in.Running, in.Running)
		nonManagedRemedy = "Read the release notes, and upgrade from the host, which asks you to confirm it"
	}

	if !in.Host.IsManagedContainer() {
		l.Status, l.Detail, l.Remedy = Fail, why, nonManagedRemedy
		return l
	}

	la := in.Host.Launcher
	switch {
	case la.Accepts(newer):
		l.Status = Pass
		l.Detail = why + " VARLATCH_RELEASES_ACCEPT=" + newer + " is set and unused; upgrading requires two passkey approvals (one before the pre-flight backup and one after it succeeds). Going back means restoring the backup taken during this upgrade; every change after it would be lost."
	case la != nil && la.AcceptVersion == newer && la.AcceptUsed:
		l.Status = Fail
		used := "already used"
		if la.AcceptOpID != "" {
			used = "already used by operation " + la.AcceptOpID
		}
		l.Detail = why + " VARLATCH_RELEASES_ACCEPT=" + newer + " was " + used + " and stays spent (removing the variable does not retry it)."
		l.Remedy = fmt.Sprintf("If the earlier attempt ended before stopping, run `docker exec <container> launcher clear-accept %s` to re-arm it; otherwise remove VARLATCH_RELEASES_ACCEPT and wait for a newer release", newer)
	default:
		l.Status = Fail
		l.Detail = why + " This upgrade is irreversible and requires VARLATCH_RELEASES_ACCEPT=" + newer + "."
		l.Remedy = fmt.Sprintf("Set VARLATCH_RELEASES_ACCEPT=%s in a Coolify field or Compose variable, then restart the container. Remove it after the upgrade.", newer)
	}
	return l
}
