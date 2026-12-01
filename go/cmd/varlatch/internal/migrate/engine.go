// SPDX-License-Identifier: Apache-2.0

// Package migrate is `varlatch migrate`'s engine (ADR-0059 Decision 9;
// internal docs/design/go-step7.md decisions 2, 14, 19 and 20, slice
// 7.4a): the phases from the last TypeScript release to varlatchd, each
// journalled before it is done, in the source's directory and in the
// target's data directory, so an interruption is continued or undone,
// never guessed at:
//
//  1. preflight: the source is the last TypeScript release (by version
//     and image digest), behind no gate; a fresh backup made, uploaded,
//     downloaded and verified; the target's key files given the source's
//     keys (decision 9);
//  2. the dry run: a full copy from a snapshot of the running source,
//     imported into a scratch directory and checked, timed; the projected
//     downtime held against the budget (decision 19, O7);
//  3. the barrier on the source, its frozen point recorded;
//  4. the final copy: exported at the frozen point, imported into the
//     target, checked (varlatchd's checks, slice 7.3b); any failure lifts
//     the barrier, and the old installation reopens unchanged;
//  5. the switch: the source marked migrated out (it refuses writes from
//     here); the address transfer (slice 7.4b) comes here;
//  6. open: the target's journal says open, and varlatchd may start.
//
// The run key is made per run, handed to each side on a pipe (the export's
// and the checks' stdin), and cleared; it is never in an argument, the
// environment, the journal, a log or the report.
//
// The sides are processes (Source, Target): this package opens no
// database, and imports nothing of the server (G12).
package migrate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/whatwg"
)

// Options are a migration's settings.
type Options struct {
	// MaxDowntime is the downtime budget (O7: 10 minutes by default); the
	// barrier is refused when the dry run projects more.
	MaxDowntime time.Duration
	// Drain is how long the barrier waits for in-flight work.
	Drain time.Duration
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// Say reports progress, one line at a time (nil: silent). It must not
	// wait for a reader (Lines).
	Say func(string)
	// Progress reports the steps of an undo, a rollback or a wait as they
	// start, go on and end (progress.go), one line at a time, some from a
	// goroutine beside Say's; it must not wait for a reader either (nil:
	// none, for a machine's).
	Progress func(string)
	// Work is a directory of this host's for the dry run's scratch
	// database (removed after it).
	Work string
	// Ingress is the source's ingress shape (decision 12); required.
	Ingress Ingress
	// TransferTimeout bounds the wait for the public URL to answer from
	// the target (3 minutes by default: an ACME issuance, a domain move).
	TransferTimeout time.Duration
	// ProbeEvery is the wait between two probes (2 s by default).
	ProbeEvery time.Duration
	// Stage, when set (an image target, whose varlatchd runs as the
	// image's user), is the user a bundle and the dry run's scratch
	// database are given to: each in a directory of its own in StageBase
	// (this source's), which that user owns.
	Stage     *Owner
	StageBase string
	// StageAs, when Stage is not set, gives them once they are needed (a
	// target on this host, whose data directory may be made by the run): nil
	// for a target whose commands run as this user.
	StageAs func(ctx context.Context) (owner *Owner, base string, err error)
	// StageKeep is this run's own directory in StageBase (an image's
	// derived configuration), which the leftovers' cleanup spares.
	StageKeep string
}

// DefaultTransferTimeout bounds the transfer's wait for the public URL.
const DefaultTransferTimeout = 3 * time.Minute

// DefaultMaxDowntime is O7's budget.
const DefaultMaxDowntime = 10 * time.Minute

// DefaultDrain bounds the barrier's wait for in-flight work.
const DefaultDrain = 60 * time.Second

// Engine runs a migration between a Source and a Target.
type Engine struct {
	Source  Source
	Target  Target
	Options Options
	// BEK is the source's Backup Encryption Key file's text, given to the
	// target's key file (nil: none is copied). The caller clears it.
	BEK []byte
	// Prober asks the public URL which installation serves it.
	Prober Prober
	// Maker makes a host target that is not there (slice 7.4e); nil: the
	// target must be there.
	Maker TargetMaker
	// Tailnet is the tailnet handoff's authority (tailnet.go); nil when
	// the source serves no tailnet address.
	Tailnet *TailnetOptions
	// pin replaces the published image's (the tests' fakes only).
	pin *imagePin
	// sleep waits between probes (time.Sleep; the tests' clock).
	sleep func(time.Duration)
	// ticks is the progress lines' ticker (a time.Ticker when nil; the
	// tests' clock).
	ticks func(time.Duration) (<-chan time.Time, func())
	prog  progress
}

// DryRunReport is the dry run's: each part of the projected downtime
// (decision 19), the total against the budget, and the checks.
type DryRunReport struct {
	At       string `json:"at"`
	ExportMs int64  `json:"exportMs"`
	ImportMs int64  `json:"importMs"`
	CheckMs  int64  `json:"checkMs"`
	DrainMs  int64  `json:"drainMs"`
	// HeadroomMs is the variance margin on the measured copy work
	// (max(work/4, 30s)), included in ProjectedMs.
	HeadroomMs int64 `json:"headroomMs"`
	// TransferMs is the address transfer's share, estimated for the
	// ingress shape (decision 19: an ACME issuance or a domain move about
	// a minute, an own proxy's port a few seconds), and the target's
	// restart at open; it is included in ProjectedMs. The dry run cannot
	// measure it: nothing is transferred before the barrier.
	TransferMs       int64         `json:"transferMs"`
	TransferMeasured bool          `json:"transferMeasured"`
	Ingress          Ingress       `json:"ingress"`
	ProjectedMs      int64         `json:"projectedMs"`
	MaxDowntimeMs    int64         `json:"maxDowntimeMs"`
	Fits             bool          `json:"fits"`
	Copy             CopyRecord    `json:"copy"`
	Checks           *CheckSummary `json:"checks,omitempty"`
}

// ErrOverBudget is a dry run whose projection exceeds the budget.
var ErrOverBudget = errors.New("the projected downtime exceeds --max-downtime")

func (e *Engine) now() time.Time {
	if e.Options.Now != nil {
		return e.Options.Now()
	}
	return time.Now()
}

func (e *Engine) say(format string, args ...any) {
	if e.Options.Say != nil {
		e.Options.Say(fmt.Sprintf(format, args...))
	}
}

// save writes the journal in both places: the source's directory first,
// then the target's data directory (varlatchd reads its own there).
func (e *Engine) save(ctx context.Context, j *Journal) error {
	if err := writeJournal(e.Source.Dir(), j); err != nil {
		return fmt.Errorf("the journal in %s: %w", e.Source.Dir(), err)
	}
	if err := e.Target.WriteJournal(ctx, j); err != nil {
		return fmt.Errorf("the journal in the target's data directory: %w", err)
	}
	return nil
}

func (e *Engine) enter(ctx context.Context, j *Journal, p Phase) error {
	j.enter(p, e.now())
	if err := e.save(ctx, j); err != nil {
		return err
	}
	crashPoint("entered " + string(p))
	return nil
}

// projectKeeper is a Source whose project the journal records: the
// commands that go on with a migration use that one only, and refuse when
// the installation is now of another.
type projectKeeper interface {
	KeepProject(p *ComposeProject, reversed bool)
	CheckProject(ctx context.Context) error
}

// keepProject gives the source the journal's project; with check, a
// changed one is refused now, before anything of the command is done (it
// always is before each of the source's docker compose commands that
// changes something).
func (e *Engine) keepProject(ctx context.Context, j *Journal, check bool) error {
	k, ok := e.Source.(projectKeeper)
	if !ok || j == nil {
		return nil
	}
	k.KeepProject(j.Source.Project, reversed(j))
	if !check {
		return nil
	}
	return k.CheckProject(ctx)
}

// reversed is whether j, or the migration before it, records a reverse's
// rebuild of the source.
func reversed(j *Journal) bool {
	return j.Rollback != nil && j.Rollback.Rebuild != nil || j.Source.Project != nil && j.Source.Project.Reversed
}

// checkProject refuses, now, a source that is no longer the project this
// run (and its journal) began with.
func (e *Engine) checkProject(ctx context.Context) error {
	k, ok := e.Source.(projectKeeper)
	if !ok {
		return nil
	}
	return k.CheckProject(ctx)
}

// Status is the source directory's journal (nil when none).
func Status(dir string) (*Journal, error) { return readJournal(dir) }

// Run is `varlatch migrate`: a new migration (or, after an undone or
// stopped one, the next), to the open target; with dryRunOnly, it stops
// after the dry run. A migration that was interrupted is refused: that is
// Resume's.
func (e *Engine) Run(ctx context.Context, dryRunOnly bool) (*Journal, error) {
	unlock, err := lockDir(e.Source.Dir())
	if err != nil {
		return nil, err
	}
	defer unlock()
	j, err := readJournal(e.Source.Dir())
	if err != nil {
		return nil, err
	}
	switch {
	case j != nil && j.Phase == Released && j.CleanupPending():
		return j, fmt.Errorf("the migration %s was undone, but what migrate made of the target (%s) is not all removed: varlatch migrate --abort removes it before a new migration (%s)",
			j.ID, strings.Join(j.Created.Made, ", "), e.removalHelp(j))
	case j == nil, j.Phase == Released, j.Stopped && slices.Contains(beforeBarrier, j.Phase):
	case j.Phase == Open:
		return j, fmt.Errorf("the migration %s is open: this installation was migrated (varlatch migrate --status)", j.ID)
	case j.Phase == RolledBack:
		return j, fmt.Errorf("the migration %s was rolled back: the TypeScript release serves again, and the target holds Go's copy; varlatch migrate --finish --delete-old-data removes it before a new migration", j.ID)
	case j.Phase == Finished && j.Finish != nil && j.Finish.After == RolledBack && j.Finish.DeleteOldData && j.Finish.DoneAt != "":
		// Rolled back, Go's copy discarded: a new migration may start.
	case j.Phase == Finished && j.Finish != nil && j.Finish.After == RolledBack:
		return j, fmt.Errorf("the migration %s was rolled back and finished, but Go's copy is kept: varlatch migrate --finish --delete-old-data removes it before a new migration", j.ID)
	case j.Phase == Finished:
		return j, fmt.Errorf("the migration %s is finished: this installation was migrated, and its rollback window is closed (varlatch migrate --status)", j.ID)
	default:
		return j, fmt.Errorf("the migration %s was interrupted in phase %s: varlatch migrate --resume continues or undoes it (varlatch migrate --status)", j.ID, j.Phase)
	}
	reuse := j != nil && j.Phase != Released && j.Phase != Finished
	return e.start(ctx, j, reuse, dryRunOnly)
}

// start runs from the preflight: on j's id when reuse (a stopped dry run
// or one interrupted before the barrier), else on a new one.
func (e *Engine) start(ctx context.Context, prev *Journal, reuse, dryRunOnly bool) (*Journal, error) {
	// The same migration goes on only from its own installation: a stack
	// that replaced it needs a new migration id.
	kept := &Journal{}
	if reuse {
		kept = prev
	} else if prev != nil {
		kept.Rollback = prev.Rollback
		if p := prev.Source.Project; p != nil && p.Reversed {
			kept.Rollback = &RollbackRecord{Rebuild: &RebuildRecord{}}
		}
	}
	if err := e.keepProject(ctx, kept, false); err != nil {
		return prev, err
	}
	src, err := e.Source.Discover(ctx)
	if err != nil {
		return prev, err
	}
	if src.Release != LastTypeScriptRelease {
		return prev, fmt.Errorf("the source runs %s; a migration starts from the last TypeScript release, %s, only: upgrade it first", orNone(src.Release), LastTypeScriptRelease)
	}
	if err := e.pinned(src); err != nil {
		return prev, err
	}
	ing, err := e.Source.Ingress(ctx)
	if err != nil {
		return prev, err
	}
	if ing.OutboundAllowFromConfig {
		e.say("The source's varlatchd is not running: its outbound allow list (VARLATCH_OUTBOUND_ALLOW) is read from docker compose config, not from its container.")
	}
	id := ""
	if reuse {
		id = prev.ID
	} else if id, err = newID(); err != nil {
		return prev, err
	}
	// A target migrate makes is never on a tailnet: refused before
	// anything is made or backed up (refuseTailnetMade).
	if err := e.refuseTailnetMade(ctx); err != nil {
		return prev, err
	}
	// The target, made when it is not there (slice 7.4e).
	created, err := e.makeTarget(ctx, prev, id, src, ing, dryRunOnly)
	if err != nil {
		return prev, err
	}
	tgt, st, err := e.Target.Describe(ctx)
	if err != nil {
		return prev, err
	}
	head := st.Journal
	if head == nil && st.Database {
		return prev, fmt.Errorf("the target's data directory %s holds a database and no migration journal: a migration imports into an empty one only", tgt.DataDir)
	}
	origin, err := e.sameAddress(ing, tgt)
	if err != nil {
		return prev, err
	}
	if err := e.sameOutbound(ing, tgt); err != nil {
		return prev, err
	}
	e.warnExtraCA(ing, tgt)
	j := &Journal{Format: 1, DryRunOnly: dryRunOnly, Source: src, Target: tgt, MaxDowntime: int64(e.maxDowntime() / time.Second),
		Drain: int64(e.drain() / time.Second), Ingress: e.Options.Ingress, Transfer: &TransferRecord{Origin: origin}, History: []Step{}, Created: created}
	if e.Options.Ingress == Proxy {
		j.Transfer.Publish = ing.WebAddress
	}
	if reuse {
		// The same migration goes on only to the same target.
		// (A journal of a run killed while it made the target records none
		// yet.)
		if prev.Target.Config != "" && (prev.Target.Config != tgt.Config || prev.Target.DataDir != tgt.DataDir) {
			return prev, fmt.Errorf("the migration %s's target is %s (data directory %s), not %s (data directory %s): it goes on to its own target only",
				prev.ID, prev.Target.Config, prev.Target.DataDir, tgt.Config, tgt.DataDir)
		}
		j.History = prev.History
	}
	j.ID = id
	// Another migration's journal: one undone (released), or reversed with
	// its database discarded (rolled back, then finished with its old
	// data deleted), gives way to a new one.
	if head != nil && head.ID != j.ID && head.Phase != Released && !(head.Phase == RolledBack && !st.Database) {
		return prev, fmt.Errorf("the target's data directory holds the migration %s, in phase %s: it is not this one", head.ID, head.Phase)
	}
	if head != nil && head.ID == j.ID && !slices.Contains(beforeBarrier, head.Phase) && head.Phase != Released {
		return prev, fmt.Errorf("the target's journal says the migration %s is in phase %s, the source's %s: varlatch migrate --resume", j.ID, head.Phase, prev.Phase)
	}
	if err := e.enter(ctx, j, Started); err != nil {
		return j, err
	}
	// What a migration interrupted before the barrier built is discarded
	// (decision 14); a new migration's target holds no database.
	if err := e.discard(ctx, j); err != nil {
		return j, e.stopBefore(ctx, j, err)
	}
	if err := e.preflight(ctx, j); err != nil {
		return j, e.stopBefore(ctx, j, err)
	}
	if err := e.prepareTailnet(ctx, j); err != nil {
		if errors.Is(err, errHandoffUnderway) {
			return j, err
		}
		return j, e.stopBefore(ctx, j, err)
	}
	report, err := e.dryRun(ctx, j)
	if err != nil {
		return j, e.stopBefore(ctx, j, err)
	}
	if dryRunOnly || !report.Fits {
		j.Stopped = true
		if err := e.save(ctx, j); err != nil {
			return j, err
		}
		if !report.Fits {
			return j, fmt.Errorf("%w: %s projected, with headroom %s (%s allowed); nothing was switched", ErrOverBudget, ms(report.ProjectedMs), ms(report.HeadroomMs), ms(report.MaxDowntimeMs))
		}
		return j, nil
	}
	return e.cutover(ctx, j)
}

// stopBefore records a migration that failed before the barrier (its
// discard, preflight or dry run: nothing was frozen or switched) as
// stopped, as a dry run that ends is: the next run starts it again, on the
// same id, instead of finding it interrupted (--resume or --abort only).
// A run killed there is still interrupted; --resume says what to do.
func (e *Engine) stopBefore(ctx context.Context, j *Journal, cause error) error {
	j.Stopped = true
	if err := e.save(ctx, j); err != nil {
		return fmt.Errorf("%w; recording it as stopped: %v", cause, err)
	}
	return fmt.Errorf("%w (recorded as stopped: varlatch migrate starts it again once that is fixed)", cause)
}

// pinned refuses a source that is not the last TypeScript release's
// published image: its registry digest, of the pinned repository, must be
// the pinned one.
func (e *Engine) pinned(src SourceInfo) error {
	pin := releasePin()
	if e.pin != nil {
		pin = *e.pin
	}
	switch {
	case src.Digest == "":
		return errors.New("the source's image is not pinned by a registry digest: a migration starts from the last TypeScript release's published image only")
	case src.DigestRepository != pin.Repository || src.Digest != pin.Digest:
		// Repository and digest apart, never joined by "@": the CLI's
		// fail-safe reads what comes before an "@" as possible credentials.
		return fmt.Errorf("the source's image is repository %s, digest %s, not the published %s image: repository %s, digest %s",
			src.DigestRepository, src.Digest, LastTypeScriptRelease, pin.Repository, pin.Digest)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "a release it does not name"
	}
	return s
}

// projectionHeadroom is max(work/4, 30s) in milliseconds.
func projectionHeadroom(workMs int64) int64 {
	return max(workMs/4, int64((30*time.Second)/time.Millisecond))
}

func ms(n int64) string { return (time.Duration(n) * time.Millisecond).Round(time.Second).String() }

func (e *Engine) maxDowntime() time.Duration {
	if e.Options.MaxDowntime > 0 {
		return e.Options.MaxDowntime
	}
	return DefaultMaxDowntime
}

func (e *Engine) drain() time.Duration {
	if e.Options.Drain > 0 {
		return e.Options.Drain
	}
	return DefaultDrain
}

// preflight: no gate on the source, a fresh backup made, uploaded,
// downloaded and verified, and the target's key files given the source's
// keys.
func (e *Engine) preflight(ctx context.Context, j *Journal) error {
	g, err := e.Source.Gate(ctx)
	if err != nil {
		return err
	}
	if g != nil {
		return fmt.Errorf("the source is behind a %s gate (%s): a migration starts from an installation that serves; nothing was done", g.Kind, g.ID)
	}
	// What carries the source's gate: the mark at the switch and the way
	// back need it read and held, so one where they could not is refused
	// before anything of the migration (past the switch nothing is undone).
	if gc, ok := e.Source.(gateChecker); ok {
		v, err := gc.CheckState(ctx)
		if err != nil {
			return fmt.Errorf("preflight: %w; a migration needs the stock Compose file's layout there: varlatchd's "+stateTarget+" on a named volume of its own, the whole of it (move the directory's files to one, then docker compose up -d varlatchd); nothing was done", err)
		}
		j.Source.State = v
	}
	// The import's own check of the target's data directory, made now, so
	// what it would refuse after the barrier is refused before any
	// downtime (rehearsal r16f: a stray name passed the dry run, which
	// imports into scratch, and cost a barrier).
	_, st, err := e.Target.Describe(ctx)
	if err != nil {
		return fmt.Errorf("preflight: the target: %w", err)
	}
	if st.ImportRefusal != "" {
		return fmt.Errorf("preflight: the target's import would be refused: %s; move what is not the migration's out of the data directory (Go's backups/ may stay), or give another target; nothing was done", st.ImportRefusal)
	}
	// What a run killed before it could clean up left on this host: the
	// dry run's scratch directories and the bundles (the lock is held).
	if err := e.Source.CleanLeftovers(); err != nil {
		return fmt.Errorf("preflight: removing what an interrupted run left: %w", err)
	}
	if err := cleanScratch(e.work()); err != nil {
		return fmt.Errorf("preflight: removing what an interrupted run left: %w", err)
	}
	// A target not made yet has no owner to stage for, and left nothing.
	_ = e.staged(ctx)
	if e.Options.Stage != nil && e.Options.StageBase != "" {
		for _, re := range []*regexp.Regexp{leftoverStage, leftoverConf} {
			if err := removeMatchingExcept(e.Options.StageBase, re, true, e.Options.StageKeep); err != nil {
				return fmt.Errorf("preflight: removing what an interrupted run left: %w", err)
			}
		}
	}
	e.say("Preflight: a fresh backup of the source, uploaded, then downloaded and verified.")
	archive, err := e.Source.Backup(ctx)
	if err != nil {
		return fmt.Errorf("preflight: the backup: %w; nothing was done", err)
	}
	if err := e.Source.VerifyBackup(ctx, archive); err != nil {
		return fmt.Errorf("preflight: the backup %s did not verify: %w; nothing was done", archive, err)
	}
	kek, err := e.Source.RootKEK()
	if err != nil {
		return fmt.Errorf("preflight: the source's Root KEK: %w", err)
	}
	defer clear(kek)
	// The keys' files, in a target migrate made, are journalled as its
	// before they are written (struck after, when found the same there).
	added, err := e.recordKeys(j)
	if err != nil {
		return err
	}
	kekState, bekState, err := e.Target.Keys(ctx, kek, e.BEK)
	if err != nil {
		return fmt.Errorf("preflight: the target's keys: %w", err)
	}
	e.strikeKeys(j, added, kekState, bekState)
	j.Preflight = &PreflightRecord{ArchiveID: archive, VerifiedAt: e.now().UTC().Format(time.RFC3339Nano), RootKEK: kekState, BEK: bekState}
	return e.enter(ctx, j, Preflight)
}

// leftoverScratch is a dry run's scratch directory (os.MkdirTemp's
// ".dry-run-" and its digits); leftoverJournal a journal's temporary name.
var (
	leftoverScratch = regexp.MustCompile(`^\.dry-run-[0-9]+$`)
	leftoverJournal = regexp.MustCompile(`^\.migration\.json\.[0-9a-f]{12}\.tmp$`)
	leftoverStage   = regexp.MustCompile(`^\.varlatch-migrate-stage-[0-9]+$`)
)

// cleanScratch removes what a killed run left in its work directory: the
// dry run's scratch directories (directories only) and the journal's
// temporary names (regular files only), by their exact names.
func cleanScratch(dir string) error {
	if err := removeMatching(dir, leftoverScratch, true); err != nil {
		return err
	}
	return removeMatching(dir, leftoverJournal, false)
}

// removeMatching removes dir's entries whose names match: directories
// (whole) when dirs, else regular files; nothing else, no symbolic link.
func removeMatching(dir string, names *regexp.Regexp, dirs bool) error {
	return removeMatchingExcept(dir, names, dirs, "")
}

// removeMatchingExcept is removeMatching sparing the path keep.
func removeMatchingExcept(dir string, names *regexp.Regexp, dirs bool, keep string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !names.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if keep != "" && filepath.Clean(p) == filepath.Clean(keep) {
			continue
		}
		switch {
		case dirs && e.Type().IsDir():
			err = os.RemoveAll(p)
		case !dirs && e.Type().IsRegular():
			err = os.Remove(p)
		default:
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// newRunKey is a run key: 32 random bytes.
func newRunKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// dryRun: the copy from a snapshot of the running source, into a scratch
// directory, checked and timed; nothing of it is kept but the report.
func (e *Engine) dryRun(ctx context.Context, j *Journal) (*DryRunReport, error) {
	e.say("Dry run: a full copy from a snapshot of the running source, imported and checked.")
	runKey, err := newRunKey()
	if err != nil {
		return nil, err
	}
	defer clear(runKey)
	scratch, err := e.scratchDir(ctx)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	start := e.now()
	exported, err := e.Source.Export(ctx, runKey, true)
	if err != nil {
		return nil, fmt.Errorf("the dry run's export: %w; nothing was switched", err)
	}
	defer os.Remove(exported)
	bundle, done, err := e.stage(ctx, exported)
	if err != nil {
		return nil, err
	}
	defer done()
	exportedAt := e.now()
	cp, err := e.Target.Import(ctx, bundle, filepath.Join(scratch, "data"))
	if err != nil {
		return nil, fmt.Errorf("the dry run's import: %w; nothing was switched", err)
	}
	imported := e.now()
	checks, err := e.Target.Check(ctx, bundle, filepath.Join(scratch, "data"), runKey)
	if err != nil {
		return nil, fmt.Errorf("the dry run's checks: %w; nothing was switched", err)
	}
	checked := e.now()
	r := &DryRunReport{At: checked.UTC().Format(time.RFC3339Nano), ExportMs: exportedAt.Sub(start).Milliseconds(),
		ImportMs: imported.Sub(exportedAt).Milliseconds(), CheckMs: checked.Sub(imported).Milliseconds(),
		DrainMs: e.drain().Milliseconds(), MaxDowntimeMs: e.maxDowntime().Milliseconds(), Copy: cp, Checks: &checks,
		TransferMs: (transferEstimate(j.Ingress) + tailnetEstimate(j.Tailnet)).Milliseconds(), Ingress: j.Ingress}
	workMs := r.ExportMs + r.ImportMs + r.CheckMs
	r.HeadroomMs = projectionHeadroom(workMs)
	r.ProjectedMs = r.DrainMs + workMs + r.HeadroomMs + r.TransferMs
	r.Fits = r.ProjectedMs <= r.MaxDowntimeMs
	j.DryRun = r
	if !checks.Passed {
		j.Stopped = true
		if err := e.save(ctx, j); err != nil {
			return r, err
		}
		return r, fmt.Errorf("the dry run's checks failed: %v; nothing was switched", checks.Faults)
	}
	return r, e.enter(ctx, j, DryRun)
}

// scratchDir is a new directory for the dry run's database: in the work
// directory, or, with Stage, in StageBase and given to that user.
func (e *Engine) scratchDir(ctx context.Context) (string, error) {
	if err := e.staged(ctx); err != nil {
		return "", err
	}
	if e.Options.Stage == nil {
		return os.MkdirTemp(e.work(), ".dry-run-")
	}
	dir, err := os.MkdirTemp(e.Options.StageBase, stageDirs)
	if err != nil {
		return "", err
	}
	if err := giveDir(dir, *e.Options.Stage); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// stageDirs is how the directories of a stage are named.
const stageDirs = ".varlatch-migrate-stage-"

// staged settles Options.Stage.
func (e *Engine) staged(ctx context.Context) error {
	if e.Options.Stage != nil || e.Options.StageAs == nil {
		return nil
	}
	owner, base, err := e.Options.StageAs(ctx)
	if err != nil {
		return err
	}
	e.Options.Stage, e.Options.StageBase, e.Options.StageAs = owner, base, nil
	return nil
}

// stage is the bundle as the target's varlatchd reads it: as it is, or,
// with Stage, a copy given to that user (the export's file is the source
// container's user's), in a new directory, which is given last. done
// removes it.
func (e *Engine) stage(ctx context.Context, bundle string) (staged string, done func(), err error) {
	done = func() {}
	if err := e.staged(ctx); err != nil {
		return "", done, err
	}
	if e.Options.Stage == nil {
		return bundle, done, nil
	}
	in, err := os.Open(bundle)
	if err != nil {
		return "", done, err
	}
	defer in.Close()
	dir, err := os.MkdirTemp(e.Options.StageBase, stageDirs)
	if err != nil {
		return "", done, err
	}
	remove := func() { _ = os.RemoveAll(dir) }
	p := filepath.Join(dir, "bundle.jsonl")
	err = makeFor(p, in, *e.Options.Stage)
	if err == nil {
		err = giveDir(dir, *e.Options.Stage)
	}
	if err != nil {
		remove()
		return "", done, fmt.Errorf("staging the bundle for the target's user: %w", err)
	}
	return p, remove, nil
}

func (e *Engine) work() string {
	if e.Options.Work != "" {
		return e.Options.Work
	}
	return e.Source.Dir()
}

// cutover: the barrier, the final copy and its checks, the switch, open.
// A failure before the switch undoes: the barrier lifted, the target's
// database discarded.
func (e *Engine) cutover(ctx context.Context, j *Journal) (*Journal, error) {
	// Journalled before the barrier is asked for: killed while it drains,
	// the resume finds a barrier to lift.
	j.Barrier = &BarrierRecord{}
	if err := e.enter(ctx, j, Barrier); err != nil {
		return j, err
	}
	e.say("Barrier: the source stops taking requests and drains (at most %s).", e.drain())
	b, err := e.Source.Barrier(ctx, e.drain())
	if err != nil {
		return j, e.undo(ctx, j, fmt.Errorf("the barrier: %w", err))
	}
	j.Barrier = &b
	if err := e.save(ctx, j); err != nil {
		return j, e.undo(ctx, j, err)
	}
	crashPoint("barrier held")
	if err := e.checkBarrier(ctx, j); err != nil {
		return j, e.undo(ctx, j, err)
	}
	if err := e.finalCopy(ctx, j); err != nil {
		return j, e.undo(ctx, j, err)
	}
	if err := e.transfer(ctx, j); err != nil {
		return j, err
	}
	if err := e.switchTailnet(ctx, j); err != nil {
		return j, err
	}
	return j, e.switchAndOpen(ctx, j)
}

// finalCopy: the export at the frozen point, the import into the target's
// data directory, the checks.
func (e *Engine) finalCopy(ctx context.Context, j *Journal) error {
	e.say("Final copy: the export at the frozen point, imported into the target and checked.")
	runKey, err := newRunKey()
	if err != nil {
		return err
	}
	defer clear(runKey)
	exported, err := stepOf(e, "exporting the source at its frozen point", func() (string, error) { return e.Source.Export(ctx, runKey, false) })
	if err != nil {
		return fmt.Errorf("the export: %w", err)
	}
	defer os.Remove(exported)
	bundle, done, err := e.stage(ctx, exported)
	if err != nil {
		return err
	}
	defer done()
	cp, err := stepOf(e, "importing it into the target", func() (CopyRecord, error) { return e.Target.Import(ctx, bundle, "") })
	if err != nil {
		return fmt.Errorf("the import: %w", err)
	}
	j.Copy = &cp
	if err := e.enter(ctx, j, Copied); err != nil {
		return err
	}
	checks, err := e.stepChecked("checking the copy", func() (CheckSummary, error) { return e.Target.Check(ctx, bundle, "", runKey) })
	if err != nil {
		return fmt.Errorf("the checks: %w", err)
	}
	j.Copy.Checks = &checks
	if !checks.Passed {
		return fmt.Errorf("the checks failed: %v", checks.Faults)
	}
	return e.enter(ctx, j, Checked)
}

// switchAndOpen: once the public URL answers from the target, the source
// marked migrated out (journalled first: from here the migration goes
// forward only), then the target opened: stopped, its journal open (which
// removes the transfer's gate), started again.
func (e *Engine) switchAndOpen(ctx context.Context, j *Journal) error {
	// The last moment an undo is possible: what the mark needs is there.
	if err := e.checkBarrier(ctx, j); err != nil {
		return e.undo(ctx, j, err)
	}
	if err := e.enter(ctx, j, Switched); err != nil {
		return err
	}
	if err := e.switchSource(ctx, j); err != nil {
		return err
	}
	e.say("Switched: the source refuses writes from now on.")
	return e.open(ctx, j)
}

// checkBarrier refuses a source that is not behind the migration's barrier,
// as its server would find it.
func (e *Engine) checkBarrier(ctx context.Context, j *Journal) error {
	gc, ok := e.Source.(gateChecker)
	if !ok {
		return nil
	}
	if err := gc.CheckGate(ctx, barrierGate(j)); err != nil {
		return fmt.Errorf("the source is not behind the migration's barrier: %w", err)
	}
	return nil
}

// switchSource marks the source migrated out (migratedOut). A source whose
// varlatchd runs in its Tailscale sidecar's network lost that network when
// the forward handoff stopped the sidecar (sidecarOwned): its varlatchd
// exits so (it reaches Postgres through that network too), and the mark,
// a command in its container, cannot run. The sidecar is started for the
// mark, and varlatchd with it, then stopped again. Its node comes up under
// its temporary name (the name is the target's node's from the handoff),
// as the reverse starts it. Marking the source before the handoff instead
// would leave a failed handoff no undo: a migrated-out gate is not lifted.
// Each step holds when it is done again, so --resume from switched runs
// them all again.
func (e *Engine) switchSource(ctx context.Context, j *Journal) error {
	ts, ok := e.Source.(TailnetSource)
	owned := ok && sidecarOwned(j)
	if sh, ok := e.Source.(networkSharer); owned && ok {
		// Only a varlatchd in the sidecar's network lost it with the
		// sidecar: one with its own network is marked as it is.
		shared, err := sh.SharesTailnetNetwork(ctx)
		if err != nil {
			return fmt.Errorf("reading whether the source's varlatchd runs in its tailnet sidecar's network: %w; varlatch migrate --resume goes on", err)
		}
		owned = shared
	}
	stop := func() error {
		return e.step("stopping the source's tailnet sidecar", func() error { return stopSidecar(ctx, ts) })
	}
	if owned {
		temp := "its temporary name"
		if j.Tailnet != nil && j.Tailnet.Handoff != nil && j.Tailnet.Handoff.ServingTemp != "" {
			temp = j.Tailnet.Handoff.ServingTemp
		}
		// Started without its barrier, it would take requests again.
		start := ts.StartTailnet
		if gc, ok := e.Source.(gateChecker); ok {
			if err := e.checkBarrier(ctx, j); err != nil {
				return fmt.Errorf("%w, so its sidecar and its varlatchd are not started to mark it migrated out: put its state volume back as it was when the migration began, then varlatch migrate --resume goes on", err)
			}
			start = func(ctx context.Context) error { return gc.StartTailnetGated(ctx, barrierGate(j)) }
		}
		e.say("Tailnet: the source's sidecar starts again (its node under %s), so that its varlatchd, which shares its network, is marked migrated out; then it stops.", temp)
		if err := e.step("starting the source's tailnet sidecar", func() error { return start(ctx) }); err != nil {
			// The sidecar may have started and varlatchd not: as the
			// handoff left it, the old node off the tailnet.
			if serr := stop(); serr != nil {
				err = fmt.Errorf("%w; stopping the sidecar again: %v", err, serr)
			}
			return fmt.Errorf("starting the source's tailnet sidecar to mark the source migrated out: %w; varlatch migrate --resume goes on", err)
		}
		crashPoint("switch sidecar started")
		if err := e.step(fmt.Sprintf("waiting for the source's varlatchd to answer (at most %s)", sourceReadyWait), func() error { return e.sourceAnswers(ctx) }); err != nil {
			if serr := stop(); serr != nil {
				err = fmt.Errorf("%w; stopping the sidecar again: %v", err, serr)
			}
			return fmt.Errorf("%w; varlatch migrate --resume goes on", err)
		}
	}
	if err := e.migratedOut(ctx, j); err != nil {
		if owned {
			// As the handoff left it: the old node off the tailnet.
			if serr := stop(); serr != nil {
				return fmt.Errorf("%w; stopping the source's tailnet sidecar again: %v", err, serr)
			}
		}
		return err
	}
	crashPoint("switch marked")
	if owned {
		if err := stop(); err != nil {
			return fmt.Errorf("stopping the source's tailnet sidecar after the source was marked migrated out: %w; varlatch migrate --resume goes on", err)
		}
	}
	return nil
}

// stopSidecar stops the source's tailnet sidecar on a context of its own
// (context.WithoutCancel, within sidecarStopWait): a stop is cleanup, done
// even when the run's ctx is done (a handoff past its deadline). It is no
// help against Ctrl-C or a kill: varlatch migrate handles no signal, so
// either ends the process wherever it is, and the old node may stay on the
// tailnet until the next run (--resume, or --abort before the switch) stops
// it.
func stopSidecar(ctx context.Context, ts TailnetSource) error {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sidecarStopWait)
	defer cancel()
	return ts.StopTailnet(sctx)
}

// networkSharer is a source that says whether its varlatchd runs in its
// tailnet sidecar's network (Compose: network_mode service:tailscale).
// A source that does not say is taken to.
type networkSharer interface {
	SharesTailnetNetwork(ctx context.Context) (bool, error)
}

// sourceReadyWait bounds the wait for the source's varlatchd, restarted
// with its sidecar, to answer a command in its container; it is asked
// every sourceReadyEvery, each ask within sourceReadyAsk (a command that
// hangs does not outlast the wait). sidecarStopWait bounds a stop of the
// sidecar.
var (
	sourceReadyWait, sourceReadyEvery, sourceReadyAsk = time.Minute, 2 * time.Second, 15 * time.Second
	sidecarStopWait                                   = 2 * time.Minute
)

// sourceAnswers waits, at most sourceReadyWait, for the source's varlatchd
// to answer its gate's status (a command in its container): restarted
// with its sidecar, it may not be up yet.
func (e *Engine) sourceAnswers(ctx context.Context) error {
	sleep := e.sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	deadline := e.now().Add(sourceReadyWait)
	for {
		ask := min(max(deadline.Sub(e.now()), time.Second), sourceReadyAsk)
		actx, cancel := context.WithTimeout(ctx, ask)
		_, err := e.Source.Gate(actx)
		cancel()
		if err == nil || permanent(err) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !e.now().Before(deadline) {
			return fmt.Errorf("the source's varlatchd did not answer within %s of its sidecar's start: %w", sourceReadyWait, err)
		}
		sleep(sourceReadyEvery)
	}
}

// testReverseAfterWindowEnd keeps a migration into a target that says its
// data does not go back reversible all the same: set in G5's and the
// rehearsals' test builds only (testonly.go), whose reverse runs against
// this release's varlatchd, with no row the TypeScript release refuses. A
// release build never sets it (testonly_off_test.go).
var testReverseAfterWindowEnd bool

// endWindowAtOpen records in both journals that the migration has no
// rollback window: its target's data does not go back to the TypeScript
// release.
func (e *Engine) endWindowAtOpen(ctx context.Context, j *Journal, release string) error {
	j.WindowEnded = &WindowEndedRecord{Release: release, At: e.now().UTC().Format(time.RFC3339Nano)}
	if err := e.save(ctx, j); err != nil {
		return err
	}
	e.say("varlatchd %s's data does not go back to the TypeScript release: this migration has no rollback window (varlatch migrate --rollback refuses). The TypeScript installation's data stays until varlatch migrate --finish --delete-old-data.", release)
	return nil
}

// endWindowIfIrreversible records the end of the window of an open
// migration whose target's data does not go back, when its journal does
// not yet: one an older varlatch opened, which did not read the target's
// reversible. The source's journal only: Go's is beside its running
// varlatchd, which reports the window closed from its schema already
// (migrationWindowOpen), and --rollback is refused from the target's state
// whatever either journal says.
func (e *Engine) endWindowIfIrreversible(ctx context.Context, j *Journal) error {
	if j.WindowEnded != nil || testReverseAfterWindowEnd {
		return nil
	}
	info, st, err := e.Target.Describe(ctx)
	if err != nil || !st.NotReversible {
		return err
	}
	j.WindowEnded = &WindowEndedRecord{Release: info.Release, At: e.now().UTC().Format(time.RFC3339Nano)}
	if err := writeJournal(e.Source.Dir(), j); err != nil {
		return fmt.Errorf("the journal in %s: %w", e.Source.Dir(), err)
	}
	e.say("varlatchd %s's data does not go back to the TypeScript release: this migration has no rollback window (varlatch migrate --rollback refuses). The TypeScript installation's data stays until varlatch migrate --finish --delete-old-data.", info.Release)
	return nil
}

// open restarts the target out of the transfer's isolation: stopped, its
// journal open (varlatchd removes the gate first), started. Interrupted
// anywhere, --resume finishes it (finishOpen).
func (e *Engine) open(ctx context.Context, j *Journal) error {
	info, st, err := e.Target.Describe(ctx)
	if err != nil {
		return err
	}
	if st.NotReversible && !testReverseAfterWindowEnd && j.WindowEnded == nil {
		// A target whose data does not go back to the TypeScript release
		// (schema 11, the viewer role): the window ends as the migration
		// opens, recorded in both journals before it does, so --rollback
		// refuses before Go's barrier or anything else (decision 17).
		if err := e.endWindowAtOpen(ctx, j, info.Release); err != nil {
			return err
		}
	}
	if st.Running {
		// The live open: the source's journal open, then the running
		// target ends its gate and writes its own journal open.
		j.enter(Open, e.now())
		if err := writeJournal(e.Source.Dir(), j); err != nil {
			return fmt.Errorf("the journal in %s: %w", e.Source.Dir(), err)
		}
		crashPoint("open source")
		if err := e.Target.OpenLive(ctx, j.ID); err != nil {
			return fmt.Errorf("opening the target: %w; varlatch migrate --resume finishes it", err)
		}
	} else {
		if err := e.enter(ctx, j, Open); err != nil {
			return fmt.Errorf("opening the target: %w; varlatch migrate --resume finishes it", err)
		}
		if err := e.Target.Start(ctx); err != nil {
			return e.waitForHuman(err, "The migration is open; start the target, then varlatch migrate --resume checks it serves.")
		}
	}
	at := "its address"
	if j.Transfer != nil {
		at = j.Transfer.Origin
	}
	e.say("Open: the target serves the migrated installation at %s.", at)
	return nil
}

// migratedOut marks the source migrated out, unless it already is.
func (e *Engine) migratedOut(ctx context.Context, j *Journal) error {
	g, err := e.Source.Gate(ctx)
	if err != nil {
		return err
	}
	if g != nil && g.Kind == "migrated-out" {
		return nil
	}
	if g == nil || g.Kind != "migration" || (j.Barrier.GateID != "" && g.ID != j.Barrier.GateID) {
		// Switched, yet the barrier is gone: it was lifted (or replaced)
		// by hand. The old installation may have taken writes since the
		// frozen point, which the target does not hold. Not automated.
		now := "no gate"
		if g != nil {
			now = fmt.Sprintf("a %s gate (%s)", g.Kind, g.ID)
		}
		return fmt.Errorf("the migration %s is switched, but the source holds %s, not its barrier %s: the barrier was lifted outside varlatch migrate. "+
			"A person must decide: marking the source migrated out now loses every write it took since the frozen point (audit position %s), "+
			"which the target does not have; varlatch migrate does neither on its own", j.ID, now, j.Barrier.GateID, j.Barrier.AuditPosition)
	}
	return e.Source.MarkMigratedOut(ctx, g.ID)
}

// undo lifts the barrier (the gate the source holds now, if it is a
// migration barrier), discards the target's database, and journals the
// migration released; cause is returned, with what undoing could not do.
func (e *Engine) undo(ctx context.Context, j *Journal, cause error) error {
	from := j.Phase
	e.say("Undoing: %v.", cause)
	// Marked first: an undo held up (a step for the operator, a side that
	// failed) is resumed as an undo, never as what it undid.
	if !j.Undoing {
		j.Undoing = true
		var save error
		if e.targetUnmade(j) {
			save = writeJournal(e.Source.Dir(), j)
		} else {
			save = e.save(ctx, j)
		}
		if save != nil {
			return fmt.Errorf("%w; undoing could not start: %v", cause, save)
		}
	}
	// In the transfer: the tailnet name goes back first, then the target
	// stops, then the barrier is lifted, then the source's ingress starts
	// (returnAddress says why in that order). With the ingress stopped,
	// nothing reaches the source between the two. While the name is not
	// back, neither the target nor the address moves: --resume goes on.
	var problems []error
	// nameBack: the tailnet name is back with the source, or none moved.
	// stopped: the target is stopped, or nothing of it was asked to stop.
	nameBack, stopped := true, true
	if from == Transfer {
		// The tailnet name first, then the address (decision 12's reverse
		// order); an address is never given back while the name is not.
		if err := e.stepIf(nameMoved(j), "giving the tailnet name back", func() error { return e.unwindTailnet(ctx, j) }); errors.Is(err, ErrAwaitingOperator) {
			// The operator's step first (exit 75); --resume goes on with
			// the undo.
			return fmt.Errorf("%w; undoing waits: %w", cause, err)
		} else if err != nil {
			problems = append(problems, err)
			nameBack = false
		} else {
			stop := e.stepAll("stopping the target", func() []error { return e.stopTargetForUndo(ctx) })
			stopped = len(stop) == 0
			problems = append(problems, stop...)
			crashPoint("undo target stopped")
		}
	}
	// open: the source is behind no gate now. Otherwise closed says why its
	// ingress is not started.
	released, open, closed := false, false, ""
	g, err := e.Source.Gate(ctx)
	var changed *ProjectChangedError
	switch {
	case slices.Contains(beforeBarrier, from) && errors.As(err, &changed):
		// No barrier was asked for yet, so the source holds none of this
		// migration's: an installation that is another now is left as it
		// is, and the migration ends, so that a new one can start.
		e.say("The source was not asked (%v): this migration had not asked it for a barrier.", err)
		open = true
	case err != nil:
		problems = append(problems, fmt.Errorf("reading the source's gate: %w", err))
		closed = "could not confirm the source's gate is lifted, so its %s is not started again"
	case g != nil && g.Kind == "migration":
		if err := e.step("lifting the source's barrier", func() error { return e.Source.Release(ctx, g.ID) }); err != nil {
			problems = append(problems, fmt.Errorf("lifting the barrier %s: %w", g.ID, err))
			closed = "the source's %s is not started again while its barrier stands"
		} else {
			released, open = true, true
			crashPoint("undo released")
		}
	case g != nil:
		problems = append(problems, fmt.Errorf("the source is behind a %s gate (%s), not a migration barrier: left as it is", g.Kind, g.ID))
		closed = "the source's %s is not started again while its gate stands"
	default:
		open = true
	}
	if from == Transfer && nameBack {
		switch {
		case !stopped:
			// The target may still hold the address (an image's service
			// the operator stops, a unit that would not stop): the source's
			// ingress would collide with it or race it, and a wait would
			// probe the target. Left for --resume once it is stopped.
			problems = append(problems, fmt.Errorf("the source's %s is not started again while the target may still serve the address", ingressPart(j.Ingress)))
		case !open:
			problems = append(problems, fmt.Errorf(closed, ingressPart(j.Ingress)))
		default:
			back := e.stepAll(fmt.Sprintf("starting the source's %s again", ingressPart(j.Ingress)), func() []error { return e.returnAddress(ctx, j) })
			crashPoint("undo address started")
			problems = append(problems, back...)
			// The old installation is reopened only once it answers at its
			// address: its ingress started is not yet its dashboard
			// listening (7.8b rehearsal, run r12). A journal that records
			// no address (one from before the transfer record) has none to
			// check.
			switch {
			case len(back) > 0:
			case j.Transfer == nil || j.Transfer.Origin == "":
				e.say("The source's %s was started again; the journal records no address to check it at.", ingressPart(j.Ingress))
			default:
				want := ""
				if j.Copy != nil {
					want = j.Copy.InstallationID
				}
				if err := e.step(e.awaiting(j, "the TypeScript release"), func() error { return e.waitForTypeScript(ctx, j, want) }); err != nil {
					problems = append(problems, fmt.Errorf("the source's %s was started again, but %w", ingressPart(j.Ingress), err))
					if !j.UndoUnanswered {
						j.UndoUnanswered = true
						if err := e.save(ctx, j); err != nil {
							problems = append(problems, fmt.Errorf("recording that the source did not answer: %w", err))
						}
					}
				}
			}
		}
	}
	// The target's database is discarded once the name is back: while it
	// is not, a --resume may start the target again, which needs it. A
	// target that may still run keeps it too: discarding it would only say
	// to stop the target first, again. A target migrate was making and is
	// not there has none.
	unmade := e.targetUnmade(j)
	if !unmade && nameBack && stopped {
		if err := e.step("discarding the target's database", func() error { return e.discard(ctx, j) }); err != nil {
			problems = append(problems, fmt.Errorf("discarding the target's database: %w", err))
		}
		crashPoint("undo discarded")
	}
	if len(problems) > 0 {
		// Not released: the journal stays where it was, for --resume.
		return fmt.Errorf("%w; undoing did not finish (%v): varlatch migrate --resume tries again", cause, errors.Join(problems...))
	}
	j.Undone = &UndoneRecord{From: from, Why: cause.Error(), Released: released, At: e.now().UTC().Format(time.RFC3339Nano)}
	j.Undoing, j.UndoUnanswered = false, false
	if unmade {
		// The target was being made: only the source's journal.
		j.enter(Released, e.now())
		if err := writeJournal(e.Source.Dir(), j); err != nil {
			return err
		}
		if err := e.undoMade(j); err != nil {
			return fmt.Errorf("%w; it was undone, but what migrate made of the target is not all removed: %v; varlatch migrate --abort (or --resume) finishes it (%s)", cause, err, e.removalHelp(j))
		}
		return fmt.Errorf("%w; what migrate made of the target is removed, and the old installation runs unchanged", cause)
	}
	if err := e.enter(ctx, j, Released); err != nil {
		did := "the barrier lifted, the target's database discarded"
		if from == Transfer {
			did = "the target stopped, the barrier lifted, the address returned, the target's database discarded"
		}
		return fmt.Errorf("%w; it was undone (%s), but a journal could not say released: %v; varlatch migrate --resume finishes it", cause, did, err)
	}
	// The target migrate made goes too, once both journals say released.
	if err := e.undoMade(j); err != nil {
		return fmt.Errorf("%w; it was undone, but what migrate made of the target is not all removed: %v; varlatch migrate --abort (or --resume) finishes it (%s)", cause, err, e.removalHelp(j))
	}
	return fmt.Errorf("%w; the barrier was lifted and the old installation reopened unchanged", cause)
}

// discard removes the database this migration built in the target's data
// directory, when there is one; one of another migration, or of none, is
// never removed.
func (e *Engine) discard(ctx context.Context, j *Journal) error {
	_, st, err := e.Target.Describe(ctx)
	if err != nil {
		return err
	}
	switch {
	case !st.Database:
		return nil
	case st.Journal == nil || st.Journal.ID != j.ID:
		return fmt.Errorf("the target's database is not this migration's (its journal names %v): it is left as it is", st.Journal)
	}
	return e.Target.Discard(ctx, j.ID)
}

// Resume is `varlatch migrate --resume`: an interrupted migration
// continued or undone, by its journal's phase (decision 14's stated
// states):
//   - before the barrier: redone from the preflight (the source ran
//     unchanged; what the target holds is discarded);
//   - between the barrier and the switch: undone (the barrier lifted, the
//     old installation reopened unchanged, the target's database
//     discarded);
//   - transfer: the public URL checked again, then switched and opened (or,
//     in the public and proxy shapes, the address given back and undone);
//   - switched: continued to open (the source refuses writes);
//   - open or released: finished on the target if it was not (its journal
//     open and its service started, or its journal released), else
//     nothing.
func (e *Engine) Resume(ctx context.Context) (*Journal, error) {
	unlock, err := lockDir(e.Source.Dir())
	if err != nil {
		return nil, err
	}
	defer unlock()
	j, err := readJournal(e.Source.Dir())
	if err != nil {
		return nil, err
	}
	if j == nil {
		return nil, fmt.Errorf("%s holds no migration journal: there is nothing to resume", e.Source.Dir())
	}
	if err := e.keepProject(ctx, j, slices.Contains(held, j.Phase) || slices.Contains(reverseHeld, j.Phase) || j.Phase == Transfer || j.Phase == Switched || j.Phase == RollbackTransfer); err != nil {
		return j, err
	}
	if slices.Contains(reverseHeld, j.Phase) || j.Phase == RollbackTransfer || j.Phase == RolledBack {
		return j, e.resumeReverse(ctx, j)
	}
	if j.Phase == Finished {
		if j.Finish == nil {
			return j, nil
		}
		// Go's journal first: the same migration, and finished there too
		// (written now when a run was killed between the two journals).
		if err := e.finishAgrees(ctx, j); err != nil {
			return j, err
		}
		if j.Finish.DoneAt == "" {
			e.say("The migration %s's --finish was interrupted: it goes on.", j.ID)
			return j, e.finishRemove(ctx, j)
		}
		return j, nil
	}
	switch {
	case j.Undoing && j.Phase != Released:
		e.say("The migration %s was being undone: undoing goes on.", j.ID)
		return j, e.undo(ctx, j, errors.New("undoing resumed"))
	case slices.Contains(beforeBarrier, j.Phase):
		e.say("The migration %s stopped before the barrier: it starts again from the preflight.", j.ID)
		return e.start(ctx, j, true, j.DryRunOnly)
	case slices.Contains(held, j.Phase):
		e.say("The migration %s was interrupted in phase %s: it is undone.", j.ID, j.Phase)
		return j, e.undo(ctx, j, fmt.Errorf("interrupted in phase %s", j.Phase))
	case j.Phase == Transfer:
		e.say("The migration %s is transferring its address: the public URL is checked again.", j.ID)
		if err := e.transfer(ctx, j); err != nil {
			return j, err
		}
		if err := e.switchTailnet(ctx, j); err != nil {
			return j, err
		}
		return j, e.switchAndOpen(ctx, j)
	case j.Phase == Switched:
		e.say("The migration %s was switched: it goes on to open.", j.ID)
		if err := e.switchSource(ctx, j); err != nil {
			return j, err
		}
		return j, e.open(ctx, j)
	case j.Phase == Open:
		if err := e.finishOpen(ctx, j); err != nil {
			return j, err
		}
		if err := e.endWindowIfIrreversible(ctx, j); err != nil {
			return j, err
		}
		return j, e.finishRestore(ctx, j)
	case j.Phase == Released:
		return j, e.removalFailed(j, e.finishReleased(ctx, j))
	}
	return j, nil
}

// finishOpen finishes an open the source's journal records: the target's
// journal open (which removes its gate) and its service running. Done
// already, it changes nothing.
func (e *Engine) finishOpen(ctx context.Context, j *Journal) error {
	_, st, err := e.Target.Describe(ctx)
	if err != nil {
		return err
	}
	if st.Barrier != "" && j.Rollback != nil && j.Rollback.Undone != nil {
		// A reverse undone, interrupted before Go's barrier was lifted:
		// lifted now, through the running varlatchd or, stopped, on its
		// data directory (varlatchd's release works offline too).
		if rt, ok := e.Target.(ReverseTarget); ok {
			if rs, ok := e.Source.(ReverseSource); ok {
				if err := e.checkHeld(ctx, j, rs); err != nil {
					return notHeld(fmt.Errorf("the reverse of the migration %s was undone, but Go's barrier stands", j.ID), j, "it is not lifted", err)
				}
			}
			e.say("The reverse of the migration %s was undone, but Go's barrier stands: it is lifted.", j.ID)
			if err := rt.ReleaseBarrier(ctx, j.ID); err != nil {
				return err
			}
			_, st, err = e.Target.Describe(ctx)
			if err != nil {
				return err
			}
		}
	}
	if st.Barrier == "" && j.Rollback != nil && j.Rollback.Undone != nil && !j.Rollback.Undone.Released {
		// Lifted (now, or by a run killed before it journalled it).
		// The source's journal only, as undoReverse writes it.
		j.Rollback.Undone.Released = true
		if err := writeJournal(e.Source.Dir(), j); err != nil {
			return err
		}
	}
	if st.Journal != nil && st.Journal.ID == j.ID && st.Journal.Phase == Open && !st.Gate && st.Running {
		return nil
	}
	e.say("The migration %s is open, but the target does not serve it yet: it is opened.", j.ID)
	if st.Running {
		return e.Target.OpenLive(ctx, j.ID)
	}
	if err := e.Target.WriteJournal(ctx, j); err != nil {
		return err
	}
	if err := e.Target.Start(ctx); err != nil {
		return e.waitForHuman(err, "Then varlatch migrate --resume checks it serves.")
	}
	return nil
}

// waitForHuman is err, or, when it is a step for the operator (an image's
// service to start or stop), its instruction said with what follows, and
// ErrAwaitingOperator.
func (e *Engine) waitForHuman(err error, then string) error {
	var human *HumanStep
	if !errors.As(err, &human) {
		return err
	}
	e.say("%s %s", human.Instruction, then)
	return ErrAwaitingOperator
}

// finishReleased finishes an undo the source's journal records: the
// target's journal released (which removes the transfer's gate).
func (e *Engine) finishReleased(ctx context.Context, j *Journal) error {
	if j.Created != nil && j.Created.Undone != "" {
		return nil // the target migrate made is gone
	}
	if j.Created == nil || e.Maker == nil || !e.Maker.Missing() {
		_, st, err := e.Target.Describe(ctx)
		if err != nil {
			return err
		}
		if st.Journal != nil && st.Journal.ID == j.ID && !(st.Journal.Phase == Released && !st.Gate) {
			if st.Running {
				if err := e.Target.Stop(ctx); err != nil {
					return e.waitForHuman(err, "Then run varlatch migrate --resume (or --abort) again.")
				}
			}
			if err := e.Target.WriteJournal(ctx, j); err != nil {
				return err
			}
		}
	}
	return e.undoMade(j)
}

// Abort is `varlatch migrate --abort`: a migration not yet switched
// undone on purpose, from any phase before the switch (the address
// returned first, during the transfer). A switched one is not: it goes
// forward only.
func (e *Engine) Abort(ctx context.Context) (*Journal, error) {
	unlock, err := lockDir(e.Source.Dir())
	if err != nil {
		return nil, err
	}
	defer unlock()
	j, err := readJournal(e.Source.Dir())
	if err != nil {
		return nil, err
	}
	if j != nil && (slices.Contains(held, j.Phase) || slices.Contains(reverseHeld, j.Phase) || j.Phase == Transfer || j.Phase == RollbackTransfer) {
		if err := e.keepProject(ctx, j, true); err != nil {
			return j, err
		}
	} else if err := e.keepProject(ctx, j, false); err != nil {
		return j, err
	}
	switch {
	case j == nil:
		return nil, fmt.Errorf("%s holds no migration journal: there is nothing to abort", e.Source.Dir())
	case j.Phase == Released && j.CleanupPending():
		// Undone, but what migrate made of the target is not all removed:
		// removing it goes on.
		return j, e.removalFailed(j, e.finishReleased(ctx, j))
	case j.Phase == Released:
		return j, nil
	case slices.Contains(reverseHeld, j.Phase) || j.Phase == RollbackTransfer:
		if j.Rollback == nil {
			return j, fmt.Errorf("the migration %s is in phase %s, but its journal records no reverse", j.ID, j.Phase)
		}
		// An undo already begun (by a 0.50.0 CLI only) goes on, as in
		// undoReverse.
		if served := servedAt(j); served != "" && !j.Rollback.Undoing {
			return j, fmt.Errorf("cannot abort the reverse of migration %s: the rebuilt installation may have accepted writes since %s; resume instead (varlatch migrate --resume)", j.ID, served)
		}
		err := e.undoReverse(ctx, j, errors.New("aborted by the operator"))
		// Only an undo that is done, Go's barrier lifted and journalled so,
		// is what was asked for.
		var done undoneError
		if errors.As(err, &done) {
			return j, nil
		}
		return j, err
	case j.Phase == RolledBack:
		return j, fmt.Errorf("the migration %s was rolled back: the TypeScript release serves; going to Go again is a new migration (after varlatch migrate --finish)", j.ID)
	case j.Phase == Finished:
		return j, fmt.Errorf("the migration %s is finished: its rollback window is closed, and nothing of it is undone", j.ID)
	case j.Phase == Open && j.Rollback != nil && (j.Rollback.Unrestored != "" || j.Rollback.Undone != nil && !j.Rollback.Undone.Released):
		if err := e.finishOpen(ctx, j); err != nil {
			return j, err
		}
		return j, e.finishRestore(ctx, j)
	case j.Phase == Switched || j.Phase == Open:
		return j, fmt.Errorf("the migration %s is %s: past its switch it goes forward only (varlatch migrate --resume)", j.ID, j.Phase)
	}
	err = e.undo(ctx, j, errors.New("aborted by the operator"))
	if j.Phase == Released && !j.CleanupPending() {
		return j, nil
	}
	return j, err
}

// RunKeyText is a run key as the sides read it: 64 lowercase hex digits
// and a newline. The caller clears it.
func RunKeyText(k []byte) []byte {
	out := make([]byte, hex.EncodedLen(len(k))+1)
	hex.Encode(out, k)
	out[len(out)-1] = '\n'
	return out
}

// sameOutbound holds the target's outbound allow list to the source's
// (VARLATCH_OUTBOUND_ALLOW, the same entries as outbound_allow): the
// private destinations the TypeScript server reached stay reachable.
//   - A target that sets no outbound_allow while the source allows some
//     is refused, nothing done: Go would refuse every one of them (Sync
//     Targets, webhooks, OIDC issuers, the audit export) once it serves,
//     and the fix is one line of its configuration. A target migrate
//     makes carries the source's list, so it is never refused.
//   - A target whose list lacks some of the source's entries goes on,
//     with a warning naming them: a wider entry of its own may cover
//     them, which comparing entries cannot tell.
func (e *Engine) sameOutbound(ing IngressInfo, tgt TargetInfo) error {
	src := allowEntries(ing.OutboundAllow)
	if len(src) == 0 {
		return nil
	}
	have := allowEntries(tgt.OutboundAllow)
	if len(have) == 0 {
		return fmt.Errorf("preflight: the source allows private destinations (VARLATCH_OUTBOUND_ALLOW=%s), and the target's configuration %s sets no outbound_allow, so the Go installation would refuse them all: add the line outbound_allow = %s to it; nothing was done",
			ing.OutboundAllow, tgt.Config, ing.OutboundAllow)
	}
	var missing []string
	for _, x := range src {
		if !slices.Contains(have, x) {
			missing = append(missing, x)
		}
	}
	if len(missing) > 0 {
		e.say("Warning: the target's outbound_allow (%s) lacks entries the source allows (%s): unless its own entries cover them, the Go installation refuses those destinations; the source's list is VARLATCH_OUTBOUND_ALLOW=%s.",
			tgt.OutboundAllow, strings.Join(missing, ","), ing.OutboundAllow)
	}
	return nil
}

// warnExtraCA says that the source's extra certificate authorities
// (NODE_EXTRA_CA_CERTS) do not carry over: the Go server does not read that
// variable. A migration goes on, since none of its own steps need them, and
// the host's roots may have them already.
func (e *Engine) warnExtraCA(ing IngressInfo, tgt TargetInfo) {
	if ing.ExtraCACerts == "" {
		return
	}
	where := "add the authority to this host's trust store, or set SSL_CERT_FILE for its unit (systemctl edit <unit>: [Service], Environment=SSL_CERT_FILE=<file>; a file the service may read, not under /home)"
	if tgt.Kind == "image" {
		where = "mount a file into its service, and set SSL_CERT_FILE to it in the service's environment"
	}
	e.say("Warning: the source's varlatchd trusts certificate authorities of its own (%s=%q, a file in its container), and the Go installation does not read that variable: it trusts the system's roots, or the file SSL_CERT_FILE names in the place of the system's, "+
		"which must then hold the system's roots and the authority. Where a webhook, a platform, an OIDC issuer, the audit export or a backup destination has a certificate of such an authority, the Go installation fails to connect to it. Before the migration: %s.",
		extraCAEnv, ing.ExtraCACerts, where)
}

// allowEntries are an allow list's entries as compared: without blanks,
// lower-cased (names and IPv6 addresses), a name's trailing dot dropped
// (outbound.ParseAllow), empty ones dropped.
func allowEntries(spec string) []string {
	var out []string
	for _, raw := range strings.Split(spec, ",") {
		// Without JavaScript's \s anywhere, lower-cased as ASCII: as
		// outbound.ParseAllow reads an entry.
		x := whatwg.ToLower(strings.Map(func(r rune) rune {
			if whatwg.IsJSWhitespace(r) {
				return -1
			}
			return r
		}, raw))
		if x == "" {
			continue
		}
		// A host name's one trailing dot, before its port, is the same
		// name (outbound.ParseAllow); an address or a range keeps its text.
		if !strings.HasPrefix(x, "[") && !strings.Contains(x, "/") && strings.Count(x, ":") <= 1 {
			host, port, hasPort := strings.Cut(x, ":")
			x = strings.TrimSuffix(host, ".")
			if hasPort {
				x += ":" + port
			}
		}
		out = append(out, x)
	}
	return out
}
