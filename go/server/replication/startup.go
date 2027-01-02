// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
)

type RecoveryAction uint8

const (
	ActionNeedBase RecoveryAction = iota
	ActionContinue
)

type StartupOptions struct {
	Store     *LeafStore
	DB        *storage.DB
	Collector *PageCollector
	MaxPages  int // 0 defaults to replica.MaxTreePages
}

type StartupResult struct {
	Action             RecoveryAction
	Reason             string
	State              ChainState
	Tree               *replica.Tree
	CaughtUp           TickBatch
	JournalTruncated   bool
	OrphansRemoved     int
	QuarantinedObjects int
	VerifiedDigest     bool
	DiffPages          []uint32
}

// StartupRecover validates replica directories through os.Root, cleans stale
// temps and unauthorized spool objects (quarantining original spool objects in
// quarantine/ + quarantine.json if state.json cannot be loaded, and deleting
// failed replacement bases on repeated retries), finishes quarantine cleanup
// when committed state.json names the manifest's replacement chain, reloads
// state.json, leaves.bin, and leaves.journal, trims demonstrably invalid or
// uncommitted journal tails, runs WAL catch-up, compares the rebuilt tree
// against live sqlite_dbpage on every otherwise successful resume, and calls
// DB.MarkCaptureVerified on match.
//
// If persisting a broken state would exceed the 64 KiB state.json cap,
// StartupRecover keeps capture disabled for the run and surfaces
// ErrStateTooLarge with ReasonStateTooLarge while leaving the previous healthy
// state.json untouched; resuming that persisted chain on a later restart is
// safe because every resume re-runs the live sqlite_dbpage digest check.
//
// Caller contract:
//   - No application writes have been admitted to DB yet.
//   - DB capture is configured with the saved WAL cursor and the supplied Collector.
//   - The caller holds exclusive ownership of the spool and work directories.
//   - Every replica.OpenedBase and replica.Rebuilder handle is closed before entry.
func StartupRecover(ctx context.Context, opts StartupOptions) (StartupResult, error) {
	if opts.Store == nil || opts.DB == nil || opts.Collector == nil {
		return StartupResult{}, errors.New("replication: StartupRecover requires Store, DB, and Collector")
	}
	maxPages := opts.MaxPages
	if maxPages <= 0 {
		maxPages = replica.MaxTreePages
	}
	// Open and validate replica, spool, and work os.Root handles once; every
	// file operation below stays confined to these descriptors.
	repRoot, spoolRoot, workRoot, err := opts.Store.openValidatedRoots(true)
	if err != nil {
		return StartupResult{}, fmt.Errorf("replication: validate replica dirs: %w", err)
	}
	defer func() { _ = workRoot.Close(); _ = spoolRoot.Close(); _ = repRoot.Close() }()
	if opts.Store.testHookAfterValidate != nil {
		opts.Store.testHookAfterValidate()
	}

	if err := errors.Join(
		replica.RemoveStaleTempsRoot(spoolRoot),
		replica.RemoveStaleTempsRoot(workRoot),
		sweepSelfCheckWork(workRoot),
	); err != nil {
		return StartupResult{}, fmt.Errorf("replication: clean stale temps: %w", err)
	}
	disable := func() {
		opts.DB.SetCaptureEnabled(false)
		opts.DB.ResetCaptureCursor()
		opts.Collector.Disable()
	}

	st, err := loadStateRoot(repRoot)
	if err != nil {
		if errors.Is(err, ErrUnsafeDir) || errors.Is(err, ErrUnsafeFile) {
			return StartupResult{}, err
		}
		// Unreadable or missing state.json: protect original spool objects in
		// quarantine/ + quarantine.json and delete uncommitted replacement bases.
		quarantined, orphansRemoved, qerr := quarantineSpoolRoot(repRoot, spoolRoot)
		if qerr != nil {
			return StartupResult{}, fmt.Errorf("replication: quarantine spool: %w", qerr)
		}
		disable()
		reason := fmt.Sprintf("unreadable state: %v", err)
		if errors.Is(err, os.ErrNotExist) {
			reason = "no persisted state"
		}
		return StartupResult{
			Action:             ActionNeedBase,
			Reason:             reason,
			OrphansRemoved:     orphansRemoved,
			QuarantinedObjects: quarantined,
		}, nil
	}

	// If the process crashed after state.json committed the replacement chain
	// and before quarantine cleanup ran, finish removing quarantine now.
	if _, qerr := reconcileQuarantineRoot(repRoot, st); qerr != nil {
		return StartupResult{}, fmt.Errorf("replication: reconcile quarantine: %w", qerr)
	}

	// Enforce spool eligibility tied to committed state.json before any early
	// return on broken state or leaves mismatch.
	orphans, err := pruneUnauthorizedSpoolRoot(spoolRoot, &st)
	if err != nil {
		return StartupResult{}, fmt.Errorf("replication: prune unauthorized spool: %w", err)
	}
	out := StartupResult{State: st, OrphansRemoved: orphans}

	needBase := func(reason string, res StartupResult) (StartupResult, error) {
		st.Broken, st.BrokenReason = true, reason
		res.Action, res.Reason, res.State = ActionNeedBase, reason, st
		serr := saveStateRoot(repRoot, st, opts.Store.testSkipQuarantineClearAfterSave)
		disable()
		if errors.Is(serr, ErrStateTooLarge) {
			res.Reason = ReasonStateTooLarge
			return res, serr
		}
		return res, nil
	}
	if st.Broken {
		disable()
		if st.BrokenReason == "" {
			st.BrokenReason = "persisted chain broken"
		}
		out.Action, out.Reason, out.State = ActionNeedBase, st.BrokenReason, st
		return out, nil
	}
	if st.ChainID.IsZero() {
		return needBase("missing chain id", out)
	}
	if st.ChainSalt.IsZero() {
		return needBase("missing chain salt", out)
	}

	cid, tree, err := loadLeavesRoot(repRoot, maxPages)
	if errors.Is(err, ErrUnsafeDir) || errors.Is(err, ErrUnsafeFile) {
		return StartupResult{}, err
	}
	if err != nil || cid != st.ChainID || tree.PageSize() != st.PageSize {
		return needBase(fmt.Sprintf("leaves load/mismatch: %v", err), out)
	}
	replayedSeq, truncated, err := opts.Store.replayJournalRoot(repRoot, tree, st.LastSeq)
	if err != nil {
		if errors.Is(err, ErrCorruptJournal) {
			out.JournalTruncated = truncated
			return needBase(fmt.Sprintf("journal replay failed: %v", err), out)
		}
		// Propagate unexpected I/O or unsafe-file errors without truncating or rebasing.
		return StartupResult{}, err
	}
	out.JournalTruncated = truncated
	if replayedSeq != st.LastSeq || st.PageCount == 0 || tree.Pages() != int(st.PageCount) || tree.Root() != st.LastStateDigest {
		return needBase("rebuilt tree does not match state.json", out)
	}

	gen := opts.DB.CaptureGeneration()
	_, catchErr := opts.DB.CaptureCatchUp()
	stats := opts.DB.CaptureStats()
	if catchErr != nil || stats.Anomalies > 0 {
		return needBase(fmt.Sprintf("startup catch-up anomaly (err=%v anomalies=%d)", catchErr, stats.Anomalies), out)
	}
	batch := opts.Collector.DrainTick()
	if batch.Broken {
		return needBase(batch.BrokenReason, out)
	}
	for pgno, data := range batch.Pages {
		if err := tree.Set(pgno, replica.LeafHash(data)); err != nil {
			return needBase(fmt.Sprintf("apply caught-up page %d: %v", pgno, err), out)
		}
	}
	if batch.DBSize > 0 {
		if err := tree.Truncate(int(batch.DBSize)); err != nil {
			return needBase(fmt.Sprintf("truncate caught-up tree: %v", err), out)
		}
	}

	// Always compare against live sqlite_dbpage on every otherwise successful resume.
	var liveTree *replica.Tree
	if err := opts.DB.OnWriterRead(func(c *sql.Conn) error {
		var berr error
		liveTree, berr = BuildLiveTree(ctx, c, st.PageSize, maxPages)
		return berr
	}); err != nil {
		return needBase(fmt.Sprintf("live digest read failed: %v", err), out)
	}
	out.VerifiedDigest = true
	if tree.Root() != liveTree.Root() {
		out.DiffPages = tree.Diff(liveTree, 16)
		return needBase("startup digest mismatch", out)
	}
	if !opts.DB.MarkCaptureVerified(gen) {
		return needBase("capture generation changed during startup verification", out)
	}
	out.Action, out.Tree, out.CaughtUp = ActionContinue, tree, batch
	return out, nil
}
