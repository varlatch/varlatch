// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
)

const (
	healthSocketName = "launcher.sock"
	healthIOBound    = 2 * time.Second
	maxHealthBytes   = 32 << 10
	maxHealthConns   = 16
)

// HealthReport is an alias for launcherchan.Status so the health socket,
// launcher-status.json, `launcher health`, and `launcher status` share one
// canonical structure while preserving L1's top-level JSON fields.
type HealthReport = launcherchan.Status

// PhaseDeadlines bounds how long each operation phase may stay healthy
// before `launcher health` exits 1 (ADR-0076 Decision 7).
type PhaseDeadlines struct {
	Claimed          time.Duration
	PreFlight        time.Duration
	AwaitingApproval time.Duration
	Stopping         time.Duration
	DataSteps        time.Duration
	Held             time.Duration
	Committed        time.Duration
}

func defaultPhaseDeadlines() PhaseDeadlines {
	return PhaseDeadlines{
		Claimed:          2 * time.Minute,
		PreFlight:        launcherchan.PreFlightDeadline,
		AwaitingApproval: 10 * time.Minute,
		Stopping:         30 * time.Second,
		DataSteps:        15 * time.Minute,
		Held:             2 * time.Minute,
		Committed:        2 * time.Minute,
	}
}

func (d PhaseDeadlines) withDefaults() PhaseDeadlines {
	def := defaultPhaseDeadlines()
	if d.Claimed <= 0 {
		d.Claimed = def.Claimed
	}
	if d.PreFlight <= 0 {
		d.PreFlight = def.PreFlight
	}
	if d.AwaitingApproval <= 0 {
		d.AwaitingApproval = def.AwaitingApproval
	}
	if d.Stopping <= 0 {
		d.Stopping = def.Stopping
	}
	if d.DataSteps <= 0 {
		d.DataSteps = def.DataSteps
	}
	if d.Held <= 0 {
		d.Held = def.Held
	}
	if d.Committed <= 0 {
		d.Committed = def.Committed
	}
	return d
}

// deadlineForPhase returns the Decision 7 health deadline for phase, or 0 for
// blocked states (which are immediately unhealthy).
func (d PhaseDeadlines) deadlineForPhase(phase OperationPhase) time.Duration {
	d = d.withDefaults()
	switch phase {
	case PhaseClaimed:
		return d.Claimed
	case PhaseVerified:
		return d.PreFlight
	case PhaseAwaitingApproval:
		return d.AwaitingApproval
	case PhaseStopping, PhaseUndoing:
		return d.Stopping
	case PhaseStopped, PhaseBackedUp, PhaseCopied, PhaseKept, PhaseSwapIntent, PhaseSwapped, PhasePuttingBack, PhasePutBack:
		return d.DataSteps
	case PhaseHeld, PhaseUndoHeld:
		return d.Held
	case PhaseRestored, PhaseCommitted:
		return d.Committed
	case PhaseUndoBlocked, PhaseRestoring:
		return 0
	default:
		return 0
	}
}

// acceptStatusOf builds the launcherchan.AcceptStatus for the launcher's
// start-time VARLATCH_RELEASES_ACCEPT env value and the current record.
func acceptStatusOf(acceptEnv string, rec *Record) *launcherchan.AcceptStatus {
	v := strings.TrimSpace(acceptEnv)
	if v == "" {
		return nil
	}
	st := &launcherchan.AcceptStatus{
		Version: v,
		Valid:   release.ValidVersion(v),
	}
	if st.Valid {
		if u := findAcceptedUse(rec, v); u != nil {
			st.Used = true
			st.OperationID = u.OperationID
			st.UsedAt = u.UsedAt
			st.SnapshotArchiveID = u.SnapshotArchiveID
			st.SnapshotSHA256 = u.SnapshotSHA256
		}
	}
	return st
}

// evaluateOperationHealth computes the live OperationStatus and whether the
// operation is still healthy at `now` under Decision 7's phase deadlines.
func evaluateOperationHealth(op *Operation, now time.Time, deadlines PhaseDeadlines) (bool, *launcherchan.OperationStatus) {
	if op == nil {
		return false, nil
	}
	now = now.UTC()
	startedAt, err := time.Parse(time.RFC3339, op.StartedAt)
	if err != nil {
		startedAt = now
	}
	phaseStartedAt, err := time.Parse(time.RFC3339, op.PhaseStartedAt)
	if err != nil {
		phaseStartedAt = startedAt
	}
	age := now.Sub(startedAt)
	if age < 0 {
		age = 0
	}
	phaseAge := now.Sub(phaseStartedAt)
	if phaseAge < 0 {
		phaseAge = 0
	}
	dl := deadlines.deadlineForPhase(op.Phase)
	blocked := op.Phase == PhaseUndoBlocked || op.Phase == PhaseRestoring
	overrun := !blocked && (dl <= 0 || phaseAge > dl)
	healthy := !blocked && !overrun

	st := &launcherchan.OperationStatus{
		ID:                   op.ID,
		Kind:                 string(op.Kind),
		RequestID:            op.RequestID,
		RequestSHA256:        op.RequestSHA256,
		From:                 op.From,
		To:                   op.To,
		Class:                string(op.Class),
		IrreversibleReasons:  append([]string(nil), op.IrreversibleReasons...),
		AcceptVersion:        op.AcceptVersion,
		FromDigest:           op.FromDigest,
		ToDigest:             op.ToDigest,
		ApprovalDeadline:     op.ApprovalDeadline,
		Offsite:              op.Offsite,
		Phase:                string(op.Phase),
		StartedAt:            op.StartedAt,
		PhaseStartedAt:       op.PhaseStartedAt,
		AgeSeconds:           int64(age / time.Second),
		PhaseAgeSeconds:      int64(phaseAge / time.Second),
		PhaseDeadlineSeconds: int64(dl / time.Second),
		Overrun:              overrun,
		SwapIntent:           op.SwapIntent,
		Blocked:              blocked,
		BlockedReason:        op.BlockedReason,
		UndoReason:           op.UndoReason,
		SnapshotArchiveID:    op.SnapshotArchiveID,
		Warning:              op.Warning,
	}
	return healthy, st
}

func summarizeLastOperation(co *CompletedOperation) *launcherchan.LastOperationSummary {
	if co == nil {
		return nil
	}
	return &launcherchan.LastOperationSummary{
		ID:                co.ID,
		Kind:              string(co.Kind),
		Class:             string(co.Class),
		AcceptVersion:     co.AcceptVersion,
		AcceptUsedAt:      co.AcceptUsedAt,
		Offsite:           co.Offsite,
		RequestID:         co.RequestID,
		RequestSHA256:     co.RequestSHA256,
		From:              co.From,
		To:                co.To,
		Outcome:           co.Outcome,
		Reason:            co.Reason,
		Warning:           co.Warning,
		SnapshotArchiveID: co.SnapshotArchiveID,
		SnapshotSHA256:    co.SnapshotSHA256,
		SnapshotPath:      co.SnapshotPath,
		StartedAt:         co.StartedAt,
		FinishedAt:        co.FinishedAt,
	}
}

type healthServer struct {
	ln     net.Listener
	fsPath string // non-empty when bound on the filesystem (for cleanup)

	mu                  sync.RWMutex
	report              HealthReport
	activeOp            *Operation
	finalizationPending bool
	finalizationErr     string
	paths               Paths
	deadlines           PhaseDeadlines
	acceptEnv           string

	dataDir *dataDirHandle

	pushMu     sync.RWMutex
	statusPush func(HealthReport)

	done chan struct{}
	once sync.Once
}

func defaultTrustStatus(signed bool) *launcherchan.TrustStatus {
	detail := "built-in root"
	if !signed {
		detail = "built-in root (unsigned development image)"
	}
	return &launcherchan.TrustStatus{Source: "built-in-root", Detail: detail}
}

func startHealthServer(paths Paths, initial HealthReport, dataDir *dataDirHandle) (*healthServer, error) {
	ln, fsPath, err := listenHealthSocket(paths)
	if err != nil {
		return nil, err
	}
	if initial.Trust == nil {
		initial.Trust = inspectTrustStatus(paths, initial.Signed)
	}
	if initial.Arch == "" {
		initial.Arch = paths.Arch
	}
	if initial.Runtime.Mounted && initial.Runtime.FreeBytes == nil && paths.RuntimeDir != "" {
		initial.Runtime.FreeBytes = runtimeFreeBytes(paths.RuntimeDir)
	}
	nowFn := paths.now
	initial.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	acceptEnv := ""
	if initial.Accept != nil {
		acceptEnv = initial.Accept.Version
	} else {
		acceptEnv = strings.TrimSpace(paths.getenv(envReleasesAccept))
	}
	hs := &healthServer{
		ln:        ln,
		fsPath:    fsPath,
		report:    initial,
		paths:     paths,
		deadlines: paths.Deadlines.withDefaults(),
		acceptEnv: acceptEnv,
		dataDir:   dataDir,
		done:      make(chan struct{}),
	}
	hs.persistStatus(initial)
	go hs.serve()
	return hs, nil
}

func (hs *healthServer) SetStatusPush(fn func(HealthReport)) {
	if hs == nil {
		return
	}
	hs.pushMu.Lock()
	hs.statusPush = fn
	hs.pushMu.Unlock()
}

func (hs *healthServer) notifyPush(r HealthReport) {
	hs.pushMu.RLock()
	fn := hs.statusPush
	hs.pushMu.RUnlock()
	if fn != nil {
		fn(r)
	}
}

func (hs *healthServer) Set(r HealthReport) {
	if r.Trust == nil {
		r.Trust = inspectTrustStatus(hs.paths, r.Signed)
	}
	if r.Arch == "" {
		r.Arch = hs.paths.Arch
	}
	r.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	hs.mu.Lock()
	hs.report = r
	hs.mu.Unlock()
	hs.persistStatus(r)
	hs.notifyPush(r)
}

func (hs *healthServer) Update(fn func(*HealthReport)) {
	hs.mu.Lock()
	fn(&hs.report)
	if hs.report.Trust == nil {
		hs.report.Trust = inspectTrustStatus(hs.paths, hs.report.Signed)
	}
	if hs.report.Arch == "" {
		hs.report.Arch = hs.paths.Arch
	}
	hs.report.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	snap := hs.snapshotLocked()
	hs.mu.Unlock()
	hs.persistStatus(snap)
	hs.notifyPush(snap)
}

// SetOperation updates the active operation tracked for live Decision 7 phase
// deadline evaluation, refreshes status fields, and writes launcher-status.json.
func (hs *healthServer) SetOperation(op *Operation, rec *Record) {
	hs.mu.Lock()
	hs.finalizationPending = false
	hs.finalizationErr = ""
	if op != nil {
		opCopy := *op
		hs.activeOp = &opCopy
		healthy, opSt := evaluateOperationHealth(&opCopy, hs.paths.now(), hs.deadlines)
		hs.report.Operation = opSt
		hs.report.Healthy = healthy
		if op.Phase == PhaseUndoBlocked {
			hs.report.State = "blocked"
			hs.report.PID = 0
			hs.report.Child.PID = 0
			hs.report.Child.State = "none"
			hs.report.Child.Healthy = false
			hs.report.Child.ChannelActive = false
			hs.report.Refusal = &launcherchan.RefusalStatus{
				Code:   "recovery-blocked",
				Reason: fmt.Sprintf("undo of operation %s (%s -> %s) is blocked: %s", op.ID, op.From, op.To, op.BlockedReason),
				Remedy: "Fix the underlying issue (for example free disk space or inspect upgrades/" + op.EngineJournalID + "/original) and restart the container to retry recovery.",
			}
		} else if op.Phase == PhaseRestoring {
			hs.report.State = "blocked"
			hs.report.PID = 0
			hs.report.Child.PID = 0
			hs.report.Child.State = "none"
			hs.report.Child.Healthy = false
			hs.report.Child.ChannelActive = false
			snapOp := op.SnapshotOperationID
			if snapOp == "" {
				snapOp = "<opID>"
			}
			hs.report.Refusal = &launcherchan.RefusalStatus{
				Code:   "restore-incomplete",
				Reason: fmt.Sprintf("restore operation %s (%s -> %s, snapshot %s) was interrupted before completion; refusing to serve an unverified database", op.ID, op.From, op.To, snapOp),
				Remedy: fmt.Sprintf("Stop the container and re-run `launcher restore %s` with the same volumes to finish the restore, then start the container.", snapOp),
			}
		} else {
			hs.report.State = "operation"
			hs.report.Refusal = nil
		}
	} else {
		hs.activeOp = nil
		hs.report.Operation = nil
	}
	if rec != nil {
		hs.report.Record = summarizeRecord(rec, nil)
		hs.report.Accept = acceptStatusOf(hs.acceptEnv, rec)
		hs.report.LastOperation = summarizeLastOperation(rec.LastOperation)
		hs.report.LastTrustUpdate = summarizeTrustUpdate(rec.LastTrustUpdate)
	}
	hs.report.Trust = inspectTrustStatus(hs.paths, hs.report.Signed)
	hs.report.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	snap := hs.snapshotLocked()
	hs.mu.Unlock()
	hs.persistStatus(snap)
	hs.notifyPush(snap)
}

// SetFinalizationPending marks a committed operation whose release is open and
// serving, but whose post-open record clear could not yet be persisted (e.g.
// ENOSPC). Health and status keep showing the operation as "finalization
// pending" until RetryFinalization durably clears record.Operation.
func (hs *healthServer) SetFinalizationPending(op *Operation, rec *Record, child childHandle, rep *launcherchan.ReadyReport, clearErr error) {
	hs.mu.Lock()
	hs.finalizationPending = true
	if clearErr != nil {
		hs.finalizationErr = clearErr.Error()
	} else {
		hs.finalizationErr = "record clear pending"
	}
	if op != nil {
		opCopy := *op
		hs.activeOp = &opCopy
	}
	hs.report.State = "finalization-pending"
	hs.report.Refusal = nil
	if child != nil {
		hs.report.PID = child.PID()
		hs.report.Child.PID = child.PID()
	}
	hs.report.Child.State = "serving"
	hs.report.Child.ChannelActive = true
	if rep != nil {
		hs.report.Child.Version = rep.Version
		hs.report.Child.SchemaVersion = rep.SchemaVersion
		hs.report.Child.Healthy = rep.Healthy
		hs.report.Child.HealthDetail = "ok (finalization pending)"
	}
	if rec != nil {
		hs.report.Record = summarizeRecord(rec, nil)
		hs.report.Accept = acceptStatusOf(hs.acceptEnv, rec)
		hs.report.LastOperation = summarizeLastOperation(rec.LastOperation)
		if rec.Current != nil {
			hs.report.Signed = rec.Current.Verification.Signed
			hs.report.Unsigned = !rec.Current.Verification.Signed
		}
	}
	hs.report.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	snap := hs.snapshotLocked()
	hs.mu.Unlock()
	hs.persistStatus(snap)
	hs.notifyPush(snap)
}

// SetDurabilityUncertain records in memory that a record rename succeeded but
// syncing the runtime directory failed and could not be retried cleanly; no
// child is running and neither release may be opened until resolved.
func (hs *healthServer) SetDurabilityUncertain(op *Operation, rec *Record, err error) {
	hs.mu.Lock()
	hs.finalizationPending = false
	hs.finalizationErr = ""
	if op != nil {
		opCopy := *op
		hs.activeOp = &opCopy
	}
	hs.report.Healthy = false
	hs.report.State = "blocked"
	hs.report.PID = 0
	hs.report.Child.PID = 0
	hs.report.Child.State = "none"
	hs.report.Child.Healthy = false
	hs.report.Child.ChannelActive = false
	hs.report.Refusal = &launcherchan.RefusalStatus{
		Code:   "durability-uncertain",
		Reason: "record durability is uncertain after rename: " + err.Error(),
		Remedy: "Inspect runtime volume storage health and /var/lib/varlatch-runtime/record.json, then restart the container to recover from what is durably recorded.",
	}
	if rec != nil {
		hs.report.Record = summarizeRecord(rec, nil)
		hs.report.Accept = acceptStatusOf(hs.acceptEnv, rec)
		hs.report.LastOperation = summarizeLastOperation(rec.LastOperation)
		hs.report.LastTrustUpdate = summarizeTrustUpdate(rec.LastTrustUpdate)
	}
	hs.report.Trust = inspectTrustStatus(hs.paths, hs.report.Signed)
	hs.report.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	snap := hs.snapshotLocked()
	hs.mu.Unlock()
	hs.persistStatus(snap)
}

// SetRestoreBlocked records that startup recovery refused an interrupted
// restore operation and started no child (varlatch/varlatch#591).
func (hs *healthServer) SetRestoreBlocked(op *Operation, rec *Record, err error) {
	hs.mu.Lock()
	hs.finalizationPending = false
	hs.finalizationErr = ""
	if op != nil {
		opCopy := *op
		hs.activeOp = &opCopy
	}
	snapOp := "<opID>"
	if op != nil && op.SnapshotOperationID != "" {
		snapOp = op.SnapshotOperationID
	}
	hs.report.Healthy = false
	hs.report.State = "blocked"
	hs.report.PID = 0
	hs.report.Child.PID = 0
	hs.report.Child.State = "none"
	hs.report.Child.Healthy = false
	hs.report.Child.ChannelActive = false
	hs.report.Refusal = &launcherchan.RefusalStatus{
		Code:   "restore-incomplete",
		Reason: err.Error(),
		Remedy: fmt.Sprintf("Stop the container and re-run `launcher restore %s` with the same volumes to finish the restore, then start the container.", snapOp),
	}
	if rec != nil {
		hs.report.Record = summarizeRecord(rec, nil)
		hs.report.Accept = acceptStatusOf(hs.acceptEnv, rec)
		hs.report.LastOperation = summarizeLastOperation(rec.LastOperation)
		hs.report.LastTrustUpdate = summarizeTrustUpdate(rec.LastTrustUpdate)
	}
	hs.report.Trust = inspectTrustStatus(hs.paths, hs.report.Signed)
	hs.report.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	snap := hs.snapshotLocked()
	hs.mu.Unlock()
	hs.persistStatus(snap)
	hs.notifyPush(snap)
}

// UpdateUnlessStopping applies fn unless shutdown has already published
// state "stopping" or an operation is active; a channel reply queued before
// SIGTERM or stop must not overwrite operation or stopping state.
func (hs *healthServer) UpdateUnlessStopping(fn func(*HealthReport)) bool {
	hs.mu.Lock()
	if hs.report.State == "stopping" || hs.activeOp != nil {
		hs.mu.Unlock()
		return false
	}
	fn(&hs.report)
	hs.report.UpdatedAt = hs.paths.now().UTC().Format(time.RFC3339)
	snap := hs.snapshotLocked()
	hs.mu.Unlock()
	hs.persistStatus(snap)
	return true
}

func (hs *healthServer) snapshotLocked() HealthReport {
	r := hs.report
	if hs.activeOp != nil {
		healthy, opSt := evaluateOperationHealth(hs.activeOp, hs.paths.now(), hs.deadlines)
		if hs.finalizationPending {
			opSt.FinalizationPending = true
			opSt.FinalizationError = hs.finalizationErr
		}
		r.Operation = opSt
		if hs.report.State == "blocked" {
			r.Healthy = false
		} else {
			r.Healthy = healthy
		}
	}
	return r
}

func (hs *healthServer) current() HealthReport {
	hs.mu.RLock()
	r := hs.snapshotLocked()
	idle := hs.activeOp == nil && r.Record != nil && r.Record.Present && hs.paths.RuntimeDir != ""
	hs.mu.RUnlock()

	// Refresh record summary on idle queries so out-of-band operator mutations
	// such as `launcher clear-undone` appear immediately in `launcher status`.
	if idle {
		if rec, rerr := readRecord(hs.paths.RuntimeDir, hs.paths.LauncherVersion); rec != nil || rerr != nil {
			r.Record = summarizeRecord(rec, rerr)
			if rec != nil && rerr == nil {
				r.Accept = acceptStatusOf(hs.acceptEnv, rec)
				r.LastOperation = summarizeLastOperation(rec.LastOperation)
			}
		}
	}
	if r.Runtime.Mounted && hs.paths.RuntimeDir != "" {
		if fb := runtimeFreeBytes(hs.paths.RuntimeDir); fb != nil {
			r.Runtime.FreeBytes = fb
		}
	}
	if r.Trust == nil {
		r.Trust = defaultTrustStatus(r.Signed)
	}
	return r
}

func (hs *healthServer) persistStatus(r HealthReport) {
	if hs.dataDir == nil {
		return
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	_ = hs.dataDir.writeStatusAtomic(append(b, '\n'))
}

func (hs *healthServer) serve() {
	sem := make(chan struct{}, maxHealthConns)
	for {
		conn, err := hs.ln.Accept()
		if err != nil {
			select {
			case <-hs.done:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					<-sem
				}()
				// Health/status socket reports only; it never reads or accepts control input.
				_ = c.SetWriteDeadline(time.Now().Add(healthIOBound))
				b, err := json.Marshal(hs.current())
				if err != nil {
					return
				}
				_, _ = c.Write(append(b, '\n'))
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (hs *healthServer) Close() {
	hs.once.Do(func() {
		close(hs.done)
		_ = hs.ln.Close()
		if hs.fsPath != "" {
			_ = os.Remove(hs.fsPath)
		}
	})
}

func queryHealth(paths Paths) (HealthReport, error) {
	var addrs []string
	if paths.HealthSocketOverride != "" {
		addrs = []string{paths.HealthSocketOverride}
	} else {
		fsSock := filepath.Join(paths.RuntimeDir, healthSocketName)
		if fi, err := os.Lstat(fsSock); err == nil && fi.Mode()&fs.ModeSocket != 0 {
			addrs = append(addrs, fsSock)
		}
		if abs := abstractHealthSocket(); abs != "" {
			addrs = append(addrs, abs)
		}
	}
	var lastErr error
	for _, addr := range addrs {
		conn, err := net.DialTimeout("unix", addr, healthIOBound)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(healthIOBound))
		raw, readErr := io.ReadAll(io.LimitReader(conn, maxHealthBytes+1))
		_ = conn.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if len(raw) > maxHealthBytes {
			return HealthReport{}, fmt.Errorf("health response exceeded %d bytes", maxHealthBytes)
		}
		var rep HealthReport
		if err := json.Unmarshal(raw, &rep); err != nil {
			return HealthReport{}, fmt.Errorf("invalid health response: %w", err)
		}
		return rep, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no health socket available")
	}
	return HealthReport{}, lastErr
}

// checkLauncherHealthStopped verifies fail-closed that no container launcher is
// listening on its health socket. Only definite "no server" outcomes (ENOENT on
// the filesystem socket, or ECONNREFUSED on dial) count as stopped. Any other
// error (permission error, non-socket entry, timeout, or an accepted connection
// with an unreadable/timed-out reply) refuses cleanly.
func checkLauncherHealthStopped(paths Paths) error {
	var addrs []string
	if paths.HealthSocketOverride != "" {
		addrs = []string{paths.HealthSocketOverride}
	} else {
		addrs = append(addrs, filepath.Join(paths.RuntimeDir, healthSocketName))
		if abs := abstractHealthSocket(); abs != "" {
			addrs = append(addrs, abs)
		}
	}
	for _, addr := range addrs {
		if !strings.HasPrefix(addr, "@") {
			fi, err := os.Lstat(addr)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("cannot confirm container launcher is stopped (inspecting health socket %s: %w)", addr, err)
			}
			if fi.Mode()&fs.ModeSocket == 0 {
				return fmt.Errorf("cannot confirm container launcher is stopped (health socket path %s is not a socket)", addr)
			}
		}
		conn, err := net.DialTimeout("unix", addr, healthIOBound)
		if err != nil {
			if isDefiniteNoServerDialErr(err) {
				continue
			}
			return fmt.Errorf("cannot confirm container launcher is stopped (dialing health socket %s: %w)", addr, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(healthIOBound))
		raw, readErr := io.ReadAll(io.LimitReader(conn, maxHealthBytes+1))
		_ = conn.Close()
		if readErr == nil && len(raw) <= maxHealthBytes {
			var rep HealthReport
			if json.Unmarshal(raw, &rep) == nil && rep.State != "" {
				return fmt.Errorf("container launcher is running (state %s); stop the container before running launcher restore", rep.State)
			}
		}
		if readErr != nil {
			return fmt.Errorf("container launcher health socket %s accepted a connection (reading reply failed: %v); stop the container before running launcher restore", addr, readErr)
		}
		return fmt.Errorf("container launcher health socket %s accepted a connection (unreadable reply); stop the container before running launcher restore", addr)
	}
	return nil
}

func runHealth(paths Paths, stdout, stderr io.Writer) int {
	rep, err := queryHealth(paths)
	if err != nil {
		fmt.Fprintf(stderr, "launcher health: %v\n", err)
		return exitFail
	}
	b, err := json.Marshal(rep)
	if err != nil {
		fmt.Fprintf(stderr, "launcher health: %v\n", err)
		return exitFail
	}
	fmt.Fprintln(stdout, string(b))
	if !rep.Healthy {
		return exitFail
	}
	return exitOK
}

// runStatus implements `launcher status [--json]` (ADR-0076 Decision 11).
// It queries the running launcher over its read-only socket, falling back to
// launcher-status.json in the data directory if the socket is unavailable.
func runStatus(paths Paths, args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, a := range args {
		if a == "--json" && !asJSON {
			asJSON = true
			continue
		}
		fmt.Fprintln(stderr, "Usage: launcher status [--json]")
		return exitUsage
	}

	source := "live"
	rep, err := queryHealth(paths)
	if err != nil {
		if st, rerr := readStatusHostile(paths.DataDir); rerr == nil && st != nil {
			rep = *st
			source = "file"
		} else {
			fmt.Fprintf(stderr, "launcher status: launcher is not answering (%v)\n", err)
			return exitFail
		}
	}

	if asJSON {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "launcher status: %v\n", err)
			return exitFail
		}
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}

	writeStatusText(stdout, rep, source)
	return exitOK
}

func readStatusHostile(dataDir string) (*launcherchan.Status, error) {
	if dataDir == "" {
		return nil, fs.ErrNotExist
	}
	dh, err := openDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	defer dh.Close()
	raw, err := dh.readRegular(launcherchan.StatusFile, launcherchan.MaxStatusBytes)
	if err != nil {
		return nil, err
	}
	var st launcherchan.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// offsiteStatusLine is what launcher status says about an operation the
// admin confirmed without an off-site copy.
const offsiteStatusLine = "off-site:  waived (the admin confirmed upgrading without an off-site copy; the local offline snapshot is the only backup)"

func writeStatusText(w io.Writer, rep HealthReport, source string) {
	signedStr := "signed"
	if !rep.Signed {
		signedStr = "unsigned"
	}
	fmt.Fprintf(w, "launcher %s (%s, seed %s, %s)\n", rep.LauncherVersion, rep.Mode, orNone(rep.SeedVersion), signedStr)
	if source != "live" {
		fmt.Fprintf(w, "source:    %s (launcher socket not answering)\n", launcherchan.StatusFile)
	}
	fmt.Fprintf(w, "state:     %s (healthy: %v)\n", rep.State, rep.Healthy)

	// Sandbox
	if rep.Sandbox.Active {
		fmt.Fprintf(w, "sandbox:   active (Landlock ABI %d, required: %v)\n", rep.Sandbox.ABI, rep.Sandbox.Required)
	} else if rep.Sandbox.Available {
		fmt.Fprintf(w, "sandbox:   available (Landlock ABI %d, inactive; required: %v)\n", rep.Sandbox.ABI, rep.Sandbox.Required)
	} else {
		fmt.Fprintf(w, "sandbox:   unavailable (%s)\n", orNone(rep.Sandbox.Reason))
	}

	// Runtime volume
	if rep.Runtime.Mounted && rep.Runtime.Separate && rep.Runtime.Writable && rep.Runtime.Executable {
		fmt.Fprintln(w, "runtime:   mounted, separate, writable, executable")
	} else if rep.Runtime.Reason != "" {
		fmt.Fprintf(w, "runtime:   not ready (%s)\n", rep.Runtime.Reason)
	} else {
		fmt.Fprintf(w, "runtime:   mounted=%v separate=%v writable=%v executable=%v\n",
			rep.Runtime.Mounted, rep.Runtime.Separate, rep.Runtime.Writable, rep.Runtime.Executable)
	}

	// Record
	if rep.Record == nil || !rep.Record.Present {
		fmt.Fprintln(w, "record:    none")
	} else if !rep.Record.Usable {
		fmt.Fprintf(w, "record:    unusable (%s)\n", orNone(rep.Record.Reason))
	} else {
		fmt.Fprintf(w, "record:    current=%s previous=%s floor=%s (format %d, launcher %s)\n",
			orNone(rep.Record.Current), orNone(rep.Record.Previous), orNone(rep.Record.Floor), rep.Record.Format, orNone(rep.Record.Launcher))
		if len(rep.Record.Undone) > 0 {
			fmt.Fprintf(w, "undone:    %s\n", strings.Join(rep.Record.Undone, ", "))
		}
		if len(rep.Record.Accepted) > 0 {
			fmt.Fprintf(w, "accepted:  %s\n", strings.Join(rep.Record.Accepted, ", "))
		}
	}
	if rep.Accept != nil {
		switch {
		case !rep.Accept.Valid:
			fmt.Fprintf(w, "accept:    %s=%q (invalid version)\n", envReleasesAccept, rep.Accept.Version)
		case rep.Accept.Used:
			detail := fmt.Sprintf("used by operation %s", orNone(rep.Accept.OperationID))
			if rep.Accept.UsedAt != "" {
				detail += " at " + rep.Accept.UsedAt
			}
			if rep.Accept.SnapshotArchiveID != "" {
				detail += ", snapshot " + rep.Accept.SnapshotArchiveID
			}
			fmt.Fprintf(w, "accept:    %s=%s (%s)\n", envReleasesAccept, rep.Accept.Version, detail)
		default:
			fmt.Fprintf(w, "accept:    %s=%s (unused)\n", envReleasesAccept, rep.Accept.Version)
		}
	}

	// Trust
	if rep.Trust != nil {
		switch {
		case rep.Trust.Source == "tuf" && rep.Trust.Version > 0:
			line := fmt.Sprintf("trust:     TUF root v%d", rep.Trust.Version)
			if rep.Trust.ExpiresAt != "" {
				line += ", expires " + rep.Trust.ExpiresAt
			}
			fmt.Fprintln(w, line)
		case rep.Trust.Detail != "":
			fmt.Fprintf(w, "trust:     %s\n", rep.Trust.Detail)
		default:
			fmt.Fprintf(w, "trust:     %s\n", orNone(rep.Trust.Source))
		}
	}

	// Child
	childLine := fmt.Sprintf("child:     %s", orNone(rep.Child.State))
	var childDetails []string
	if rep.Child.PID > 0 {
		childDetails = append(childDetails, fmt.Sprintf("pid %d", rep.Child.PID))
	}
	if rep.Child.Version != "" {
		childDetails = append(childDetails, fmt.Sprintf("version %s", rep.Child.Version))
	}
	if rep.Child.SchemaVersion > 0 {
		childDetails = append(childDetails, fmt.Sprintf("schema %d", rep.Child.SchemaVersion))
	}
	if rep.Child.ChannelActive {
		childDetails = append(childDetails, "channel v1")
	}
	if len(childDetails) > 0 {
		childLine += " (" + strings.Join(childDetails, ", ") + ")"
	}
	if rep.Child.HealthDetail != "" {
		childLine += " - " + rep.Child.HealthDetail
	}
	fmt.Fprintln(w, childLine)

	if rep.Operation != nil {
		op := rep.Operation
		reqPart := ""
		if op.RequestID != "" {
			reqPart = ", request=" + op.RequestID
		}
		line := fmt.Sprintf("operation: %s (%s %s -> %s%s, phase=%s, age=%ds, phaseAge=%ds",
			op.ID, op.Kind, op.From, op.To, reqPart, op.Phase, op.AgeSeconds, op.PhaseAgeSeconds)
		if op.PhaseDeadlineSeconds > 0 {
			line += fmt.Sprintf("/%ds", op.PhaseDeadlineSeconds)
		}
		if op.Overrun {
			line += ", OVERRUN"
		}
		if op.Blocked {
			line += ", BLOCKED"
		}
		if op.FinalizationPending {
			line += ", FINALIZATION PENDING"
		}
		line += ")"
		fmt.Fprintln(w, line)
		if op.FinalizationPending {
			fmt.Fprintf(w, "pending:   finalization pending (%s); retrying record clear\n", orNone(op.FinalizationError))
		}
		if op.Offsite == launcherchan.OffsiteWaived {
			fmt.Fprintln(w, offsiteStatusLine)
		}
		if op.BlockedReason != "" {
			fmt.Fprintf(w, "blocked:   %s\n", op.BlockedReason)
		} else if op.UndoReason != "" {
			fmt.Fprintf(w, "undoing:   %s\n", op.UndoReason)
		}
	}
	if rep.LastOperation != nil {
		lo := rep.LastOperation
		reqPart := ""
		if lo.RequestID != "" {
			reqPart = ", request=" + lo.RequestID
		}
		line := fmt.Sprintf("last op:   %s (%s %s -> %s%s, %s", lo.ID, lo.Kind, lo.From, lo.To, reqPart, lo.Outcome)
		if lo.Reason != "" {
			line += ": " + lo.Reason
		}
		line += ")"
		fmt.Fprintln(w, line)
		if lo.Offsite == launcherchan.OffsiteWaived {
			fmt.Fprintln(w, offsiteStatusLine)
		}
	}
	if rep.SeedNotice != "" {
		fmt.Fprintf(w, "seed:      %s\n", rep.SeedNotice)
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintf(w, "warning:   %s\n", warn)
	}
	if rep.Refusal != nil {
		fmt.Fprintf(w, "refusal:   [%s] %s\n", rep.Refusal.Code, rep.Refusal.Reason)
		if rep.Refusal.Remedy != "" {
			fmt.Fprintf(w, "to do:     %s\n", rep.Refusal.Remedy)
		}
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
