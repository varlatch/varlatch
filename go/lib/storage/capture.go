// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage/wal"
)

// CaptureAnomaly is a bitmask of WAL-capture integrity anomalies observed on a
// capture call. Any non-zero value breaks the active replication chain.
type CaptureAnomaly uint32

const (
	AnomalyNone         CaptureAnomaly = 0
	AnomalyCycleGap     CaptureAnomaly = 1 << iota // unexplained ckptSeq jump on WAL restart
	AnomalyForeignWrite                            // PRAGMA data_version changed or foreign commit/truncate detected
	AnomalyTruncateRace                            // non-passive checkpoint raced commit->capture
	AnomalyError                                   // WAL read, header, cursor, or commit verification error
	AnomalyStagingLimit                            // uncommitted transaction exceeded raw staging budget
	AnomalyConsumerStop                            // PageConsumer returned an error to stop the chain
)

// GenPageConsumer is an optional extension of wal.PageConsumer that receives
// the capture generation sampled at scan entry.
type GenPageConsumer interface {
	OnCommitPagesGen(gen uint64, pages []wal.PageRef, dbSize uint32) error
}

type genConsumerAdapter struct {
	gen uint64
	gc  GenPageConsumer
}

func (a genConsumerAdapter) OnCommitPages(pages []wal.PageRef, dbSize uint32) error {
	return a.gc.OnCommitPagesGen(a.gen, pages, dbSize)
}

var (
	ErrNoTrustedBaseline  = errors.New("storage: WAL capture has no trusted baseline")
	ErrNeedsVerification  = errors.New("storage: WAL capture requires startup verification")
	ErrCaptureAnomaly     = errors.New("storage: WAL capture anomaly")
	ErrWALHookUnavailable = errors.New("storage: WAL hook unavailable")
)

// CaptureOptions configures WAL frame capture inside DB.
type CaptureOptions struct {
	Enabled  bool
	Consumer wal.PageConsumer
	// OnResult is invoked after each capture step. Returning true stops capture
	// and breaks the chain non-reentrantly without calling SetCaptureEnabled.
	OnResult func(res wal.Result, err error, anomaly CaptureAnomaly) (stop bool)
	// OnResultGen, when set, receives the capture generation sampled at scan
	// entry and takes precedence over OnResult.
	OnResultGen     func(gen uint64, res wal.Result, err error, anomaly CaptureAnomaly) (stop bool)
	Resume          *wal.Cursor
	MaxStagingBytes int // defaults to wal.DefaultMaxStagingBytes (32 MiB)
	Engine          WALCapture
}

// CaptureStats summarizes WAL capture counts and integrity checks.
type CaptureStats struct {
	CommittedSeq                     int64
	CapturedSeq                      int64
	TruncatesBetweenCommitAndCapture int64
	CycleGaps                        int64
	BenignEmptyTruncateJumps         int64
	LastGapPrevCkpt                  int64
	LastGapNewCkpt                   int64
	ForeignWrites                    int64
	WALCycles                        int64
	FramesRead                       int64
	CommitsCaptured                  int64
	CaptureCount                     int64
	CaptureErrors                    int64
	Anomalies                        int64
	NeedsVerification                bool
}

// WALCapture is the shared interface between DB's writer/checkpoint loops and
// a WAL frame capture implementation. SyncWALCapture is the default synchronous
// implementation; an off-writer fallback plugs into the exact same interface.
type WALCapture interface {
	OnCommitted(c *sql.Conn, endFrame int64) (dur time.Duration, ran bool)
	BeforeCheckpoint(ctx context.Context, mode string) error
	AfterCheckpoint(r CheckpointResult, err error)
	CatchUp(c *sql.Conn) (wal.Result, error)
	Cursor() wal.Cursor
	ResetCursor()
	Stats() CaptureStats
	Generation() uint64
	SetEnabled(enabled bool)
	Enabled() bool
	Close() error
}

// SyncWALCapture implements WALCapture synchronously on the writer goroutine.
// Each capture acquires SQLite's write lock (BEGIN IMMEDIATE), verifies
// PRAGMA data_version is unchanged since the previous capture, scans the WAL
// file directly without touching -shm, saves data_version, delivers the result,
// and rolls back.
type SyncWALCapture struct {
	// state packs (gen << 1) | enabledBit so OnCommitted observes enabled and
	// generation atomically in a single load.
	state atomic.Uint64

	toggleMu    sync.Mutex // serializes SetEnabled, Rearm, ResetCursor, and Close
	mu          sync.Mutex // protects capturer and saved proof state
	deliverMu   sync.Mutex // serializes OnResult callbacks with disable/reset/close barriers
	capturer    wal.Capturer
	consumer    wal.PageConsumer
	onResult    func(res wal.Result, err error, anomaly CaptureAnomaly) (stop bool)
	onResultGen func(gen uint64, res wal.Result, err error, anomaly CaptureAnomaly) (stop bool)

	// testHookBeforeLock is nil outside tests; pauses between sampling state in
	// OnCommitted and acquiring mu to test old scans entering after rearm.
	testHookBeforeLock func()

	// testHookBeforeDeliver is nil outside tests; pauses between unlocking mu
	// and invoking deliverResult to test live enable/disable barriers.
	testHookBeforeDeliver func()

	// walHookState reads (commitSeq, endFrame) from the writer's sqlite3_wal_hook
	// when wired into DB; nil for standalone SyncWALCapture instances.
	walHookState func() (uint64, int64)
	walHookErr   func() error

	savedConn            *sql.Conn
	savedDV              int64
	savedWALSeq          uint64
	hasSavedDV           bool
	resumedChain         bool
	newWALVerified       bool
	ownedTruncate        bool
	truncatesSinceCommit int64
	pendingAnomaly       CaptureAnomaly

	inCommitToCapture                atomic.Bool
	truncateRaced                    atomic.Bool
	needsVerification                atomic.Bool
	committedSeq                     atomic.Int64
	capturedSeq                      atomic.Int64
	truncatesBetweenCommitAndCapture atomic.Int64
	cycleGaps                        atomic.Int64
	benignEmptyTruncateJumps         atomic.Int64
	lastGapPrevCkpt                  atomic.Int64
	lastGapNewCkpt                   atomic.Int64
	foreignWrites                    atomic.Int64
	walCycles                        atomic.Int64
	framesRead                       atomic.Int64
	commitsCaptured                  atomic.Int64
	captureCount                     atomic.Int64
	captureErrors                    atomic.Int64
	anomalies                        atomic.Int64
}

// NewSyncWALCapture constructs a SyncWALCapture for the WAL file of dbPath.
func NewSyncWALCapture(dbPath string, opts CaptureOptions) *SyncWALCapture {
	c := &SyncWALCapture{
		capturer: wal.Capturer{
			Path:            dbPath + "-wal",
			MaxStagingBytes: opts.MaxStagingBytes,
		},
		consumer:    opts.Consumer,
		onResult:    opts.OnResult,
		onResultGen: opts.OnResultGen,
	}
	if opts.Resume != nil {
		c.capturer.Cursor = *opts.Resume
		if opts.Resume.Valid {
			c.resumedChain = true
			c.needsVerification.Store(true)
		}
	}
	if opts.Enabled {
		c.state.Store(1)
	}
	return c
}

func (c *SyncWALCapture) Enabled() bool      { return c.state.Load()&1 != 0 }
func (c *SyncWALCapture) Generation() uint64 { return c.state.Load() >> 1 }

func (c *SyncWALCapture) consumerForGen(gen uint64) wal.PageConsumer {
	if gc, ok := c.consumer.(GenPageConsumer); ok {
		return genConsumerAdapter{gen: gen, gc: gc}
	}
	return c.consumer
}

func (c *SyncWALCapture) resetStateLocked() {
	c.capturer.ResetFile()
	c.capturer.Cursor = wal.Cursor{}
	c.savedConn, c.savedDV, c.savedWALSeq, c.hasSavedDV = nil, 0, 0, false
	c.resumedChain, c.newWALVerified = false, false
	c.ownedTruncate, c.truncatesSinceCommit, c.pendingAnomaly = false, 0, AnomalyNone
	c.needsVerification.Store(false)
}

func (c *SyncWALCapture) waitDeliveryBarrier() {
	c.deliverMu.Lock()
	c.deliverMu.Unlock()
}

// SetEnabled toggles capture on or off live. Reasserting SetEnabled(true) while
// already enabled is a no-op that preserves generation, cursor, and in-flight
// result delivery. Real transitions are serialized with reset and delivery.
func (c *SyncWALCapture) SetEnabled(enabled bool) {
	c.toggleMu.Lock()
	defer c.toggleMu.Unlock()

	if enabled {
		if c.walHookErr != nil && c.walHookErr() != nil {
			return
		}
		c.mu.Lock()
		if c.Enabled() {
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
		c.waitDeliveryBarrier()
		c.mu.Lock()
		c.state.Store(((c.Generation() + 1) << 1) | 1)
		c.mu.Unlock()
		return
	}

	c.mu.Lock()
	wasEnabled := c.Enabled()
	c.state.Store((c.Generation() + 1) << 1)
	if wasEnabled {
		c.resetStateLocked()
	}
	c.mu.Unlock()
	c.waitDeliveryBarrier()
}

// Rearm disables any prior generation, waits for in-flight deliveries to drain,
// advances to a fresh generation, invokes arm(newGen) while capture is paused
// under mu, and enables capture.
func (c *SyncWALCapture) Rearm(arm func(gen uint64)) uint64 {
	c.toggleMu.Lock()
	defer c.toggleMu.Unlock()

	c.mu.Lock()
	c.state.Store((c.Generation() + 1) << 1)
	c.resetStateLocked()
	c.mu.Unlock()
	c.waitDeliveryBarrier()

	c.mu.Lock()
	if c.walHookErr != nil && c.walHookErr() != nil {
		c.mu.Unlock()
		return 0
	}
	newGen := c.Generation() + 1
	if arm != nil {
		arm(newGen)
	}
	c.state.Store((newGen << 1) | 1)
	c.mu.Unlock()
	return newGen
}

// ResetCursor advances the capture generation and clears the saved WAL cursor
// and data_version baseline.
func (c *SyncWALCapture) ResetCursor() {
	c.toggleMu.Lock()
	defer c.toggleMu.Unlock()

	c.mu.Lock()
	en := c.state.Load() & 1
	c.state.Store(((c.Generation() + 1) << 1) | en)
	c.resetStateLocked()
	c.mu.Unlock()
	c.waitDeliveryBarrier()
}

func (c *SyncWALCapture) Close() error {
	c.toggleMu.Lock()
	defer c.toggleMu.Unlock()

	c.mu.Lock()
	c.state.Store((c.Generation() + 1) << 1)
	err := c.capturer.Close()
	c.mu.Unlock()
	c.waitDeliveryBarrier()
	return err
}

func (c *SyncWALCapture) deliverResult(gen uint64, res wal.Result, err error, anomaly CaptureAnomaly) bool {
	if c.onResultGen == nil && c.onResult == nil {
		return false
	}
	c.deliverMu.Lock()
	defer c.deliverMu.Unlock()
	if c.Generation() != gen {
		return false
	}
	if c.onResultGen != nil {
		return c.onResultGen(gen, res, err, anomaly)
	}
	return c.onResult(res, err, anomaly)
}

// OnCommitted runs on the writer goroutine immediately after COMMIT succeeds.
// endFrame is the main WAL frame count reported by sqlite3_wal_hook for this
// batch, or 0 when the batch published no frames to the main WAL.
// When disabled it performs a single atomic load and returns (0, false).
func (c *SyncWALCapture) OnCommitted(conn *sql.Conn, endFrame int64) (time.Duration, bool) {
	st := c.state.Load()
	if st&1 == 0 {
		return 0, false
	}
	entryGen := st >> 1
	if hook := c.testHookBeforeLock; hook != nil {
		hook()
	}
	seq := c.committedSeq.Add(1)
	c.inCommitToCapture.Store(true)
	t0 := time.Now()
	_, _, ran := c.captureUnderLock(conn, true, true, entryGen, endFrame, false, nil)
	dur := time.Since(t0)
	c.capturedSeq.Store(seq)
	c.inCommitToCapture.Store(false)
	if !ran {
		return 0, false
	}
	return dur, true
}

// CatchUp runs one capture scan under the write lock on conn. When resuming a
// persisted chain without a trusted connection-local data_version baseline
// (including an empty WAL, a failed lock, or a failed scan), it sets
// NeedsVerification so the caller validates the resumed chain.
func (c *SyncWALCapture) CatchUp(conn *sql.Conn) (wal.Result, error) {
	res, err, _ := c.captureUnderLock(conn, false, false, 0, 0, true, nil)
	return res, err
}

// MarkVerified clears NeedsVerification only if capture is currently enabled
// and still on generation gen. An owned TRUNCATE never clears it.
//
// On a resumed chain with an empty or missing WAL it also lets the next WAL
// cycle start at any checkpoint sequence, once. A clean stop's last close
// removes the WAL, and the sequence starts again in the new one. The caller
// has just compared the whole database with the chain, and savedDV catches
// any other connection's commit since the catch-up, so nothing can be missing
// between the two cycles. The saved cursor stays as it is: until this process
// has captured a commit, a start that finds another cycle's frames breaks the
// chain, for they may be another process's.
func (c *SyncWALCapture) MarkVerified(gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.Enabled() || c.Generation() != gen {
		return false
	}
	c.needsVerification.Store(false)
	if walMissingOrEmpty(c.capturer.Path) {
		c.ownedTruncate = true
		if c.resumedChain && c.hasSavedDV {
			c.newWALVerified = true
		}
	}
	return true
}

// CaptureAndRead verifies the saved data_version baseline, captures any pending
// WAL frames up to the hook endpoint, and runs fn inside the same write-locked
// transaction and mu hold before ROLLBACK.
func (c *SyncWALCapture) CaptureAndRead(conn *sql.Conn, fn func(c *sql.Conn, gen uint64, cursor wal.Cursor) (stop bool, err error)) error {
	_, err, _ := c.captureUnderLock(conn, true, false, 0, 0, false, fn)
	return err
}

func verifyCommitAgainstDB(conn *sql.Conn, pgno, dbSize uint32, pageData []byte) error {
	var got []byte
	if err := conn.QueryRowContext(bg, "SELECT data FROM sqlite_dbpage WHERE pgno = ?", pgno).Scan(&got); err != nil {
		return err
	}
	if !bytes.Equal(got, pageData) {
		return fmt.Errorf("page %d differs from committed snapshot", pgno)
	}
	var pc uint32
	if err := conn.QueryRowContext(bg, "PRAGMA page_count").Scan(&pc); err != nil {
		return err
	}
	if pc != dbSize {
		return fmt.Errorf("page_count %d != WAL commit dbSize %d", pc, dbSize)
	}
	return nil
}

func (c *SyncWALCapture) captureUnderLock(
	conn *sql.Conn,
	requireEnabled bool,
	checkGen bool,
	expectedGen uint64,
	endFrame int64,
	isCatchUp bool,
	afterCapture func(c *sql.Conn, gen uint64, cursor wal.Cursor) (stop bool, err error),
) (wal.Result, error, bool) {
	c.mu.Lock()
	if requireEnabled && !c.Enabled() {
		c.mu.Unlock()
		if afterCapture != nil {
			return wal.Result{}, ErrCaptureDisabled, false
		}
		return wal.Result{}, nil, false
	}
	gen := c.Generation()
	if checkGen && gen != expectedGen {
		c.mu.Unlock()
		return wal.Result{}, nil, false
	}
	anomaly := c.pendingAnomaly
	c.pendingAnomaly = AnomalyNone
	if c.truncateRaced.Swap(false) {
		anomaly |= AnomalyTruncateRace
	}

	hadBaseline := c.hasSavedDV
	prevCursor := c.capturer.Cursor
	if !hadBaseline && (c.resumedChain || prevCursor.Valid) {
		c.needsVerification.Store(true)
	}

	// Pending startup verification alone is a non-destructive refusal: leave
	// capture enabled, cursor, saved baseline, and NeedsVerification intact so
	// MarkCaptureVerified(gen) and a retried cutover succeed once verified.
	if afterCapture != nil && c.needsVerification.Load() && anomaly == AnomalyNone {
		c.mu.Unlock()
		return wal.Result{}, ErrNeedsVerification, true
	}

	var res wal.Result
	var err error
	locked := false
	defer func() {
		if locked {
			_, _ = conn.ExecContext(bg, "ROLLBACK")
		}
	}()

	if afterCapture != nil && c.needsVerification.Load() {
		err = ErrNeedsVerification
	} else if afterCapture != nil && !hadBaseline {
		err = ErrNoTrustedBaseline
	} else if conn == nil {
		err = errors.New("storage: nil writer connection for WAL capture")
	} else if _, err = conn.ExecContext(bg, "BEGIN IMMEDIATE"); err == nil {
		locked = true
		var dv int64
		err = conn.QueryRowContext(bg, "PRAGMA data_version").Scan(&dv)
		if err == nil {
			var curWALSeq uint64
			var hookEndFrame int64
			if c.walHookState != nil {
				curWALSeq, hookEndFrame = c.walHookState()
			}
			if hadBaseline && (c.savedConn != conn || dv != c.savedDV) {
				c.foreignWrites.Add(1)
				anomaly |= AnomalyForeignWrite
				c.savedConn, c.savedDV, c.savedWALSeq = conn, dv, curWALSeq
			} else if hadBaseline {
				targetEnd := endFrame
				if isCatchUp || afterCapture != nil {
					if c.walHookState != nil && curWALSeq != c.savedWALSeq {
						targetEnd = hookEndFrame
					} else {
						targetEnd = 0
					}
				}
				if targetEnd == 0 {
					if !isCatchUp && prevCursor.Valid && prevCursor.Frames > 0 && !c.ownedTruncate && walMissingOrEmpty(c.capturer.Path) {
						c.foreignWrites.Add(1)
						anomaly |= AnomalyForeignWrite
					}
				} else {
					scanOpts := wal.ScanOptions{
						ExpectCommit: true,
						EndFrame:     targetEnd,
						VerifyCommit: func(pgno, dbSize uint32, data []byte) error {
							return verifyCommitAgainstDB(conn, pgno, dbSize, data)
						},
					}
					if !isCatchUp && afterCapture == nil {
						scanOpts.MaxCommits = 1
					}
					res, err = c.capturer.Capture(c.consumerForGen(gen), scanOpts)
					if res.NewCycles > 0 || res.CommitCount > 0 {
						c.ownedTruncate = false
					}
				}
				c.savedConn, c.savedDV, c.savedWALSeq, c.hasSavedDV = conn, dv, curWALSeq, true
			} else {
				scanOpts := wal.ScanOptions{
					ExpectCommit: endFrame > 0,
					EndFrame:     endFrame,
				}
				res, err = c.capturer.Capture(c.consumerForGen(gen), scanOpts)
				if res.NewCycles > 0 || res.CommitCount > 0 {
					c.ownedTruncate = false
				}
				c.savedConn, c.savedDV, c.savedWALSeq, c.hasSavedDV = conn, dv, curWALSeq, true
				if isCatchUp && (res.CommitCount > 0 || res.FramesRead > 0 || c.resumedChain || prevCursor.Valid || err != nil) {
					c.needsVerification.Store(true)
				}
			}
		}
	}
	if !hadBaseline && (c.resumedChain || prevCursor.Valid || (isCatchUp && err != nil)) {
		c.needsVerification.Store(true)
	}

	stopChain := false
	if err != nil {
		switch {
		case errors.Is(err, wal.ErrStagingLimit):
			anomaly |= AnomalyStagingLimit
			stopChain = true
		case res.ConsumerStopped:
			anomaly |= AnomalyConsumerStop
			stopChain = true
		case errors.Is(err, wal.ErrUnexpectedCommit):
			c.foreignWrites.Add(1)
			anomaly |= AnomalyForeignWrite
		default:
			c.captureErrors.Add(1)
			anomaly |= AnomalyError
		}
	}
	if res.NewCycles > 0 {
		c.walCycles.Add(int64(res.NewCycles))
		if res.CycleGap {
			extra := max(int64(0), c.truncatesSinceCommit-1)
			if c.newWALVerified || uint32(int64(res.PrevCkptSeq)+1+extra) == res.NewCkptSeq {
				c.benignEmptyTruncateJumps.Add(1)
			} else {
				c.cycleGaps.Add(1)
				c.lastGapPrevCkpt.Store(int64(res.PrevCkptSeq))
				c.lastGapNewCkpt.Store(int64(res.NewCkptSeq))
				anomaly |= AnomalyCycleGap
			}
		}
		c.truncatesSinceCommit = 0
		c.newWALVerified = false
	} else if res.CommitCount > 0 {
		c.truncatesSinceCommit = 0
		c.newWALVerified = false
	}
	if anomaly != AnomalyNone {
		c.anomalies.Add(1)
	}

	var afterErr error
	if afterCapture != nil {
		if anomaly != AnomalyNone || err != nil {
			stopChain = true
		} else {
			var fnStop bool
			fnStop, afterErr = afterCapture(conn, gen, c.capturer.Cursor)
			if fnStop {
				stopChain = true
			}
		}
	}
	if locked {
		_, _ = conn.ExecContext(bg, "ROLLBACK")
		locked = false
	}
	if stopChain {
		c.state.Store(gen << 1)
		c.resetStateLocked()
	}
	c.framesRead.Add(res.FramesRead)
	c.commitsCaptured.Add(int64(res.CommitCount))
	c.captureCount.Add(1)
	hook := c.testHookBeforeDeliver
	c.mu.Unlock()

	if hook != nil {
		hook()
	}
	if afterCapture != nil && anomaly == AnomalyNone && err == nil {
		if stopChain {
			c.state.CompareAndSwap(gen<<1, (gen+1)<<1)
		}
		return res, afterErr, true
	}
	handlerStopped := c.deliverResult(gen, res, err, anomaly)
	if stopChain {
		c.state.CompareAndSwap(gen<<1, (gen+1)<<1)
	} else {
		c.applyHandlerStop(gen, handlerStopped)
	}
	if afterCapture != nil && err == nil && anomaly != AnomalyNone {
		err = fmt.Errorf("%w: %d", ErrCaptureAnomaly, anomaly)
	}
	return res, err, true
}

func (c *SyncWALCapture) applyHandlerStop(gen uint64, stopped bool) {
	if !stopped {
		return
	}
	c.mu.Lock()
	if c.Generation() == gen {
		c.state.Store((gen + 1) << 1)
		c.resetStateLocked()
		c.anomalies.Add(1)
	}
	c.mu.Unlock()
}

func walMissingOrEmpty(walPath string) bool {
	fi, err := os.Stat(walPath)
	return err != nil || fi.Size() < 32
}

// BeforeCheckpoint checks commit->checkpoint ordering before PRAGMA wal_checkpoint.
func (c *SyncWALCapture) BeforeCheckpoint(_ context.Context, mode string) error {
	if !c.Enabled() {
		return nil
	}
	if mode != "PASSIVE" {
		if c.inCommitToCapture.Load() || c.committedSeq.Load() != c.capturedSeq.Load() {
			c.truncatesBetweenCommitAndCapture.Add(1)
			c.truncateRaced.Store(true)
		}
	}
	return nil
}

// AfterCheckpoint tracks owned TRUNCATE checkpoints and fails closed if a
// foreign commit landed during the TRUNCATE lock interval (r.ForeignWrite).
func (c *SyncWALCapture) AfterCheckpoint(r CheckpointResult, err error) {
	if !c.Enabled() || err != nil || r.Deferred || r.Mode != "TRUNCATE" {
		return
	}
	c.mu.Lock()
	if !c.Enabled() {
		c.mu.Unlock()
		return
	}
	gen := c.Generation()
	if r.ForeignWrite || (c.hasSavedDV && r.DataVersionConn == c.savedConn && (!r.DataVersionOK || r.DataVersion != c.savedDV)) {
		c.foreignWrites.Add(1)
		c.anomalies.Add(1)
		c.pendingAnomaly |= AnomalyForeignWrite
		if r.DataVersionOK && r.DataVersionConn == c.savedConn {
			c.savedDV = r.DataVersion
		}
		c.capturer.ResetFile()
		c.mu.Unlock()
		c.applyHandlerStop(gen, c.deliverResult(gen, wal.Result{}, nil, AnomalyForeignWrite))
		return
	}
	if !r.Busy {
		c.ownedTruncate = true
		c.truncatesSinceCommit++
		c.capturer.ResetFile()
	}
	c.mu.Unlock()
}

func (c *SyncWALCapture) Cursor() wal.Cursor {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.capturer.Cursor
}

func (c *SyncWALCapture) Stats() CaptureStats {
	return CaptureStats{
		CommittedSeq:                     c.committedSeq.Load(),
		CapturedSeq:                      c.capturedSeq.Load(),
		TruncatesBetweenCommitAndCapture: c.truncatesBetweenCommitAndCapture.Load(),
		CycleGaps:                        c.cycleGaps.Load(),
		BenignEmptyTruncateJumps:         c.benignEmptyTruncateJumps.Load(),
		LastGapPrevCkpt:                  c.lastGapPrevCkpt.Load(),
		LastGapNewCkpt:                   c.lastGapNewCkpt.Load(),
		ForeignWrites:                    c.foreignWrites.Load(),
		WALCycles:                        c.walCycles.Load(),
		FramesRead:                       c.framesRead.Load(),
		CommitsCaptured:                  c.commitsCaptured.Load(),
		CaptureCount:                     c.captureCount.Load(),
		CaptureErrors:                    c.captureErrors.Load(),
		Anomalies:                        c.anomalies.Load(),
		NeedsVerification:                c.needsVerification.Load(),
	}
}

func (db *DB) initCapture() {
	if db.opts.Capture == nil {
		return
	}
	if db.opts.Capture.Engine != nil {
		db.capture = db.opts.Capture.Engine
		return
	}
	sc := NewSyncWALCapture(db.opts.Path, *db.opts.Capture)
	sc.walHookState = db.ws.walHookState
	sc.walHookErr = db.WALHookError
	if db.WALHookError() != nil {
		sc.SetEnabled(false)
	}
	db.capture = sc
}

// WALHookError returns the WAL hook registration error on the writer
// connection, or nil when sqlite3_wal_hook is active.
func (db *DB) WALHookError() error {
	if db.ws == nil {
		return nil
	}
	if p := db.ws.walHookErr.Load(); p != nil {
		return *p
	}
	return nil
}

func (db *DB) CaptureStats() CaptureStats {
	if db.capture == nil {
		return CaptureStats{}
	}
	return db.capture.Stats()
}

func (db *DB) CaptureCursor() wal.Cursor {
	if db.capture == nil {
		return wal.Cursor{}
	}
	return db.capture.Cursor()
}

func (db *DB) SetCaptureEnabled(enabled bool) {
	if db.capture != nil {
		db.capture.SetEnabled(enabled)
	}
}

func (db *DB) CaptureEnabled() bool { return db.capture != nil && db.capture.Enabled() }

// CaptureGeneration returns the current capture generation, or 0 when capture
// is not configured.
func (db *DB) CaptureGeneration() uint64 {
	if db.capture == nil {
		return 0
	}
	return db.capture.Generation()
}

func (db *DB) ResetCaptureCursor() {
	if db.capture != nil {
		db.capture.ResetCursor()
	}
}

// MarkCaptureVerified clears NeedsVerification on capture if it is still
// enabled on generation gen. Returns false otherwise.
func (db *DB) MarkCaptureVerified(gen uint64) bool {
	if mv, ok := db.capture.(interface{ MarkVerified(uint64) bool }); ok {
		return mv.MarkVerified(gen)
	}
	return false
}

// RearmCapture disables any active capture generation, drains in-flight
// deliveries, advances to a fresh generation, runs arm(newGen), and enables
// capture. Returns 0 if capture is not configured.
func (db *DB) RearmCapture(arm func(gen uint64)) uint64 {
	if r, ok := db.capture.(interface{ Rearm(func(uint64)) uint64 }); ok {
		return r.Rearm(arm)
	}
	return 0
}

// CaptureAndRead verifies the capture baseline, captures pending frames up to
// the WAL hook endpoint, and runs fn under the same write-locked transaction on
// the writer goroutine.
func (db *DB) CaptureAndRead(fn func(c *sql.Conn, gen uint64, cursor wal.Cursor) (stop bool, err error)) error {
	cr, ok := db.capture.(interface {
		CaptureAndRead(*sql.Conn, func(*sql.Conn, uint64, wal.Cursor) (bool, error)) error
	})
	if !ok {
		return errors.New("storage: capture not configured")
	}
	var cerr error
	ran, err := db.onWriterConn(func(c *sql.Conn) error {
		cerr = cr.CaptureAndRead(c, fn)
		return nil
	})
	if err != nil {
		return err
	}
	if !ran {
		return ErrClosed
	}
	return cerr
}

// OnWriterRead runs fn on the writer connection on the writer goroutine
// between batches. Returns ErrClosed once the writer loop has exited.
func (db *DB) OnWriterRead(fn func(*sql.Conn) error) error {
	var fnErr error
	ran, err := db.onWriterConn(func(c *sql.Conn) error {
		fnErr = fn(c)
		return nil
	})
	if err != nil {
		return err
	}
	if !ran {
		return ErrClosed
	}
	return fnErr
}

// CaptureCatchUp runs a WAL catch-up scan on the writer goroutine between
// batches. Returns ErrClosed once the writer loop has exited.
func (db *DB) CaptureCatchUp() (wal.Result, error) {
	if db.capture == nil {
		return wal.Result{}, errors.New("storage: capture not configured")
	}
	var res wal.Result
	var cerr error
	ran, err := db.onWriterConn(func(c *sql.Conn) error {
		res, cerr = db.capture.CatchUp(c)
		return nil
	})
	if err != nil {
		return res, err
	}
	if !ran {
		return wal.Result{}, ErrClosed
	}
	return res, cerr
}
