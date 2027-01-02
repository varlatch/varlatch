// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"sync"
	"sync/atomic"
	"time"
)

// durationBoundsUs defines the 15 finite upper bounds (microseconds) for
// CaptureDuration and BatchDuration; bucket 15 is +Inf (LeUs == -1).
var durationBoundsUs = [15]int64{
	50, 100, 200, 300, 500, 750,
	1000, 1500, 2000, 3000, 5000,
	10000, 25000, 50000, 100000,
}

// DurationBucket is one non-cumulative histogram bucket (samples > previous
// bound and <= LeUs; LeUs == -1 is the +Inf overflow bucket).
type DurationBucket struct {
	LeUs  int64  `json:"leUs"`
	Count uint64 `json:"count"`
}

// DurationHistogram is a snapshot of a lock-free duration histogram.
// Concurrent snapshots are weakly consistent: Count, SumNs, MaxNs, and
// individual Buckets are loaded atomically without locking writers, so a
// snapshot taken during concurrent writes may observe slightly different sets
// of samples across fields.
type DurationHistogram struct {
	Count   uint64           `json:"count"`
	SumNs   uint64           `json:"sumNs"`
	MaxNs   uint64           `json:"maxNs"`
	Buckets []DurationBucket `json:"buckets"`
}

// atomicHistogram records durations with atomic counters only (no locks and no
// allocations on the writer hot path).
type atomicHistogram struct {
	count   atomic.Uint64
	sumNs   atomic.Uint64
	maxNs   atomic.Uint64
	buckets [len(durationBoundsUs) + 1]atomic.Uint64
}

func (h *atomicHistogram) observe(d time.Duration) {
	if d < 0 {
		d = 0
	}
	ns := uint64(d)
	idx := len(durationBoundsUs)
	for i, boundUs := range durationBoundsUs {
		if d <= time.Duration(boundUs)*time.Microsecond {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	h.count.Add(1)
	h.sumNs.Add(ns)
	for {
		cur := h.maxNs.Load()
		if ns <= cur || h.maxNs.CompareAndSwap(cur, ns) {
			break
		}
	}
}

// snapshot returns a weakly consistent point-in-time read of the atomic
// counters (no writer-path lock is taken).
func (h *atomicHistogram) snapshot() DurationHistogram {
	buckets := make([]DurationBucket, len(h.buckets))
	for i, bound := range durationBoundsUs {
		buckets[i] = DurationBucket{LeUs: bound, Count: h.buckets[i].Load()}
	}
	buckets[len(durationBoundsUs)] = DurationBucket{LeUs: -1, Count: h.buckets[len(durationBoundsUs)].Load()}
	return DurationHistogram{
		Count:   h.count.Load(),
		SumNs:   h.sumNs.Load(),
		MaxNs:   h.maxNs.Load(),
		Buckets: buckets,
	}
}

// Metrics is a snapshot of the engine's counters (ADR-0059 Decision 2: the
// WAL size and every non-passive checkpoint's duration are metrics, and
// varlatch doctor reports them).
type Metrics struct {
	WALBytes int64
	// Queued is how many jobs wait for the writer now.
	Queued int

	Batches       uint64 // committed or failed write transactions
	Jobs          uint64 // jobs the writer ran
	JobErrors     uint64 // jobs that failed alone (their own error)
	FailedBatches uint64 // batches that failed as a whole
	MaxBatch      int
	LastBatch     time.Duration // from BEGIN to the end of COMMIT
	MaxBatchTime  time.Duration
	LastCommit    time.Duration // the COMMIT alone, which holds the fsync
	MaxCommit     time.Duration
	// FailedBegins are failed batches whose BEGIN IMMEDIATE failed, and
	// BusyBatches failed batches whose error was SQLITE_BUSY (ADR-0059
	// Decision 2: both stay 0 while varlatchd runs).
	FailedBegins uint64
	BusyBatches  uint64

	PassiveCheckpoints uint64
	MaxPassive         time.Duration
	// Non-passive checkpoints (TRUNCATE by size, after a snapshot, at close).
	Truncates         uint64
	TruncatesBusy     uint64 // returned busy: the WAL was not reset
	TruncatesDelayed  uint64 // over the bound while a snapshot held TRUNCATE off
	LastTruncate      CheckpointResult
	MaxTruncate       time.Duration
	CheckpointErrors  uint64
	LastCheckpointErr string

	Snapshots    uint64
	LastSnapshot time.Duration

	// CaptureDuration records per-batch synchronous WAL capture time (only when
	// capture is enabled) and BatchDuration records per-committed-batch total
	// writer duration. Both are updated atomically with no locks on the writer.
	CaptureDuration DurationHistogram `json:"captureDuration"`
	BatchDuration   DurationHistogram `json:"batchDuration"`
}

type metrics struct {
	mu          sync.Mutex
	m           Metrics
	captureHist atomicHistogram
	batchHist   atomicHistogram
}

// Metrics returns the current counters.
func (db *DB) Metrics() Metrics {
	db.m.mu.Lock()
	m := db.m.m
	db.m.mu.Unlock()
	m.WALBytes = db.walSize()
	m.Queued = len(db.jobs)
	m.CaptureDuration = db.m.captureHist.snapshot()
	m.BatchDuration = db.m.batchHist.snapshot()
	return m
}

func (x *metrics) observeCapture(d time.Duration) { x.captureHist.observe(d) }
func (x *metrics) observeBatch(d time.Duration)   { x.batchHist.observe(d) }

func (x *metrics) batch(jobs, ownErrors int, failed bool, total, commit time.Duration) {
	x.mu.Lock()
	defer x.mu.Unlock()
	m := &x.m
	m.Batches++
	m.Jobs += uint64(jobs)
	m.JobErrors += uint64(ownErrors)
	if failed {
		m.FailedBatches++
	}
	m.MaxBatch = max(m.MaxBatch, jobs)
	m.LastBatch, m.MaxBatchTime = total, max(m.MaxBatchTime, total)
	if !failed {
		m.LastCommit, m.MaxCommit = commit, max(m.MaxCommit, commit)
	}
}

func (x *metrics) failed(e *BatchError) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if e.Op == "begin" {
		x.m.FailedBegins++
	}
	if IsBusy(e.Err) {
		x.m.BusyBatches++
	}
}

func (x *metrics) checkpoint(r CheckpointResult, err error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	m := &x.m
	if err != nil {
		m.CheckpointErrors++
		m.LastCheckpointErr = err.Error()
		return
	}
	if r.Mode == "PASSIVE" {
		m.PassiveCheckpoints++
		m.MaxPassive = max(m.MaxPassive, r.Duration)
		return
	}
	m.Truncates++
	if r.Busy {
		m.TruncatesBusy++
	}
	m.LastTruncate = r
	m.MaxTruncate = max(m.MaxTruncate, r.Duration)
}

func (x *metrics) truncateDeferred() {
	x.mu.Lock()
	x.m.TruncatesDelayed++
	x.mu.Unlock()
}

func (x *metrics) snapshot(d time.Duration) {
	x.mu.Lock()
	x.m.Snapshots++
	x.m.LastSnapshot = d
	x.mu.Unlock()
}
