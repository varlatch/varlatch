// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// A job is one Write call, queued for the writer.
type job struct {
	// timing is the g9a build's per-job timing (timing_on.go); elsewhere an
	// empty struct whose methods are empty (timing_off.go), so a release
	// job is no larger and the writer does nothing for it. First, so that
	// being empty it takes no space.
	timing jobTiming
	fn     func(*Tx) error
	// guard, when the caller's context has one, is held before the job's
	// savepoint is released (CommitGuard).
	guard CommitGuard
	done  chan error // buffered: the writer never blocks on it
	// state moves from queued to started (the writer took it) or to
	// cancelled (the caller gave up first), never both.
	state atomic.Int32
}

const (
	queued int32 = iota
	started
	cancelled
)

func (j *job) start() bool { return j.state.CompareAndSwap(queued, started) }

// An op runs on the writer's connection between batches (snapshot steps).
type op struct {
	fn func(driverConn any) error
	// conn, if set instead of fn, runs with the writer's *sql.Conn.
	conn func(*sql.Conn) error
	done chan error
}

// BatchError means the write transaction holding a job failed as a whole:
// nothing of the job was committed. Every job of that batch receives it.
type BatchError struct {
	Op  string // "begin", "savepoint", "job", "rollback to savepoint", "release", "commit" or "writer"
	Err error
}

func (e *BatchError) Error() string {
	what := "write batch failed"
	if IsDiskFull(e.Err) {
		what = "write batch failed: the disk is full; reads keep working, writes resume once space is free"
	}
	return fmt.Sprintf("storage: %s (%s): %v", what, e.Op, e.Err)
}

func (e *BatchError) Unwrap() error { return e.Err }

// IsDiskFull reports whether err comes from SQLite finding the disk (or the
// database's page limit) full.
func IsDiskFull(err error) bool {
	code, ok := sqliteCode(err)
	return ok && code&0xff == sqlite3.SQLITE_FULL
}

func sqliteCode(err error) (int, bool) {
	var se *sqlite.Error
	if errors.As(err, &se) {
		return se.Code(), true
	}
	return 0, false
}

// jobOwnError reports whether an error a job ran into is the job's own
// (ADR-0059 Decision 2): an error from the job's code, or an SQLite error
// about the statement itself (a constraint, a type mismatch, bad SQL). A
// savepoint rollback undoes it, and only that job fails, unless SQLite
// rolled the whole transaction back meanwhile (see writerState). Every other
// SQLite error (disk full, I/O, out of memory, corruption, an interrupt, a
// busy or locked database, read-only) fails the whole batch.
func jobOwnError(err error) bool {
	code, ok := sqliteCode(err)
	if !ok {
		return true
	}
	switch code & 0xff {
	case sqlite3.SQLITE_CONSTRAINT, sqlite3.SQLITE_ERROR, sqlite3.SQLITE_MISMATCH,
		sqlite3.SQLITE_RANGE, sqlite3.SQLITE_TOOBIG,
		sqlite3.SQLITE_AUTH: // refused by the authorizer before it ran
		return true
	}
	return false
}

// Write runs fn as one job of the single writer and returns once the job's
// outcome is known.
//
// The writer runs the queued jobs (up to MaxBatch) in one BEGIN IMMEDIATE
// transaction, each in its own SAVEPOINT, so one fsync covers them all.
//
//   - fn returning an error that is its own (see jobOwnError) rolls back to
//     the job's savepoint: Write returns that error, and the other jobs are
//     unaffected.
//   - Any other error, in this job or another of the batch, or a failed
//     savepoint, release or COMMIT, fails the whole batch: Write returns a
//     *BatchError, and nothing of the job was committed.
//   - nil means the job's savepoint was released and the COMMIT holding it
//     returned success: what it wrote is durable (synchronous=FULL).
//
// So a caller must not release anything that depends on the job (a secret
// whose audit row the job writes) unless Write returned nil.
//
// fn must not make network calls or wait on other work: the write
// transaction is held while it runs. Its statements run under the writer's
// context, never ctx: interrupting one would roll back every job of the
// batch. ctx only abandons a job the writer has not started yet; once it
// started, Write waits for its outcome.
func (db *DB) Write(ctx context.Context, fn func(tx *Tx) error) error {
	j := &job{fn: fn, guard: guardOf(ctx), done: make(chan error, 1)}
	j.timing.queue(ctx)
	err := db.submit(ctx, j)
	j.timing.report()
	if IsBusy(err) {
		if note, ok := ctx.Value(busyNoteKey{}).(*atomic.Bool); ok {
			note.Store(true)
		}
	}
	return err
}

type busyNoteKey struct{}

// WithBusyNote returns a context whose Write calls note a job that failed
// because SQLite answered SQLITE_BUSY, and the function that says whether
// one did. The G9a harness counts busy answers with it: ADR-0059 Decision 2
// promises clients never see one.
func WithBusyNote(ctx context.Context) (context.Context, func() bool) {
	note := new(atomic.Bool)
	return context.WithValue(ctx, busyNoteKey{}, note), note.Load
}

// IsBusy reports whether err comes from SQLite answering SQLITE_BUSY.
func IsBusy(err error) bool {
	code, ok := sqliteCode(err)
	return ok && code&0xff == sqlite3.SQLITE_BUSY
}

// submit queues j and waits for its outcome (Write).
func (db *DB) submit(ctx context.Context, j *job) error {
	db.mu.RLock()
	if db.closed {
		db.mu.RUnlock()
		return ErrClosed
	}
	select {
	case db.jobs <- j:
		db.mu.RUnlock()
	case <-ctx.Done():
		db.mu.RUnlock()
		return ctx.Err()
	}
	select {
	case err := <-j.done:
		return err
	case <-ctx.Done():
		if j.state.CompareAndSwap(queued, cancelled) {
			return ctx.Err()
		}
		return <-j.done
	}
}

// onWriter runs fn with the writer's driver connection between batches.
// Unlike Write it does not check closed: Close waits for snapshots, the
// only callers, before it stops the writer.
func (db *DB) onWriter(ctx context.Context, fn func(driverConn any) error) error {
	o := &op{fn: fn, done: make(chan error, 1)}
	select {
	case db.ops <- o:
	case <-ctx.Done():
		return ctx.Err()
	}
	return <-o.done
}

// onWriterConn runs fn with the writer's connection on the writer
// goroutine, between batches. ran is false if the writer had already
// stopped (Close), and fn did not run; err is the writer's failure to
// open a connection, if any.
func (db *DB) onWriterConn(fn func(*sql.Conn) error) (ran bool, err error) {
	o := &op{conn: fn, done: make(chan error, 1)}
	select {
	case db.ops <- o:
	case <-db.exited:
		return false, nil
	}
	select {
	case err := <-o.done:
		return true, err
	case <-db.exited:
		// Queued after the writer's last look at the queue: not run.
		select {
		case err := <-o.done:
			return true, err
		default:
			return false, nil
		}
	}
}

func (db *DB) writerLoop() {
	defer db.loops.Done()
	defer close(db.exited)
	for {
		select {
		case j := <-db.jobs:
			db.runBatch(db.collect(j))
		case o := <-db.ops:
			o.done <- db.runOp(o)
		case <-db.stop:
			// Everything submitted before Close is in the channels: finish it.
			for {
				select {
				case j := <-db.jobs:
					db.runBatch(db.collect(j))
				case o := <-db.ops:
					o.done <- db.runOp(o)
				default:
					return
				}
			}
		}
	}
}

// collect takes first plus whatever else is already queued, up to MaxBatch,
// without waiting for more.
func (db *DB) collect(first *job) []*job {
	batch := []*job{first}
	for len(batch) < db.opts.MaxBatch {
		select {
		case j := <-db.jobs:
			batch = append(batch, j)
		default:
			return batch
		}
	}
	return batch
}

var bg = context.Background()

func (db *DB) openWriter(ctx context.Context) error {
	c, err := db.wdb.Conn(ctx)
	if err != nil {
		return err
	}
	if db.opts.MaxGrowth > 0 {
		if err := db.capGrowth(ctx, c); err != nil {
			_ = c.Close()
			return err
		}
	}
	db.wconn = c
	return nil
}

// capGrowth sets the writer's PRAGMA max_page_count to the database's pages
// at the first Open plus Options.MaxGrowth's worth (at least one), the same
// cap on every writer connection after.
func (db *DB) capGrowth(ctx context.Context, c *sql.Conn) error {
	if db.maxPages == 0 {
		var size, count int64
		if err := c.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); err != nil {
			return err
		}
		if err := c.QueryRowContext(ctx, "PRAGMA page_count").Scan(&count); err != nil {
			return err
		}
		db.maxPages = count + max(1, db.opts.MaxGrowth/max(size, 1))
	}
	var set int64
	if err := c.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count = %d", db.maxPages)).Scan(&set); err != nil {
		return err
	}
	if set != db.maxPages {
		return fmt.Errorf("storage: max_page_count is %d, not %d", set, db.maxPages)
	}
	return nil
}

// dropWriter discards the writer's connection after a failed batch, so no
// half-open transaction survives into the next one (closing a connection
// rolls back what it held). The next batch opens a new one.
func (db *DB) dropWriter() {
	if db.wconn == nil {
		return
	}
	// A snapshot reads from this connection: end it first (its next step
	// reports the abort), or SQLite would step a backup whose source is gone.
	if db.backup != nil {
		_ = db.backup.b.Finish()
		db.backup.aborted = true
		db.backup = nil
	}
	db.ws.batchActive.Store(false)
	_, _ = db.wconn.ExecContext(bg, "ROLLBACK")
	_ = db.wconn.Raw(func(any) error { return driver.ErrBadConn })
	_ = db.wconn.Close()
	db.wconn = nil
}

func (db *DB) ensureWriter() error {
	if db.wconn != nil {
		return nil
	}
	return db.openWriter(bg)
}

func (db *DB) runOp(o *op) error {
	if err := db.ensureWriter(); err != nil {
		return &BatchError{Op: "writer", Err: err}
	}
	if o.conn != nil {
		return o.conn(db.wconn)
	}
	return db.wconn.Raw(o.fn)
}

func (db *DB) runBatch(batch []*job) {
	t0 := time.Now()
	ws := db.ws
	ws.reset()
	results := make([]error, len(batch))
	ran := make([]bool, len(batch)) // started by the writer, so it gets an answer
	var fatal *BatchError
	fail := func(op string, err error) { fatal = &BatchError{Op: op, Err: err} }
	// lost reports whether the batch failed in a way SQLite or a job's
	// statements recorded (see writerState).
	lost := func(op string) bool {
		if err := ws.fatalErr(); err != nil {
			fail(op, err)
			return true
		}
		return false
	}

	if err := db.ensureWriter(); err != nil {
		fail("writer", err)
	} else {
		// The g9a build's WAL count starts at the batch (timing_on.go);
		// elsewhere this reads nothing.
		db.walWritten()
		if _, err := db.wconn.ExecContext(db.ws.stmt, "BEGIN IMMEDIATE"); err != nil {
			fail("begin", err)
		} else {
			ws.batchActive.Store(true)
		}
	}
	for i, j := range batch {
		if fatal != nil {
			break
		}
		if !j.start() {
			continue // the caller gave up before the job started
		}
		ran[i] = true
		j.timing.begin()
		sp := "job" + strconv.Itoa(i)
		if _, err := db.wconn.ExecContext(db.ws.stmt, "SAVEPOINT "+sp); err != nil {
			fail("savepoint", err)
			break
		}
		ws.inJob.Store(true)
		err := runJob(j.fn, &Tx{conn: db.wconn, ws: ws})
		ws.inJob.Store(false)
		held := false
		if err == nil && j.guard != nil {
			if err = j.guard.Hold(); err == nil {
				held = true
			}
		}
		if lost("job") {
			if held {
				j.guard.Release()
			}
			break
		}
		if err != nil {
			if !jobOwnError(err) {
				fail("job", err)
				break
			}
			if _, rerr := db.wconn.ExecContext(bg, "ROLLBACK TO "+sp); rerr != nil {
				fail("rollback to savepoint", rerr)
				break
			}
			results[i] = err
		}
		_, rerr := db.wconn.ExecContext(db.ws.stmt, "RELEASE "+sp)
		if held {
			j.guard.Release()
		}
		if rerr != nil {
			fail("release", rerr)
			break
		}
		if lost("release") {
			break
		}
	}
	commitStart := time.Now()
	walSeqBefore := ws.walCommitSeq.Load()
	if fatal == nil && !lost("commit") {
		if _, err := db.wconn.ExecContext(db.ws.stmt, "COMMIT"); err != nil {
			fail("commit", err)
		}
	}
	ws.batchActive.Store(false)
	commit := time.Since(commitStart)
	var walEndFrame int64
	if fatal == nil && ws.walCommitSeq.Load() != walSeqBefore {
		walEndFrame = ws.walEndFrame.Load()
	}

	if fatal != nil {
		db.dropWriter()
		// The metrics are recorded before any caller is released, so that a
		// caller reading Metrics after its Write returns sees this batch.
		db.m.batch(len(batch), 0, true, time.Since(t0), 0)
		db.m.failed(fatal)
		for i, j := range batch {
			if ran[i] || j.start() {
				j.done <- fatal
			}
		}
		return
	}
	crashPoint(db, "committed")
	if db.testHookBeforeCommitCapture != nil {
		db.testHookBeforeCommitCapture()
	}
	if db.capture != nil {
		if capDur, ran := db.capture.OnCommitted(db.wconn, walEndFrame); ran {
			db.m.observeCapture(capDur)
			crashPoint(db, "captured")
		}
	}
	if db.opts.OnCommit != nil {
		db.opts.OnCommit()
	}
	ownErrors, jobs := 0, 0
	for i := range batch {
		if ran[i] {
			jobs++
			if results[i] != nil {
				ownErrors++
			}
		}
	}
	batchDur := time.Since(t0)
	db.m.observeBatch(batchDur)
	db.m.batch(len(batch), ownErrors, false, batchDur, commit)
	wal := db.walWritten()
	for i, j := range batch {
		if ran[i] {
			j.timing.committed(commit, wal, jobs)
			j.done <- results[i]
		}
	}
}

// runJob runs fn and turns a panic into the job's own error: the savepoint
// rollback then undoes whatever it did. The error names the panic's type,
// never its value (which can hold a row's data, and the error can reach a
// stored result and the logs); its stack goes to the log.
func runJob(fn func(*Tx) error, tx *Tx) (err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("storage: a write job panicked; the job fails and is rolled back", "panic", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
			err = fmt.Errorf("storage: job panicked (%T)", r)
		}
	}()
	return fn(tx)
}

// Tx is a job's view of the write transaction. It has the method set sqlc
// expects of its DBTX (without prepared statements). Every statement runs
// under the writer's context (the ctx argument is ignored, see Write). Once
// the batch has failed, every statement is refused.
type Tx struct {
	conn *sql.Conn
	ws   *writerState
}

func (t *Tx) refused() error {
	if t.ws.fatalErr() != nil {
		return errBatchFailed
	}
	return nil
}

// ExecContext runs a statement in the job.
func (t *Tx) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	if err := t.refused(); err != nil {
		return nil, err
	}
	return t.conn.ExecContext(t.ws.stmt, query, args...)
}

// QueryContext runs a query in the job. The job must close the rows before
// it returns.
func (t *Tx) QueryContext(_ context.Context, query string, args ...any) (*sql.Rows, error) {
	if err := t.refused(); err != nil {
		return nil, err
	}
	return t.conn.QueryContext(t.ws.stmt, query, args...)
}

// QueryRowContext runs a query for one row in the job.
func (t *Tx) QueryRowContext(_ context.Context, query string, args ...any) *sql.Row {
	if t.refused() != nil {
		// A *sql.Row cannot carry an error of ours. This read fails at once
		// with "no such table: storage: the write batch already failed...".
		return t.conn.QueryRowContext(bg, `SELECT 1 FROM "`+errBatchFailed.Error()+`"`)
	}
	return t.conn.QueryRowContext(t.ws.stmt, query, args...)
}

// PrepareContext is refused: a prepared statement could outlive its job.
// (sqlc's DBTX needs the method; generate code without prepared queries.)
func (t *Tx) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errPrepare
}
