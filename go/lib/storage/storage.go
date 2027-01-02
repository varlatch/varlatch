// SPDX-License-Identifier: Apache-2.0

// Package storage is Varlatch's SQLite storage engine (ADR-0059 Decision 2,
// and the snapshot of Decision 7). It owns the database file and gives the
// rest of the program three things:
//
//   - Write: a job run by the single writer, committed together with other
//     queued jobs (group commit), reported as successful only after the
//     commit that holds it returned;
//   - Reader: a pool of read-only connections;
//   - Snapshot: a consistent copy of the database, taken in paced steps on
//     the writer's connection.
//
// A checkpointer bounds the WAL: PASSIVE checkpoints on its own connection,
// which block nobody, and TRUNCATE checkpoints run by the writer between
// batches, so the single writer never waits on SQLite's write lock. The settings ADR-0059 fixes (WAL mode,
// synchronous=FULL, a busy timeout, foreign keys) are not options.
//
// The package knows nothing about Varlatch's schema; it is Apache-2.0 so
// that the CLI's host commands can use it as well as varlatchd.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// The policy of ADR-0059 Decision 2. Options may change the checkpoint and
// batch numbers for tests and the G9a harness; nothing changes durability.
const (
	DefaultMaxBatch         = 64
	DefaultPassiveEvery     = 2 * time.Second
	DefaultWALBound         = 64 << 20
	DefaultJournalSizeLimit = 64 << 20
	defaultQueueSize        = 1024

	busyTimeout = 5 * time.Second
)

// ErrClosed is returned for work submitted after Close started.
var ErrClosed = errors.New("storage: closed")

// Options configures Open. Only Path is required; a zero value takes the
// default, which is ADR-0059's value where it names one.
type Options struct {
	// Path is the database file. Its directory must exist.
	Path string
	// ReadConns is the size of the read-only pool (default: the number of
	// CPUs, at least 4).
	ReadConns int
	// MaxBatch is the most jobs one write transaction holds (64).
	MaxBatch int
	// QueueSize is how many jobs may wait for the writer before Write blocks.
	QueueSize int
	// PassiveEvery is the period of PASSIVE checkpoints (2 s).
	PassiveEvery time.Duration
	// WALBound is the WAL size above which the checkpointer runs TRUNCATE
	// (64 MiB).
	WALBound int64
	// JournalSizeLimit is PRAGMA journal_size_limit (64 MiB).
	JournalSizeLimit int64
	// OnCheckpoint, if set, is called after every checkpoint, and each time
	// a snapshot defers the size trigger (Deferred), on the goroutine that
	// ran it (the checkpointer for PASSIVE, the writer for TRUNCATE, or
	// Close), possibly with the checkpoint lock held: it must return
	// quickly and must not call into the DB. The G9a harness logs every checkpoint through it.
	OnCheckpoint func(CheckpointResult, error)
	// OnCommit, if set, is called after every COMMIT that succeeded, on the
	// writer goroutine, before the batch's jobs are answered: what the
	// batch wrote is durable and visible to the readers by then. It must
	// return quickly and must not call into the DB (a non-blocking send on
	// a channel, say). varlatchd publishes its realtime signals from it.
	OnCommit func()
	// DeferForeignKeys lets a job turn PRAGMA defer_foreign_keys on, the one
	// assignment a job may then make (deferringForeignKeys): the migration's
	// import, whose tables refer to each other in cycles. Off, as every
	// other opener has it, a job's every PRAGMA assignment is refused.
	DeferForeignKeys bool
	// WriterCacheKiB is the writer's page cache in KiB (0: SQLite's own
	// default, 2,000). A larger one is for a job that builds a whole
	// database, the migration's import: its indexes on random ids would
	// otherwise be read back, and written to the WAL, over and over. It
	// changes nothing a commit promises.
	WriterCacheKiB int
	// The three below are for a private copy only (a remote backup check's
	// unpacked archive, which is thrown away), never the live database:
	// interrupting a statement there would fail every job of its batch.
	//
	// Interrupt, when set, is the context the writer's statements run
	// under instead of none: once it ends, SQLite is interrupted in the
	// middle of a statement, and the batch fails.
	Interrupt context.Context
	// MaxGrowth, when above 0, caps how far the database file may grow from
	// its size at Open: PRAGMA max_page_count on the writer, so a write past
	// it fails with SQLITE_FULL.
	MaxGrowth int64
	// TempInMemory keeps SQLite's temporary files (statement journals,
	// sorts) in memory (PRAGMA temp_store = MEMORY), never in the process's
	// temporary directory, which may be on the same volume and holds them
	// unlinked, out of sight.
	TempInMemory bool
	// Capture, when non-nil, attaches WAL frame capture to the writer and
	// checkpoint loops.
	Capture *CaptureOptions
}

func (o *Options) setDefaults() {
	if o.ReadConns <= 0 {
		o.ReadConns = max(4, runtime.NumCPU())
	}
	if o.MaxBatch <= 0 {
		o.MaxBatch = DefaultMaxBatch
	}
	if o.QueueSize <= 0 {
		o.QueueSize = defaultQueueSize
	}
	if o.PassiveEvery <= 0 {
		o.PassiveEvery = DefaultPassiveEvery
	}
	if o.WALBound <= 0 {
		o.WALBound = DefaultWALBound
	}
	if o.JournalSizeLimit <= 0 {
		o.JournalSizeLimit = DefaultJournalSizeLimit
	}
}

// DB is an open database. Its methods are safe for concurrent use.
type DB struct {
	opts Options

	// The writer: one connection, owned by the writer goroutine.
	wdb   *sql.DB
	wconn *sql.Conn // nil after a failed batch until the next one reopens it
	ws    *writerState
	// maxPages is the writer's max_page_count, fixed at the first open
	// (Options.MaxGrowth), 0 without a cap.
	maxPages int64
	backup   *activeBackup // the snapshot reading from wconn; writer goroutine only
	jobs     chan *job
	ops      chan *op
	// exited is closed when the writer goroutine has returned (Close).
	exited chan struct{}

	// pageSize is the database's page size, read once by the g9a build's
	// WAL accounting (timing_on.go); writer goroutine only.
	pageSize int64

	rdb   *sql.DB // read-only pool
	rconn *readerConnector

	// The checkpointer's own connection, for PASSIVE checkpoints (and the
	// last TRUNCATE, at Close, once the writer has stopped).
	cdb   *sql.DB
	cconn *sql.Conn
	// ckptMu is held by non-passive checkpoints and for a whole snapshot, so
	// that a snapshot holds TRUNCATE off while it runs.
	ckptMu sync.Mutex
	// ckptRun is held while a checkpoint runs, so that a PASSIVE one on the
	// checkpointer's connection and a TRUNCATE on the writer's never run
	// at once (SQLite would answer the second busy at once).
	ckptRun sync.Mutex

	// mu guards closed against concurrent submissions: Close takes it for
	// writing, so every submission that saw closed == false has been
	// queued before the writer is told to stop.
	mu        sync.RWMutex
	closed    bool
	snapshots sync.WaitGroup
	stop      chan struct{}
	loops     sync.WaitGroup

	m metrics

	// settings is what Open read back from each connection.
	settings Settings

	capture WALCapture

	// Unexported test hooks (always nil in production).
	testHookAfterTruncatePreflight func()
	testHookBeforeCommitCapture    func()
	testHookAfterSnapshotStep      func()
	testHookBeforeSnapshotSync     func()
}

// Settings are the engine's effective settings: the pragmas each kind of
// connection reported when Open checked them, and the policy it runs.
// varlatchd reports them at start, and the G9a build's must equal the
// production build's (ADR-0059 varlatchd-core decision 7).
type Settings struct {
	// Pragmas are, per connection ("writer", "reader", "checkpointer"),
	// each pragma Open checks, as the connection reported it.
	Pragmas map[string]map[string]string `json:"pragmas"`
	// WALBound is the WAL size above which the checkpointer runs TRUNCATE.
	WALBound int64 `json:"walBoundBytes"`
	// JournalSizeLimit is PRAGMA journal_size_limit.
	JournalSizeLimit int64 `json:"journalSizeLimitBytes"`
	// MaxBatch is the most jobs in one write transaction; QueueSize how many
	// may wait for the writer.
	MaxBatch  int `json:"maxBatch"`
	QueueSize int `json:"queueSize"`
	// ReadConns is the size of the read-only pool.
	ReadConns int `json:"readConns"`
	// PassiveEveryMs is the period of PASSIVE checkpoints; the size
	// trigger is looked at on the same tick.
	PassiveEveryMs int64 `json:"passiveEveryMs"`
	// SnapshotStepPages and SnapshotPauseMs are a snapshot's default pacing.
	SnapshotStepPages int   `json:"snapshotStepPages"`
	SnapshotPauseMs   int64 `json:"snapshotPauseMs"`
}

// Settings returns the effective settings Open found.
func (db *DB) Settings() Settings { return db.settings }

// CrashPoint marks a named point of a multi-step flow for G7's kill tests
// (crashpoint.go, a build with the crashpoint tag: logged, and paused at
// when VARLATCH_CRASHPOINT_PAUSE names it). It does nothing in every other
// build.
func CrashPoint(db *DB, point string) { crashPoint(db, point) }

// Open opens (or creates) the database at opts.Path and starts its writer
// and checkpointer.
func Open(ctx context.Context, opts Options) (*DB, error) {
	opts.setDefaults()
	if opts.Path == "" {
		return nil, errors.New("storage: no path")
	}
	path, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, err
	}
	opts.Path = path
	if st, err := os.Stat(filepath.Dir(path)); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("storage: directory of %s: not a directory or missing", path)
	}

	// Temporary files: before SQLite is first used, and proven (temp.go).
	if _, err := PrepareTemp(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	if err := proveTemp(ctx, filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}

	db := &DB{
		opts:   opts,
		ws:     &writerState{deferFKs: opts.DeferForeignKeys, stmt: statementContext(opts.Interrupt)},
		jobs:   make(chan *job, opts.QueueSize),
		ops:    make(chan *op, 16),
		exited: make(chan struct{}),
		stop:   make(chan struct{}),
	}
	db.ws.db = db
	ok := false
	defer func() {
		if !ok {
			db.closeConns()
		}
	}()

	// The writer first: it switches the file to WAL mode. Its connections
	// are wrapped (driver.go).
	wc, err := newWriterConnector(db.dsn(true, false), db.ws)
	if err != nil {
		return nil, err
	}
	db.wdb = sql.OpenDB(wc)
	db.wdb.SetMaxOpenConns(1)
	db.wdb.SetConnMaxLifetime(0)
	db.wdb.SetConnMaxIdleTime(0)
	if err := db.openWriter(ctx); err != nil {
		return nil, err
	}

	// The readers keep their statements prepared (stmtcache.go).
	if db.rconn, err = newReaderConnector(db.dsn(false, true), readerStmtCacheSize); err != nil {
		return nil, err
	}
	db.rdb = sql.OpenDB(db.rconn)
	db.rdb.SetMaxOpenConns(opts.ReadConns)
	db.rdb.SetMaxIdleConns(opts.ReadConns)

	if db.cdb, err = sql.Open("sqlite", db.dsn(false, false)); err != nil {
		return nil, err
	}
	db.cdb.SetMaxOpenConns(1)
	if db.cconn, err = db.cdb.Conn(ctx); err != nil {
		return nil, err
	}

	db.settings = Settings{
		Pragmas:  map[string]map[string]string{},
		WALBound: opts.WALBound, JournalSizeLimit: opts.JournalSizeLimit,
		MaxBatch: opts.MaxBatch, QueueSize: opts.QueueSize, ReadConns: opts.ReadConns,
		PassiveEveryMs:    opts.PassiveEvery.Milliseconds(),
		SnapshotStepPages: defaultStepPages, SnapshotPauseMs: defaultStepPause.Milliseconds(),
	}
	for _, c := range []struct {
		name string
		q    queryer
	}{{"writer", db.wconn}, {"reader", db.rdb}, {"checkpointer", db.cconn}} {
		got, err := checkSettings(ctx, c.q, db.opts.JournalSizeLimit)
		if err != nil {
			return nil, fmt.Errorf("storage: %s connection: %w", c.name, err)
		}
		db.settings.Pragmas[c.name] = got
	}

	db.initCapture()
	// Complete startup catch-up on any resumed WAL before the checkpointer can
	// run a destructive size TRUNCATE checkpoint.
	if db.capture != nil && db.capture.Enabled() {
		_, _ = db.capture.CatchUp(db.wconn)
	}
	db.loops.Add(2)
	go db.writerLoop()
	go db.checkpointLoop()
	ok = true
	crashPoint(db, "open")
	return db, nil
}

// dsn builds a modernc.org/sqlite data source name. Every connection gets
// the same durability settings; the writer also sets WAL mode (a property
// of the file), and readers are query-only.
func (db *DB) dsn(writer, reader bool) string {
	p := []string{
		fmt.Sprintf("_pragma=busy_timeout(%d)", busyTimeout.Milliseconds()),
		"_pragma=foreign_keys(1)",
		"_pragma=synchronous(FULL)",
		"_pragma=wal_autocheckpoint(0)",
		fmt.Sprintf("_pragma=journal_size_limit(%d)", db.opts.JournalSizeLimit),
	}
	if writer {
		p = append([]string{"_pragma=journal_mode(WAL)"}, p...)
		if n := db.opts.WriterCacheKiB; n > 0 {
			p = append(p, fmt.Sprintf("_pragma=cache_size(-%d)", n))
		}
	}
	if reader {
		p = append(p, "_pragma=query_only(1)")
	}
	if db.opts.TempInMemory {
		p = append(p, "_pragma=temp_store(2)")
	}
	return fileURI(db.opts.Path, p...)
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// checkSettings verifies that a connection really runs with the settings
// ADR-0059 fixes, so a driver change cannot silently weaken them, and
// returns what it read.
func checkSettings(ctx context.Context, q queryer, journalLimit int64) (map[string]string, error) {
	want := []struct {
		pragma string
		value  string
	}{
		{"journal_mode", "wal"},
		{"synchronous", "2"}, // FULL
		{"foreign_keys", "1"},
		{"busy_timeout", fmt.Sprint(busyTimeout.Milliseconds())},
		{"wal_autocheckpoint", "0"},
		{"journal_size_limit", fmt.Sprint(journalLimit)},
	}
	out := map[string]string{}
	for _, w := range want {
		var got string
		if err := q.QueryRowContext(ctx, "PRAGMA "+w.pragma).Scan(&got); err != nil {
			return nil, fmt.Errorf("PRAGMA %s: %w", w.pragma, err)
		}
		if got != w.value {
			return nil, fmt.Errorf("PRAGMA %s is %s, want %s", w.pragma, got, w.value)
		}
		out[w.pragma] = got
	}
	return out, nil
}

// Reader is the pool of read-only connections. A statement that writes
// fails on it.
func (db *DB) Reader() *sql.DB { return db.rdb }

// Path is the database file.
func (db *DB) Path() string { return db.opts.Path }

// Close lets queued jobs finish, stops the writer and the checkpointer,
// truncates the WAL and closes every connection. Jobs and snapshots
// submitted afterwards fail with ErrClosed; a snapshot in progress stops at
// its next step.
func (db *DB) Close() error {
	db.mu.Lock()
	if db.closed {
		db.mu.Unlock()
		return nil
	}
	db.closed = true
	db.mu.Unlock()

	db.snapshots.Wait()
	close(db.stop)
	db.loops.Wait()
	if db.cconn != nil {
		db.ckptMu.Lock()
		_, _ = db.checkpointLocked(context.Background(), "TRUNCATE", TriggerClose)
		db.ckptMu.Unlock()
	}
	var capErr error
	if db.capture != nil {
		capErr = db.capture.Close()
	}
	return errors.Join(capErr, db.closeConns())
}

func (db *DB) isClosed() bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.closed
}

func (db *DB) closeConns() error {
	var errs []error
	if db.wconn != nil {
		errs = append(errs, db.wconn.Close())
	}
	if db.cconn != nil {
		errs = append(errs, db.cconn.Close())
	}
	for _, d := range []*sql.DB{db.wdb, db.rdb, db.cdb} {
		if d != nil {
			errs = append(errs, d.Close())
		}
	}
	return errors.Join(errs...)
}

// walSize is the WAL file's size, 0 if it does not exist.
func (db *DB) walSize() int64 {
	st, err := os.Stat(db.opts.Path + "-wal")
	if err != nil {
		return 0
	}
	return st.Size()
}
