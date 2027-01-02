// SPDX-License-Identifier: AGPL-3.0-or-later

package replication_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

// restartRig runs one installation through stops and starts. Its clock stands
// still, so no scheduled base can fall due: every base it sees was forced.
type restartRig struct {
	t       *testing.T
	cfgDir  string
	dataDir string
	rootKEK []byte
	bek     backup.BEK
	shipper *replication.FakeShipper
	db      *storage.DB
	col     *replication.PageCollector
	svc     *replication.Service
	chain   replica.ChainID
}

func newRestartRig(t *testing.T) *restartRig {
	t.Helper()
	r := &restartRig{t: t, cfgDir: t.TempDir(), dataDir: t.TempDir(), bek: mustTestBEK(t), shipper: replication.NewFakeShipper()}
	if err := replication.SaveConfig(r.cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	init, _, kek := openFullMigratedTestDB(t, r.dbPath(), nil, false)
	if err := init.Close(); err != nil {
		t.Fatal(err)
	}
	r.rootKEK = kek
	r.start()
	r.step()
	r.write("seed")
	r.step()
	r.chain = r.current()
	r.assertBases(1)
	r.assertRestoresLive()
	return r
}

func (r *restartRig) dbPath() string { return filepath.Join(r.dataDir, "varlatch.db") }

// start opens the database and recovers replication as varlatchd does.
func (r *restartRig) start() replication.StartupResult {
	r.t.Helper()
	r.col = replication.NewPageCollector(replication.CollectorOptions{})
	db, err := storage.Open(r.t.Context(), storage.Options{
		Path: r.dbPath(), WALBound: 8 << 20, PassiveEvery: time.Hour,
		Capture: &storage.CaptureOptions{
			Enabled: true, Consumer: r.col, Resume: replication.LoadResumeCursor(r.dataDir), OnResultGen: r.col.HandleResult,
		},
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = db.Close() })
	r.db = db
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	r.svc, err = replication.NewService(replication.ServiceOptions{
		ConfigDir: r.cfgDir, DataDir: r.dataDir, DB: db, Collector: r.col, Now: clk.Now,
		BEK:        func() (backup.BEK, error) { return r.bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: r.shipper, SnapshotOptions: storage.Unpaced,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	res, err := r.svc.StartupRecover(r.t.Context())
	if err != nil {
		r.t.Fatal(err)
	}
	return res
}

// startContinues starts and requires the digest to have proved the chain.
func (r *restartRig) startContinues() {
	r.t.Helper()
	if res := r.start(); res.Action != replication.ActionContinue || !res.VerifiedDigest {
		r.t.Fatalf("start = action %d, reason %q, digest %t; want the chain continued by its digest", res.Action, res.Reason, res.VerifiedDigest)
	}
}

// startBreaks starts and requires the chain to have been given up.
func (r *restartRig) startBreaks(reason string) {
	r.t.Helper()
	if res := r.start(); res.Action != replication.ActionNeedBase || !strings.Contains(res.Reason, reason) {
		r.t.Fatalf("start = action %d, reason %q; want a new base for %q", res.Action, res.Reason, reason)
	}
}

// stop is varlatchd's clean stop. SQLite's last close removes the WAL.
func (r *restartRig) stop() {
	r.t.Helper()
	if err := r.svc.SealForStop(r.t.Context()); err != nil {
		r.t.Fatal(err)
	}
	r.close()
}

func (r *restartRig) close() {
	r.t.Helper()
	if err := r.db.Close(); err != nil {
		r.t.Fatal(err)
	}
	if fi, err := os.Stat(r.dbPath() + "-wal"); err == nil && fi.Size() > 0 {
		r.t.Fatalf("a clean close left a WAL of %d bytes", fi.Size())
	}
}

// kill leaves the data directory as a SIGKILL at this moment would: the files
// are taken while the process has them open, and nothing it does later counts.
func (r *restartRig) kill() {
	r.t.Helper()
	dst := r.t.TempDir()
	err := filepath.WalkDir(r.dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(r.dataDir, p)
		if err != nil || strings.HasSuffix(p, "-shm") {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, raw, 0o600)
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.db.Close(); err != nil {
		r.t.Fatal(err)
	}
	r.dataDir = dst
}

func (r *restartRig) write(slug string) {
	r.t.Helper()
	insertTestOrg(r.t, r.db, r.rootKEK, 1, "org_"+slug, slug)
}

func (r *restartRig) step() {
	r.t.Helper()
	if err := r.svc.Step(r.t.Context()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *restartRig) backup() {
	r.t.Helper()
	if _, err := r.db.Snapshot(r.t.Context(), filepath.Join(r.t.TempDir(), "backup.db"), storage.Unpaced); err != nil {
		r.t.Fatal(err)
	}
}

func (r *restartRig) current() replica.ChainID {
	r.t.Helper()
	cid, err := replica.ParseChainID(r.svc.Status().ChainID)
	if err != nil {
		r.t.Fatal(err)
	}
	return cid
}

func (r *restartRig) assertBases(want int) {
	r.t.Helper()
	if got := len(r.shipper.RecordedChains()); got != want {
		r.t.Fatalf("uploaded %d bases, want %d (%+v)", got, want, r.svc.Status())
	}
}

// assertRestoresLive rebuilds the current chain from what was uploaded.
func (r *restartRig) assertRestoresLive() uint64 {
	r.t.Helper()
	src, ok := r.shipper.ObjectSource(r.current())
	if !ok {
		r.t.Fatal("the current chain was not uploaded")
	}
	path, res := rebuildAndCheck(r.t, src, r.bek, nil, nil)
	assertRebuiltMatchesLive(r.t, r.db, path)
	return res.Tip.LastSeq
}

// assertSameChain makes one write and requires it to ship as the next segment.
func (r *restartRig) assertSameChain(slug string) {
	r.t.Helper()
	before := r.svc.Status().LastSeq
	r.write(slug)
	r.step()
	if st := r.svc.Status(); r.current() != r.chain || st.Broken || st.LastSeq != before+1 {
		r.t.Fatalf("after one write: chain %s seq %d broken %t (%s); want %s seq %d", st.ChainID, st.LastSeq, st.Broken, st.ReasonText, r.chain, before+1)
	}
	r.assertBases(1)
	if seq := r.assertRestoresLive(); seq != before+1 {
		r.t.Fatalf("restored to seq %d, want %d", seq, before+1)
	}
}

// assertNewBase requires the next writes to ship on one new chain that
// restores to the live database.
func (r *restartRig) assertNewBase() {
	r.t.Helper()
	r.write("after-break")
	r.step()
	r.step()
	if r.current() == r.chain {
		r.t.Fatalf("the chain went on: %+v", r.svc.Status())
	}
	r.assertBases(2)
	r.assertRestoresLive()
}

func TestCleanRestartKeepsTheChain(t *testing.T) {
	for name, between := range map[string]func(r *restartRig){
		"write after an idle tick": func(r *restartRig) { r.stop(); r.startContinues(); r.step() },
		"write before any tick":    func(r *restartRig) { r.stop(); r.startContinues() },
		"two restarts, no write":   func(r *restartRig) { r.stop(); r.startContinues(); r.stop(); r.startContinues() },
		"two restarts, a write each": func(r *restartRig) {
			r.stop()
			r.startContinues()
			r.step()
			r.assertSameChain("first")
			r.stop()
			r.startContinues()
		},
		"a write just before each stop": func(r *restartRig) {
			r.write("late-1")
			r.stop()
			r.startContinues()
			r.write("late-2")
			r.stop()
			r.startContinues()
			r.step()
		},
		"a backup before the stop":    func(r *restartRig) { r.write("w"); r.backup(); r.stop(); r.startContinues() },
		"a backup after the start":    func(r *restartRig) { r.stop(); r.startContinues(); r.backup() },
		"two backups after the start": func(r *restartRig) { r.stop(); r.startContinues(); r.backup(); r.backup(); r.step() },
		"read by another process": func(r *restartRig) {
			r.stop()
			rawSQLiteExec(r.t, r.dbPath(), "SELECT count(*) FROM organizations")
			r.startContinues()
		},
		"killed before the first write": func(r *restartRig) { r.stop(); r.startContinues(); r.kill(); r.startContinues() },
		"killed after the first tick with a write": func(r *restartRig) {
			r.stop()
			r.startContinues()
			r.assertSameChain("sealed")
			r.write("unsealed")
			r.kill()
			r.startContinues()
			r.step()
		},
		"killed instead of stopped": func(r *restartRig) { r.write("unsealed"); r.kill(); r.startContinues(); r.step() },
		"killed in the stop, after its tick": func(r *restartRig) {
			r.write("sealed")
			if err := r.svc.SealForStop(r.t.Context()); err != nil {
				r.t.Fatal(err)
			}
			r.kill()
			r.startContinues()
		},
		"killed in the stop, after its checkpoint": func(r *restartRig) {
			r.write("sealed")
			if err := r.svc.SealForStop(r.t.Context()); err != nil {
				r.t.Fatal(err)
			}
			r.backup() // the same TRUNCATE the close runs
			r.kill()
			r.startContinues()
		},
		"a spool the cloud did not take": func(r *restartRig) {
			r.shipper.SetOffline(errors.New("no network"))
			r.write("spooled")
			_ = r.svc.Step(r.t.Context())
			r.write("pending")
			r.stop()
			r.startContinues()
			if n := r.svc.Status().SpoolObjects; n < 2 {
				r.t.Fatalf("%d objects in the spool, want the tick and the stop's own", n)
			}
			r.shipper.SetOffline(nil)
			r.step()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRestartRig(t)
			between(r)
			r.assertSameChain("after-restart")
		})
	}
}

func TestRestartStillBreaksTheChain(t *testing.T) {
	foreign := func(r *restartRig, more ...string) {
		rawSQLiteExec(r.t, r.dbPath(), append([]string{"UPDATE organizations SET name = 'changed elsewhere'"}, more...)...)
	}
	lose := func(r *restartRig) {
		r.db.SetCaptureEnabled(false)
		r.write("lost")
	}
	for name, between := range map[string]func(r *restartRig){
		"changed by another process while stopped": func(r *restartRig) {
			r.stop()
			foreign(r)
			r.startBreaks("startup")
		},
		"changed and checkpointed by another process while stopped": func(r *restartRig) {
			r.stop()
			foreign(r, "PRAGMA wal_checkpoint(TRUNCATE)")
			r.startBreaks("startup digest mismatch")
		},
		"changed before a second stop": func(r *restartRig) {
			r.stop()
			r.startContinues()
			r.step()
			r.stop()
			foreign(r)
			r.startBreaks("startup")
		},
		// The WAL a kill leaves here could be another process's.
		"killed before the first write is sealed": func(r *restartRig) {
			r.stop()
			r.startContinues()
			r.step()
			r.write("unsealed")
			r.kill()
			r.startBreaks("startup catch-up anomaly")
		},
		"changed by another process after the start": func(r *restartRig) {
			r.stop()
			r.startContinues()
			foreign(r)
		},
		"changed and checkpointed by another process after the start": func(r *restartRig) {
			r.stop()
			r.startContinues()
			foreign(r, "PRAGMA wal_checkpoint(TRUNCATE)")
		},
		"a write lost after the last capture": func(r *restartRig) {
			if err := r.svc.SealForStop(r.t.Context()); err != nil {
				r.t.Fatal(err)
			}
			lose(r)
			r.close()
			r.startBreaks("startup digest mismatch")
		},
		"a write lost, then a kill": func(r *restartRig) {
			r.stop()
			r.startContinues()
			lose(r)
			r.backup() // its TRUNCATE empties the WAL
			r.kill()
			r.startBreaks("startup digest mismatch")
		},
		"a tick that could not be sealed at the stop": func(r *restartRig) {
			r.write("unsealed")
			r.close()
			r.startBreaks("startup digest mismatch")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRestartRig(t)
			between(r)
			r.assertNewBase()
		})
	}
}

// A stop seals only what is waiting, and never on a chain that is not whole.
func TestSealForStop(t *testing.T) {
	r := newRestartRig(t)
	seq := r.svc.Status().LastSeq
	if err := r.svc.SealForStop(t.Context()); err != nil || r.svc.Status().LastSeq != seq {
		t.Fatalf("an idle stop sealed a tick: %+v, %v", r.svc.Status(), err)
	}
	r.write("one")
	if err := r.svc.SealForStop(t.Context()); err != nil || r.svc.Status().LastSeq != seq+1 {
		t.Fatalf("a stop did not seal the pending write: %+v, %v", r.svc.Status(), err)
	}
	if err := r.svc.SetCapture(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	r.write("two")
	if err := r.svc.SealForStop(t.Context()); err != nil || r.svc.Status().LastSeq != seq+1 {
		t.Fatalf("a stop sealed with capture off: %+v, %v", r.svc.Status(), err)
	}
}

// Run seals on its way out, before it drops the chain's key.
func TestRunSealsWhenItStops(t *testing.T) {
	r := newRestartRig(t)
	r.write("pending")
	seq := r.svc.Status().LastSeq
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.svc.Run(ctx)
	if got := r.svc.Status().LastSeq; got != seq+1 {
		t.Fatalf("LastSeq = %d after Run ended, want %d", got, seq+1)
	}
	r.close()
	r.startContinues()
	r.step()
	r.assertSameChain("after-restart")
}
