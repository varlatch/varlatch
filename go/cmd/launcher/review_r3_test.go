// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

// --- G1: EINVAL and ENOTSUP from fsync must NEVER be treated as durable ---

func TestRound3UnsupportedDirectoryFsyncIsNotDurable(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EINVAL, syscall.ENOTSUP} {
		t.Run(errno.Error(), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, RecordFile), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}

			// Restrict only this thread via seccomp; when the goroutine exits,
			// Go retires the locked OS thread so other tests are unaffected.
			errCh := make(chan error, 1)
			go func() {
				runtime.LockOSThread()
				filters := []unix.SockFilter{
					{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS},
					{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_FSYNC},
					{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)},
					{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
				}
				program := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
				if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
					errCh <- err
					return
				}
				if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
					errCh <- err
					return
				}
				runtime.KeepAlive(filters)

				f, err := os.Open(dir)
				if err != nil {
					errCh <- err
					return
				}
				defer f.Close()
				if err := f.Sync(); !errors.Is(err, errno) {
					errCh <- errors.New("fault injection failed: raw directory fsync did not return expected errno")
					return
				}
				if err := syncRecordAndDir(dir, nil, nil); !errors.Is(err, errno) {
					errCh <- errors.New("syncRecordAndDir swallowed unsupported fsync error")
					return
				}
				if err := fsyncDir(dir); !errors.Is(err, errno) {
					errCh <- errors.New("fsyncDir swallowed unsupported fsync error")
					return
				}
				errCh <- nil
			}()
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRound3RuntimeStartCheckRefusesUnsupportedDirFsync(t *testing.T) {
	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
	fx.paths.LauncherVersion = "0.1.0"
	makeAdoptedRecord(t, fx)
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fx.paths.ProbeLandlock = func(sandboxPolicy) launcherchan.SandboxStatus {
		return launcherchan.SandboxStatus{Available: true, ABI: 3, Required: true}
	}
	fx.paths.CheckRuntimeVolume = func(string, string) launcherchan.RuntimeStatus {
		return launcherchan.RuntimeStatus{Mounted: true, Separate: true, Writable: true, Executable: true}
	}
	fx.paths.SyncRecordDir = func(string) error {
		return syscall.ENOTSUP
	}

	dec := evaluateStart(fx.paths, fx.paths.ConfPath, nil, newLogger(io.Discard))
	if dec.refusal == nil || dec.refusal.Code != "runtime-volume-invalid" {
		t.Fatalf("expected runtime-volume-invalid refusal when dir fsync returns ENOTSUP, got refusal=%+v", dec.refusal)
	}
}

// --- G2: Older helper that ignores copyPutBack still hard-links; launcher breaks links before starting from ---

type legacyLinkPutBackEngine struct {
	*realOpEngine
}

func (e *legacyLinkPutBackEngine) RunDataOp(ctx context.Context, installed *RecordedRelease, floor string, req dataOpRequest) (dataOpResult, error) {
	if req.Op == "put-back" {
		// Simulate an older installed `varlatch` helper that ignores CopyPutBack
		// and hard-links original/ into the live data directory.
		req.CopyPutBack = false
	}
	return e.realOpEngine.RunDataOp(ctx, installed, floor, req)
}

func TestRound3LegacyHelperIgnoringCopyPutBackStillProtectsOriginalAcrossSQLiteCheckpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real varlatch binary SQLite checkpoint test in -short mode")
	}
	vlBytes := buildRealVarlatchForTests(t)

	fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), vlBytes)
	fx.paths.LauncherVersion = "0.1.0"
	rec := makeAdoptedRecord(t, fx)
	staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), vlBytes)
	ver61, err := verifyStagedReleaseDir(fx.paths, staged, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ver61.Close()
	pub61, err := publishReleaseToRuntime(fx.paths, staged, ver61)
	if err != nil {
		t.Fatal(err)
	}

	// Build a real WAL-mode SQLite DB with uncommitted WAL frames in original/.
	origDir := filepath.Join(fx.paths.DataDir, "upgrades", "op-g2-legacy", "original")
	if err := os.MkdirAll(origDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcDB := filepath.Join(t.TempDir(), "varlatch.db")
	wdb, err := sql.Open("sqlite", srcDB)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA wal_autocheckpoint=0",
		"CREATE TABLE items (v TEXT)",
		"PRAGMA wal_checkpoint(TRUNCATE)",
		"INSERT INTO items VALUES ('from-legacy-wal')",
	} {
		if _, err := wdb.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(srcDB + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(origDir, "varlatch.db"+suffix), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = wdb.Close()
	if err := os.WriteFile(filepath.Join(fx.paths.DataDir, "varlatch.db"), []byte("target-v2-db"), 0o600); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	realEng := &realOpEngine{paths: fx.paths, confPath: fx.paths.ConfPath, dataDir: dh, log: newLogger(io.Discard)}
	legacyEng := &legacyLinkPutBackEngine{realOpEngine: realEng}

	origDBRel := filepath.Join("upgrades", "op-g2-legacy", "original", "varlatch.db")
	origWALRel := filepath.Join("upgrades", "op-g2-legacy", "original", "varlatch.db-wal")
	origDBHash, _, err := realEng.HashDataFile(origDBRel)
	if err != nil {
		t.Fatal(err)
	}
	origWALHash, _, err := realEng.HashDataFile(origWALRel)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	rec.Operation = &Operation{
		ID:              "op-g2-legacy",
		Kind:            OpKindUpgrade,
		RequestID:       "req-g2",
		RequestSHA256:   sha256Hex([]byte("req-g2")),
		From:            "0.60.0",
		To:              "0.61.0",
		ToRelease:       pub61,
		ToSchemaVersion: 18,
		Class:           OpClassBounded,
		EngineJournalID: "op-g2-legacy",
		Phase:           PhaseSwapped,
		StartedAt:       now,
		PhaseStartedAt:  now,
		SwapIntent:      true,
		DataSteps: []DataStepRecord{{
			Op:     "swap",
			Status: "intent",
			Inputs: map[string]string{
				origDBRel:  origDBHash,
				origWALRel: origWALHash,
			},
			StartedAt: now,
		}},
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.1.0", nil); err != nil {
		t.Fatal(err)
	}

	firstAttempt := true
	starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
		if firstAttempt {
			db, err := sql.Open("sqlite", filepath.Join(fx.paths.DataDir, "varlatch.db"))
			if err != nil {
				t.Errorf("opening live sqlite db: %v", err)
			} else {
				var v string
				if err := db.QueryRow("SELECT v FROM items").Scan(&v); err != nil || v != "from-legacy-wal" {
					t.Errorf("live sqlite value=%q err=%v", v, err)
				}
				if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
					t.Errorf("checkpoint live sqlite db: %v", err)
				}
				_ = db.Close()
			}
		}
		return newFakeChild(6001, rel.Version, 18), nil
	}}
	m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, legacyEng, &fakeSnapshotter{}, starter, nil, nil)
	m.beforeRecordWrite = func(r *Record) error {
		if firstAttempt && r.Operation == nil {
			return syscall.ENOSPC
		}
		return nil
	}

	_, _, err = m.RecoverAtStart(context.Background())
	if !errors.Is(err, errUndoBlocked) {
		t.Fatalf("expected first recovery to block on ENOSPC undo-complete write, got %v", err)
	}

	// Even though the helper ignored copyPutBack and hard-linked, the launcher
	// must have broken the hard links before starting `from`, so original/
	// hashes are unchanged after SQLite's checkpoint!
	afterDBHash, _, err := realEng.HashDataFile(origDBRel)
	if err != nil || afterDBHash != origDBHash {
		t.Fatalf("original/varlatch.db mutated through hard link from legacy helper! before=%s after=%s err=%v", origDBHash, afterDBHash, err)
	}
	afterWALHash, _, err := realEng.HashDataFile(origWALRel)
	if err != nil || afterWALHash != origWALHash {
		t.Fatalf("original/varlatch.db-wal mutated through hard link from legacy helper! before=%s after=%s err=%v", origWALHash, afterWALHash, err)
	}

	// Second recovery after freeing space MUST succeed!
	firstAttempt = false
	m.beforeRecordWrite = nil
	child, afterRec, err := m.RecoverAtStart(context.Background())
	if err != nil || child == nil || afterRec.Operation != nil || afterRec.Current.Version != "0.60.0" {
		t.Fatalf("second recovery after legacy-helper put-back failed: child=%v rec=%+v err=%v", child, afterRec, err)
	}
}

// --- G3: Any rename error is uncertain durability (rename may have taken effect) ---

func TestRound3AmbiguousRenameMustNotUndoACommit(t *testing.T) {
	t.Run("commit_rename_took_effect", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
		fx.paths.LauncherVersion = "0.1.0"
		makeAdoptedRecord(t, fx)
		staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

		eng := newFakeEngine()
		var startedTo []*fakeChild
		starter := &fakeStarter{startFn: func(rel *RecordedRelease, _ int64) (childHandle, error) {
			fc := newFakeChild(2000+len(startedTo), rel.Version, 18)
			if rel.Version == "0.61.0" {
				startedTo = append(startedTo, fc)
			}
			return fc, nil
		}}

		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, starter, nil, nil)
		m.durabilityRetryBackoff = time.Millisecond

		injected := false
		m.renameRecord = func(oldpath, newpath string) error {
			if !injected {
				if data, err := os.ReadFile(oldpath); err == nil && strings.Contains(string(data), `"phase": "committed"`) {
					injected = true
					if err := os.Rename(oldpath, newpath); err != nil {
						return err
					}
					// Simulate NFS / filesystem returning an error even though
					// the rename actually took effect on disk.
					return syscall.EIO
				}
			}
			return os.Rename(oldpath, newpath)
		}

		child, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
			OperationID: "g3-ambiguous-commit", RequestID: "req-g3-commit", RequestSHA256: sha256Hex([]byte("req-g3-commit")), ReleaseDir: staged,
		})
		if !injected {
			t.Fatal("test setup did not inject ambiguous commit rename")
		}
		if slices.Contains(eng.opNames(), "put-back") {
			t.Errorf("rolled back an already committed rename: ops=%v", eng.opNames())
		}
		if rec == nil || rec.Current.Version != "0.61.0" || rec.Operation != nil {
			t.Errorf("current regressed or failed to finish forward after an already committed rename: rec=%+v child=%v err=%v", rec, child, err)
		}
		if err != nil || child == nil {
			t.Errorf("expected finish-forward child on 0.61.0, got child=%v err=%v", child, err)
		}
		if len(startedTo) < 2 || !startedTo[0].stopped {
			t.Errorf("expected held target child to be stopped during uncertain durability resolution and restarted cleanly, startedTo=%d", len(startedTo))
		}
	})

	t.Run("commit_rename_did_not_take_effect", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.60.0", false, []byte("d-60"), []byte("c-60"))
		fx.paths.LauncherVersion = "0.1.0"
		makeAdoptedRecord(t, fx)
		staged := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 18, true, true, nil, []byte("d-61"), []byte("c-61"))

		eng := newFakeEngine()
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", nil, eng, &fakeSnapshotter{}, &fakeStarter{}, nil, nil)
		m.durabilityRetryBackoff = time.Millisecond

		injected := false
		m.renameRecord = func(oldpath, newpath string) error {
			if !injected {
				if data, err := os.ReadFile(oldpath); err == nil && strings.Contains(string(data), `"phase": "committed"`) {
					injected = true
					// Rename did NOT take effect and returned EIO.
					return syscall.EIO
				}
			}
			return os.Rename(oldpath, newpath)
		}

		child, rec, err := m.RunUpgrade(context.Background(), newFakeChild(100, "0.60.0", 18), StartUpgradeRequest{
			OperationID: "g3-not-applied", RequestID: "req-g3-not-applied", RequestSHA256: sha256Hex([]byte("req-g3-not-applied")), ReleaseDir: staged,
		})
		if !injected {
			t.Fatal("test setup did not inject failed commit rename")
		}
		if !slices.Contains(eng.opNames(), "put-back") {
			t.Errorf("expected undo put-back when disk record remained uncommitted, ops=%v", eng.opNames())
		}
		if rec == nil || rec.Current.Version != "0.60.0" || rec.Operation != nil {
			t.Errorf("expected clean undo back to 0.60.0, got rec=%+v child=%v err=%v", rec, child, err)
		}
		if child == nil {
			t.Errorf("expected running child on 0.60.0 after undo, got nil (err=%v)", err)
		}
	})
}
