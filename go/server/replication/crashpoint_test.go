// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build crashpoint && !windows

package replication_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

// diskShipper persists recorded VLTREP01 objects into a throwaway directory so
// objects shipped before SIGKILL survive subprocess death and can be rebuilt
// together with post-restart objects via replica.Rebuilder.
type diskShipper struct {
	dir string
	mu  sync.Mutex
	put map[string][]byte
}

func newDiskShipper(dir string) *diskShipper {
	_ = os.MkdirAll(dir, 0o700)
	return &diskShipper{dir: dir, put: make(map[string][]byte)}
}

func (d *diskShipper) Issue(_ context.Context, req replication.IssueRequest) (replication.IssueResponse, error) {
	name := replication.SpoolObjectName(req.ChainID, req.Seq)
	if _, err := os.Stat(filepath.Join(d.dir, name)); err == nil {
		return replication.IssueResponse{Code: replication.CodeOK, Outcome: replication.OutcomeAlreadyRecorded, VersionID: "v-" + name}, nil
	}
	return replication.IssueResponse{Code: replication.CodeOK, Outcome: replication.OutcomePut, UploadToken: name}, nil
}

func (d *diskShipper) Upload(_ context.Context, uploadToken string, body io.ReadSeeker, _ int64, _ [16]byte) (replication.UploadResponse, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return replication.UploadResponse{}, err
	}
	d.mu.Lock()
	d.put[uploadToken] = raw
	d.mu.Unlock()
	return replication.UploadResponse{VersionID: "v-" + uploadToken}, nil
}

func (d *diskShipper) Record(_ context.Context, req replication.RecordRequest) (replication.RecordResponse, error) {
	name := replication.SpoolObjectName(req.ChainID, req.Seq)
	dst := filepath.Join(d.dir, name)
	if _, err := os.Stat(dst); err == nil {
		return replication.RecordResponse{Code: replication.CodeOK, Outcome: replication.RecordAlreadyRecorded}, nil
	}
	d.mu.Lock()
	raw := d.put[name]
	delete(d.put, name)
	d.mu.Unlock()
	if raw == nil {
		return replication.RecordResponse{}, fmt.Errorf("diskShipper: missing Upload payload for %s", name)
	}
	tmp := filepath.Join(d.dir, ".tmp-"+name)
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return replication.RecordResponse{}, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return replication.RecordResponse{}, err
	}
	return replication.RecordResponse{Code: replication.CodeOK, Outcome: replication.RecordRecorded}, nil
}

type diskChainSource struct {
	dir string
	cid replica.ChainID
}

func (s *diskChainSource) Base() (io.ReadCloser, int64, error) {
	f, err := os.Open(filepath.Join(s.dir, replication.SpoolObjectName(s.cid, 0)))
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func (s *diskChainSource) Segment(seq uint64) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, replication.SpoolObjectName(s.cid, seq)))
}

func (s *diskChainSource) MaxAvailableSeq() uint64 {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	prefix := s.cid.String() + "-"
	var maxSeq uint64
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".vltrep") {
			continue
		}
		num := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".vltrep")
		if seq, err := strconv.ParseUint(num, 10, 64); err == nil && seq > maxSeq {
			maxSeq = seq
		}
	}
	return maxSeq
}

func loadCrashChildBEK(t *testing.T, path string) backup.BEK {
	t.Helper()
	bek, err := replication.LoadBEKFile(path)
	if err != nil {
		t.Fatalf("LoadBEKFile: %v", err)
	}
	return bek
}

// TestReplicaCrashChildHelper runs inside the killed child subprocess when
// REPLICA_CRASH_CHILD=1 is set.
func TestReplicaCrashChildHelper(t *testing.T) {
	if os.Getenv("REPLICA_CRASH_CHILD") != "1" {
		return
	}
	ctx := context.Background()
	root := os.Getenv("REPLICA_CRASH_DIR")
	scenario := os.Getenv("REPLICA_CRASH_SCENARIO")
	armFile := os.Getenv("VARLATCH_CRASHPOINT_ARM")
	cfgDir := filepath.Join(root, "cfg")
	dataDir := filepath.Join(root, "data")
	cloudDir := filepath.Join(root, "cloud")
	bekPath := filepath.Join(root, "bek.key")
	k1Hex, err := os.ReadFile(filepath.Join(root, "rootkek.hex"))
	if err != nil {
		t.Fatalf("read rootkek.hex: %v", err)
	}
	k1, err := hex.DecodeString(strings.TrimSpace(string(k1Hex)))
	if err != nil {
		t.Fatalf("decode rootkek: %v", err)
	}

	col := replication.NewPageCollector(replication.CollectorOptions{})
	db, err := storage.Open(ctx, storage.Options{
		Path:         filepath.Join(dataDir, "varlatch.db"),
		WALBound:     8 << 20,
		PassiveEvery: time.Hour,
		Capture: &storage.CaptureOptions{
			Enabled:     true,
			Consumer:    col,
			Resume:      replication.LoadResumeCursor(dataDir),
			OnResultGen: col.HandleResult,
		},
	})
	if err != nil {
		t.Fatalf("child storage.Open: %v", err)
	}
	defer db.Close()

	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	bek := loadCrashChildBEK(t, bekPath)
	shipper := newDiskShipper(cloudDir)
	snapOpts := storage.Unpaced
	if scenario == replication.CrashBaseMidSnapshot {
		snapOpts = storage.SnapshotOptions{StepPages: 1, Pause: time.Microsecond}
	}
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK:        func() (backup.BEK, error) { return bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: shipper, Now: clk.Now,
		SnapshotOptions: snapOpts,
	})
	if err != nil {
		t.Fatalf("child NewService: %v", err)
	}
	if _, err := svc.StartupRecover(ctx); err != nil {
		t.Fatalf("child StartupRecover: %v", err)
	}
	// Step 0: build initial base (seq 0) and ship it.
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("child base Step: %v", err)
	}
	// Commit 2 rows and seal tick 1 so leaves.bin + leaves.journal + state.LastSeq==1 are durable.
	insertTestOrg(t, db, k1, 1, "org_seed_1", "org-seed-1")
	insertTestOrg(t, db, k1, 1, "org_seed_2", "org-seed-2")
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("child tick1 Step: %v", err)
	}

	// Signal parent that baseline (base + tick 1) is durable and ready to arm.
	fmt.Println("ready")

	// Wait until parent creates arm file.
	for {
		if _, err := os.Stat(armFile); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Run concurrent writers under load while driving the target crash scenario.
	var seq atomic.Int64
	stopWriters := make(chan struct{})
	defer close(stopWriters)
	for w := range 2 {
		go func(worker int) {
			for {
				select {
				case <-stopWriters:
					return
				default:
				}
				n := seq.Add(1)
				id := fmt.Sprintf("org_load_%d_%d", worker, n)
				insertTestOrg(t, db, k1, 1, id, id)
				time.Sleep(5 * time.Millisecond)
			}
		}(w)
	}

	switch scenario {
	case "committed":
		// Concurrent writers will pause immediately at storage's "committed" mark.
		select {}
	case replication.CrashBaseMidSnapshot, replication.CrashBaseMidSeal, replication.CrashBaseBeforeState:
		// Ensure at least one new commit is open, then advance clock past 24h to trigger a scheduled base.
		for seq.Load() < 1 {
			time.Sleep(2 * time.Millisecond)
		}
		clk.Advance(25 * time.Hour)
		_ = svc.Step(ctx)
		select {}
	default:
		// Sealer, journal, and between-ticks marks: drive ticks while writers run.
		for {
			for seq.Load() < 1 {
				time.Sleep(2 * time.Millisecond)
			}
			clk.Advance(time.Minute)
			_ = svc.Step(ctx)
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func countStaleTemps(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".vltrep-") {
			n++
		}
	}
	return n
}

func hasTempWithPrefix(t *testing.T, dir, prefix string) bool {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), prefix) {
			return true
		}
	}
	return false
}

func listSpoolObjects(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".vltrep") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestReplicaCrashPoints(t *testing.T) {
	if os.Getenv("REPLICA_CRASH_CHILD") == "1" {
		return
	}

	scenarios := []struct {
		mark               string
		expectTempBefore   string // "spool", "work", "both", or ""
		expectOrphan       bool
		expectRecoverPrune bool
		expectJournalTrim  bool
		expectRebase       bool
		checkJournalRoot   bool
	}{
		{mark: "committed"},
		{mark: replication.CrashSealMid, expectTempBefore: "spool"},
		{mark: replication.CrashSealBeforeJournal, expectOrphan: true, expectRecoverPrune: true},
		{mark: replication.CrashSealBeforeState, expectOrphan: true, expectJournalTrim: true, checkJournalRoot: true},
		{mark: replication.CrashBaseMidSnapshot, expectTempBefore: "work"},
		{mark: replication.CrashBaseMidSeal, expectTempBefore: "both"},
		{mark: replication.CrashBaseBeforeState, expectTempBefore: "work", expectOrphan: true, expectRebase: true},
		{mark: replication.CrashBetweenTicks, checkJournalRoot: true},
		{mark: replication.CrashJournalMidWrite, expectOrphan: true, expectRecoverPrune: true, expectJournalTrim: true, checkJournalRoot: true},
	}

	for _, sc := range scenarios {
		t.Run(sc.mark, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			cfgDir := filepath.Join(root, "cfg")
			dataDir := filepath.Join(root, "data")
			cloudDir := filepath.Join(root, "cloud")
			for _, d := range []string{cfgDir, dataDir, cloudDir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}

			// Prepare DB with full schema + installation + Root KEK v1, then close cleanly before launching child.
			bekRaw := bytes.Repeat([]byte{0x77}, 32)
			bekPath := filepath.Join(root, "bek.key")
			if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bekRaw)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			dbInit, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), nil, false)
			if err := dbInit.Close(); err != nil {
				t.Fatalf("close init db: %v", err)
			}
			if err := os.WriteFile(filepath.Join(root, "rootkek.hex"), []byte(hex.EncodeToString(k1)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
				t.Fatal(err)
			}

			// Launch child process with -tags crashpoint pause on sc.mark.
			cpLog := filepath.Join(root, "cp.log")
			cpArm := filepath.Join(root, "cp.arm")
			cmd := exec.Command(os.Args[0], "-test.run=^TestReplicaCrashChildHelper$")
			cmd.Env = append(os.Environ(),
				"REPLICA_CRASH_CHILD=1",
				"REPLICA_CRASH_DIR="+root,
				"REPLICA_CRASH_SCENARIO="+sc.mark,
				"VARLATCH_CRASHPOINT_LOG="+cpLog,
				"VARLATCH_CRASHPOINT_ARM="+cpArm,
				"VARLATCH_CRASHPOINT_PAUSE="+sc.mark,
			)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("start child: %v", err)
			}
			t.Cleanup(func() {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				_ = cmd.Wait()
			})

			readyCh := make(chan struct{}, 1)
			go func() {
				scanner := bufio.NewScanner(stdout)
				for scanner.Scan() {
					if strings.TrimSpace(scanner.Text()) == "ready" {
						select {
						case readyCh <- struct{}{}:
						default:
						}
					}
				}
			}()
			select {
			case <-readyCh:
			case <-time.After(30 * time.Second):
				t.Fatalf("child never became ready for %s: %s", sc.mark, stderr.String())
			}

			// Arm crashpoint and wait for child to reach "paused <mark>".
			if err := os.WriteFile(cpArm, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			wantLine := "paused " + sc.mark
			deadline := time.Now().Add(30 * time.Second)
			paused := false
			for time.Now().Before(deadline) {
				b, _ := os.ReadFile(cpLog)
				for _, line := range strings.Split(string(b), "\n") {
					if line == wantLine {
						paused = true
						break
					}
				}
				if paused {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !paused {
				t.Fatalf("child never paused at %s (log=%q stderr=%q)", sc.mark, func() string { b, _ := os.ReadFile(cpLog); return string(b) }(), stderr.String())
			}

			// Kill child with SIGKILL and wait for exit.
			if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
				t.Fatalf("SIGKILL: %v", err)
			}
			_ = cmd.Wait()

			store := replication.NewLeafStore(dataDir)
			// Pre-restart checks prove the kill landed on the expected dirty state.
			if (sc.expectTempBefore == "spool" || sc.expectTempBefore == "both") && !hasTempWithPrefix(t, store.SpoolDir(), ".vltrep-partial-") {
				t.Fatalf("expected stale .vltrep-partial-* temp in spool at kill for %s", sc.mark)
			}
			if sc.mark == replication.CrashBaseMidSeal && !hasTempWithPrefix(t, store.SpoolDir(), ".vltrep-zstd-") {
				t.Fatalf("expected .vltrep-zstd-* scratch temp in spool at mid-seal kill for %s", sc.mark)
			}
			if (sc.expectTempBefore == "work" || sc.expectTempBefore == "both") && !hasTempWithPrefix(t, store.WorkDir(), ".vltrep-partial-base-") {
				t.Fatalf("expected stale .vltrep-partial-base-* temp in work at kill for %s", sc.mark)
			}
			preState, err := store.LoadState()
			if err != nil {
				t.Fatalf("pre-restart LoadState: %v", err)
			}
			if sc.expectOrphan {
				foundOrphan := false
				for _, name := range listSpoolObjects(t, store.SpoolDir()) {
					if !strings.HasPrefix(name, preState.ChainID.String()+"-") {
						foundOrphan = true
						break
					}
					num := strings.TrimSuffix(strings.TrimPrefix(name, preState.ChainID.String()+"-"), ".vltrep")
					if seq, err := strconv.ParseUint(num, 10, 64); err == nil && seq > preState.LastSeq {
						foundOrphan = true
						break
					}
				}
				if !foundOrphan {
					t.Fatalf("expected unauthorized spool object before restart for %s (state=%s@%d spool=%v)", sc.mark, preState.ChainID, preState.LastSeq, listSpoolObjects(t, store.SpoolDir()))
				}
			}

			// Restart: open DB with saved cursor + fresh collector + Service, run StartupRecover.
			col2 := replication.NewPageCollector(replication.CollectorOptions{})
			db2, err := storage.Open(ctx, storage.Options{
				Path:         filepath.Join(dataDir, "varlatch.db"),
				WALBound:     8 << 20,
				PassiveEvery: time.Hour,
				Capture: &storage.CaptureOptions{
					Enabled:     true,
					Consumer:    col2,
					Resume:      replication.LoadResumeCursor(dataDir),
					OnResultGen: col2.HandleResult,
				},
			})
			if err != nil {
				t.Fatalf("restart storage.Open: %v", err)
			}
			defer db2.Close()

			clk2 := &fakeClock{t: time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)}
			bek := loadCrashChildBEK(t, bekPath)
			shipper2 := newDiskShipper(cloudDir)
			svc2, err := replication.NewService(replication.ServiceOptions{
				ConfigDir: cfgDir, DataDir: dataDir, DB: db2, Collector: col2,
				BEK:        func() (backup.BEK, error) { return bek, nil },
				ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
				Release:    testRelease, Shipper: shipper2, Now: clk2.Now,
				SnapshotOptions: storage.Unpaced,
			})
			if err != nil {
				t.Fatalf("restart NewService: %v", err)
			}
			rec, err := svc2.StartupRecover(ctx)
			if err != nil {
				t.Fatalf("restart StartupRecover(%s): %v", sc.mark, err)
			}

			// 1. Stale .vltrep-* temps removed.
			if n := countStaleTemps(t, store.SpoolDir()); n != 0 {
				t.Fatalf("stale .vltrep-* temps left in spool after restart: %d", n)
			}
			if n := countStaleTemps(t, store.WorkDir()); n != 0 {
				t.Fatalf("stale .vltrep-* temps left in work after restart: %d", n)
			}

			// 2. Spool and journal trimmed to state.LastSeq (kills trim-to-LastSeq mutant).
			postState, err := store.LoadState()
			if err != nil {
				t.Fatalf("post-recovery LoadState: %v", err)
			}
			for _, name := range listSpoolObjects(t, store.SpoolDir()) {
				if !strings.HasPrefix(name, postState.ChainID.String()+"-") {
					t.Fatalf("unauthorized non-active spool object left after recovery: %s (active=%s)", name, postState.ChainID)
				}
				num := strings.TrimSuffix(strings.TrimPrefix(name, postState.ChainID.String()+"-"), ".vltrep")
				if seq, err := strconv.ParseUint(num, 10, 64); err != nil || seq > postState.LastSeq {
					t.Fatalf("spool object %s exceeds state.LastSeq=%d after recovery", name, postState.LastSeq)
				}
			}
			if sc.expectRecoverPrune && rec.OrphansRemoved == 0 {
				t.Fatalf("expected OrphansRemoved >= 1 for %s, got 0", sc.mark)
			}
			if sc.expectJournalTrim && !rec.JournalTruncated {
				t.Fatalf("expected JournalTruncated == true for %s", sc.mark)
			}

			// 3. Journal replay exact Tree.Root() equality (Row 7).
			if sc.checkJournalRoot {
				cid, tree, err := store.LoadLeaves(replica.MaxTreePages)
				if err != nil || cid != postState.ChainID {
					t.Fatalf("LoadLeaves after %s: cid=%s want=%s err=%v", sc.mark, cid, postState.ChainID, err)
				}
				replayedSeq, trunc, err := store.ReplayJournal(tree, postState.LastSeq)
				if err != nil || trunc || replayedSeq != postState.LastSeq {
					t.Fatalf("ReplayJournal after %s: seq=%d want=%d trunc=%v err=%v", sc.mark, replayedSeq, postState.LastSeq, trunc, err)
				}
				if tree.Root() != postState.LastStateDigest {
					t.Fatalf("replayed Tree.Root() != state.LastStateDigest after %s", sc.mark)
				}
			}

			// 4. Startup catch-up + live digest match OR clean rebase with named reason.
			switch {
			case sc.expectRebase:
				if rec.Action != replication.ActionNeedBase || rec.Reason == "" {
					t.Fatalf("expected clean rebase with named reason for %s, got %+v", sc.mark, rec)
				}
			case sc.mark == "committed":
				if rec.Action != replication.ActionContinue || !rec.VerifiedDigest || rec.CaughtUp.Commits == 0 {
					t.Fatalf("committed kill: want ActionContinue+VerifiedDigest+CaughtUp>0, got action=%v verified=%v caughtUp=%d reason=%q",
						rec.Action, rec.VerifiedDigest, rec.CaughtUp.Commits, rec.Reason)
				}
			default:
				if rec.Action == replication.ActionContinue {
					if !rec.VerifiedDigest {
						t.Fatalf("ActionContinue without VerifiedDigest for %s", sc.mark)
					}
				} else if rec.Reason == "" {
					t.Fatalf("ActionNeedBase without named reason for %s", sc.mark)
				}
			}

			// 5. Finish sealing caught-up tick or clean rebase, ship to diskShipper, and rebuild byte-identically.
			if err := svc2.Step(ctx); err != nil {
				t.Fatalf("post-recovery Step(%s): %v", sc.mark, err)
			}
			stFinal := svc2.Status()
			finalCID, err := replica.ParseChainID(stFinal.ChainID)
			if err != nil || finalCID.IsZero() {
				t.Fatalf("invalid surviving chainID %q (err=%v)", stFinal.ChainID, err)
			}
			src := &diskChainSource{dir: cloudDir, cid: finalCID}
			rebuiltPath, _ := rebuildAndCheck(t, src, bek, nil, nil)
			assertRebuiltMatchesLive(t, db2, rebuiltPath)

			// Verify PRAGMA integrity_check on the live DB too.
			var liveCheck string
			if err := db2.Reader().QueryRow("PRAGMA integrity_check").Scan(&liveCheck); err != nil || liveCheck != "ok" {
				t.Fatalf("live PRAGMA integrity_check = %q (err=%v)", liveCheck, err)
			}
		})
	}
}
