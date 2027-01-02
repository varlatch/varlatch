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
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

type recordingDiskShipper struct {
	inner    *diskShipper
	mu       sync.Mutex
	offline  bool
	issued   map[string]int
	replaces map[replica.ChainID]*replica.ChainID
}

func newRecordingDiskShipper(dir string) *recordingDiskShipper {
	return &recordingDiskShipper{
		inner:    newDiskShipper(dir),
		issued:   make(map[string]int),
		replaces: make(map[replica.ChainID]*replica.ChainID),
	}
}

func (s *recordingDiskShipper) Issue(ctx context.Context, req replication.IssueRequest) (replication.IssueResponse, error) {
	s.mu.Lock()
	off := s.offline
	s.mu.Unlock()
	if off {
		return replication.IssueResponse{}, errors.New("shipper offline")
	}
	s.mu.Lock()
	s.issued[replication.SpoolObjectName(req.ChainID, req.Seq)]++
	if req.Seq == 0 && req.ReplacesChainID != nil {
		cp := *req.ReplacesChainID
		s.replaces[req.ChainID] = &cp
	}
	s.mu.Unlock()
	return s.inner.Issue(ctx, req)
}

func (s *recordingDiskShipper) Upload(ctx context.Context, uploadToken string, body io.ReadSeeker, size int64, md5 [16]byte) (replication.UploadResponse, error) {
	return s.inner.Upload(ctx, uploadToken, body, size, md5)
}

func (s *recordingDiskShipper) Record(ctx context.Context, req replication.RecordRequest) (replication.RecordResponse, error) {
	return s.inner.Record(ctx, req)
}

// TestShippingCrashChildHelper runs in a killed subprocess for the offline-shipper
// SIGKILL scenarios.
func TestShippingCrashChildHelper(t *testing.T) {
	if os.Getenv("REPLICA_B1_CRASH_CHILD") != "1" {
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
		Path: filepath.Join(dataDir, "varlatch.db"), WALBound: 8 << 20, PassiveEvery: time.Hour,
		Capture: &storage.CaptureOptions{
			Enabled: true, Consumer: col, Resume: replication.LoadResumeCursor(dataDir), OnResultGen: col.HandleResult,
		},
	})
	if err != nil {
		t.Fatalf("child storage.Open: %v", err)
	}
	defer db.Close()

	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	bek := loadCrashChildBEK(t, bekPath)
	shipper := newRecordingDiskShipper(cloudDir)
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
		BEK:        func() (backup.BEK, error) { return bek, nil },
		ConfigJSON: func() ([]byte, error) { return []byte(`{"v":1}`), nil },
		Release:    testRelease, Shipper: shipper, Now: clk.Now,
		SnapshotOptions: storage.Unpaced,
	})
	if err != nil {
		t.Fatalf("child NewService: %v", err)
	}
	if _, err := svc.StartupRecover(ctx); err != nil {
		t.Fatalf("child StartupRecover: %v", err)
	}
	// Commit & ship base A/0 so ConfirmedPred == A.
	if err := svc.Step(ctx); err != nil {
		t.Fatalf("child base Step: %v", err)
	}

	// Shipper goes offline; commit segment A/1 so it sits unshipped in spool/.
	shipper.mu.Lock()
	shipper.offline = true
	shipper.mu.Unlock()
	insertTestOrg(t, db, k1, 1, "org_b1_unshipped_1", "org-b1-unshipped-1")
	clk.Advance(time.Minute)
	if err := svc.Step(ctx); err == nil {
		t.Fatalf("child expected offline error after sealing A/1")
	}

	fmt.Println("ready")
	for {
		if _, err := os.Stat(armFile); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	switch scenario {
	case replication.CrashBetweenTicks:
		insertTestOrg(t, db, k1, 1, "org_b1_unshipped_2", "org-b1-unshipped-2")
		clk.Advance(time.Minute)
		_ = svc.Step(ctx)
		select {}
	case replication.CrashBaseBeforeState:
		insertTestOrg(t, db, k1, 1, "org_b1_before_base", "org-b1-before-base")
		clk.Advance(25 * time.Hour)
		_ = svc.Step(ctx)
		select {}
	default:
		t.Fatalf("unknown crash scenario %q", scenario)
	}
}

func TestOfflineShipperKillAndMismatchPreservesCommitted(t *testing.T) {
	if os.Getenv("REPLICA_B1_CRASH_CHILD") == "1" {
		return
	}
	scenarios := []string{
		replication.CrashBetweenTicks,
		replication.CrashBaseBeforeState,
	}
	for _, mark := range scenarios {
		t.Run(mark, func(t *testing.T) {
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
			bekRaw := make([]byte, 32)
			for i := range bekRaw {
				bekRaw[i] = byte(0x60 + i)
			}
			bekPath := filepath.Join(root, "bek.key")
			if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bekRaw)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bek, err := backup.KeyBEK(bekRaw)
			if err != nil {
				t.Fatal(err)
			}
			if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
				t.Fatal(err)
			}
			dbSeed, _, k1 := openFullMigratedTestDB(t, filepath.Join(dataDir, "varlatch.db"), nil, false)
			insertTestOrg(t, dbSeed, k1, 1, "org_b1_seed", "org-b1-seed")
			if err := dbSeed.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "rootkek.hex"), []byte(hex.EncodeToString(k1)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			logPath := filepath.Join(root, "cp.log")
			armPath := filepath.Join(root, "cp.arm")
			cmd := exec.Command(os.Args[0], "-test.run=^TestShippingCrashChildHelper$")
			cmd.Env = append(os.Environ(),
				"REPLICA_B1_CRASH_CHILD=1",
				"REPLICA_CRASH_DIR="+root,
				"REPLICA_CRASH_SCENARIO="+mark,
				"VARLATCH_CRASHPOINT_LOG="+logPath,
				"VARLATCH_CRASHPOINT_ARM="+armPath,
				"VARLATCH_CRASHPOINT_PAUSE="+mark,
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
			readyCh := make(chan bool, 1)
			go func() {
				sc := bufio.NewScanner(stdout)
				for sc.Scan() {
					if strings.TrimSpace(sc.Text()) == "ready" {
						readyCh <- true
						return
					}
				}
				readyCh <- false
			}()
			select {
			case ok := <-readyCh:
				if !ok {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatalf("child exited before ready; stderr=%s", stderr.String())
				}
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("timeout waiting for child ready; stderr=%s", stderr.String())
			}

			if err := os.WriteFile(armPath, []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(15 * time.Second)
			wantLine := "paused " + mark
			paused := false
			for time.Now().Before(deadline) {
				if raw, rerr := os.ReadFile(logPath); rerr == nil && strings.Contains(string(raw), wantLine) {
					paused = true
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !paused {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				raw, _ := os.ReadFile(logPath)
				t.Fatalf("child never reached %q; log=%q stderr=%s", wantLine, string(raw), stderr.String())
			}
			if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
				t.Fatalf("SIGKILL child: %v", err)
			}
			_ = cmd.Wait()

			store := replication.NewLeafStore(dataDir)
			preState, err := store.LoadState()
			if err != nil {
				t.Fatalf("LoadState after kill: %v", err)
			}
			cidA := preState.ChainID
			lastSeqA := preState.LastSeq
			if cidA.IsZero() || lastSeqA < 1 {
				t.Fatalf("expected committed chain A with LastSeq>=1 before restart, got %+v", preState)
			}

			// For replica_between_ticks, induce a genuine startup WAL gap / digest mismatch
			// via an uncaptured commit + WAL truncate so StartupRecover breaks chain A.
			// For replica_base_before_state, WriteLeaves already replaced leaves.bin so
			// StartupRecover naturally hits ReasonLeavesChainMismatch.
			if mark == replication.CrashBetweenTicks {
				dbGap, err := storage.Open(ctx, storage.Options{
					Path: filepath.Join(dataDir, "varlatch.db"), WALBound: 8 << 20, PassiveEvery: time.Hour,
				})
				if err != nil {
					t.Fatalf("open db for gap: %v", err)
				}
				insertTestOrg(t, dbGap, k1, 1, "org_b1_foreign_gap", "org-b1-foreign-gap")
				if _, err := dbGap.Reader().ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
					_ = dbGap.Close()
					t.Fatalf("checkpoint truncate: %v", err)
				}
				if err := dbGap.Close(); err != nil {
					t.Fatal(err)
				}
			}

			// Restart with shipper back online and verify committed unshipped segments survive,
			// ship exactly once, and the replacement base names chain A as predecessor.
			col2 := replication.NewPageCollector(replication.CollectorOptions{})
			db2, err := storage.Open(ctx, storage.Options{
				Path: filepath.Join(dataDir, "varlatch.db"), WALBound: 8 << 20, PassiveEvery: time.Hour,
				Capture: &storage.CaptureOptions{
					Enabled: true, Consumer: col2, Resume: replication.LoadResumeCursor(dataDir), OnResultGen: col2.HandleResult,
				},
			})
			if err != nil {
				t.Fatalf("restart storage.Open: %v", err)
			}
			defer db2.Close()

			clk2 := &fakeClock{t: time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)}
			shipper2 := newRecordingDiskShipper(cloudDir)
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
				t.Fatalf("restart StartupRecover: %v", err)
			}
			if rec.Action != replication.ActionNeedBase || !rec.State.Broken || rec.State.SpoolDropped {
				t.Fatalf("expected startup mismatch to break chain A without dropping spool, got %+v", rec)
			}

			if err := svc2.Step(ctx); err != nil {
				t.Fatalf("post-recovery Step: %v", err)
			}
			cidB, err := replica.ParseChainID(svc2.Status().ChainID)
			if err != nil || cidB.IsZero() || cidB == cidA {
				t.Fatalf("expected replacement chain B != A, got %s (err=%v)", cidB, err)
			}
			for seq := uint64(1); seq <= lastSeqA; seq++ {
				name := replication.SpoolObjectName(cidA, seq)
				if shipper2.issued[name] != 1 {
					t.Fatalf("violated (%s): committed %s issued %d times, want 1 (issued=%v)",
						mark, name, shipper2.issued[name], shipper2.issued)
				}
				if _, statErr := os.Stat(filepath.Join(cloudDir, name)); statErr != nil {
					t.Fatalf("committed %s missing from cloudDir: %v", name, statErr)
				}
			}
			if pred := shipper2.replaces[cidB]; pred == nil || *pred != cidA {
				t.Fatalf("replacement base B ReplacesChainID = %v, want %s", pred, cidA)
			}
			// Both chain A's committed prefix and replacement chain B must rebuild cleanly.
			srcA := &diskChainSource{dir: cloudDir, cid: cidA}
			if _, resA := rebuildAndCheck(t, srcA, bek, nil, nil); resA.Tip.LastSeq != lastSeqA {
				t.Fatalf("rebuilt chain A Tip.LastSeq = %d, want %d", resA.Tip.LastSeq, lastSeqA)
			}
			srcB := &diskChainSource{dir: cloudDir, cid: cidB}
			rebuiltB, _ := rebuildAndCheck(t, srcB, bek, nil, nil)
			assertRebuiltMatchesLive(t, db2, rebuiltB)
		})
	}
}
