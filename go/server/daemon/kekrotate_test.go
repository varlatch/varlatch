// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/write"
)

func seedTestOrgs(t *testing.T, in install, key []byte, ver int64, ids ...string) {
	t.Helper()
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		for _, id := range ids {
			_, env, err := envelope.WrapOrgKEK(key, id)
			if err != nil {
				t.Fatal(err)
			}
			eb, _ := json.Marshal(env)
			if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
				return query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
					ID:             id,
					Slug:           strings.ReplaceAll(id, "_", "-"),
					Name:           id,
					WrappedOrgKek:  sql.NullString{String: string(eb), Valid: true},
					RootKekVersion: ver,
				})
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func readKeyHex(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := envelope.ParseRootKEK(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writeArchiveRecord(t *testing.T, dataDir, instID string, ver int, delivered bool) {
	t.Helper()
	dest := ""
	if delivered {
		dest = "offsite"
	}
	writeArchiveRecordTo(t, dataDir, instID, ver, dest, "00000000-0000-4000-8000-00000000000"+string(rune('0'+ver)))
}

func writeArchiveRecordTo(t *testing.T, dataDir, instID string, ver int, destination, id string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := backup.StatusRecord{
		ArchiveID:           id,
		InstallationID:      instID,
		CreatedAt:           now,
		Release:             "0.53.0",
		RequiredKeyVersions: []int{ver},
		Verification: &backup.Verification{
			Integrity:     true,
			Compatibility: true,
			KeyMatch:      true,
			TargetRelease: "0.53.0",
			CheckedAt:     now,
		},
	}
	if destination != "" {
		rec.Delivery = &backup.Delivery{
			Destination: destination,
			UploadedAt:  now,
		}
	}
	if err := backup.SaveStatus(dataDir, rec); err != nil {
		t.Fatal(err)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func assertReadyz(t *testing.T, addr string) {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz status = %d, want 200", resp.StatusCode)
	}
}

func TestKekRotateCLIAndSystemdDropIn(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)

	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_r1", "org_r2")

	// Set up a fake systemd host with unit + drop-in directory in t.TempDir().
	sysDir := t.TempDir()
	unitPath := filepath.Join(sysDir, "varlatchd.service")
	dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var sysCalls []string
	var activeDaemon *running
	origHost := kekRotateHost
	t.Cleanup(func() {
		kekRotateHost = origHost
		if activeDaemon != nil {
			activeDaemon.stop(t)
		}
	})
	kekRotateHost = func() *rotationHost {
		return &rotationHost{
			unitPath:   unitPath,
			dropInPath: dropInPath,
			unitName:   "varlatchd",
			systemctl: func(args ...string) ([]byte, error) {
				sysCalls = append(sysCalls, strings.Join(args, " "))
				if len(args) >= 1 && args[0] == "is-active" {
					if activeDaemon != nil {
						return nil, nil
					}
					return nil, os.ErrNotExist
				}
				if len(args) >= 1 && args[0] == "restart" {
					if activeDaemon != nil {
						activeDaemon.stop(t)
						activeDaemon = nil
					}
					activeDaemon = start(t, in)
					return nil, nil
				}
				return nil, nil
			},
		}
	}

	// Start daemon before begin.
	activeDaemon = start(t, in)
	assertReadyz(t, activeDaemon.addr)

	// 0. finish on a never-rotated installation says "no rotation to finish" (P3-10).
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"kek", "rotate", "finish", "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "no rotation to finish") {
		t.Fatalf("finish on never-rotated = %d out=%q err=%q, want failure naming 'no rotation to finish'", code, out.String(), errBuf.String())
	}

	// 1. rotate begin (non-interactive --out).
	escrowPath := filepath.Join(t.TempDir(), "escrow-v2.key")
	out.Reset()
	errBuf.Reset()
	code := Admin([]string{"kek", "rotate", "begin", "--out", escrowPath, "--custody-method", "copy", "--config", in.conf}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("rotate begin exited %d: out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Key must never appear in stdout/stderr.
	k2 := readKeyHex(t, escrowPath)
	hex2 := hex.EncodeToString(k2)
	if strings.Contains(out.String(), hex2) || strings.Contains(errBuf.String(), hex2) {
		t.Fatal("rotate begin --out printed key material")
	}
	// Drop-in and root-kek-next must exist.
	dropInBytes, err := os.ReadFile(dropInPath)
	if err != nil || !strings.Contains(string(dropInBytes), "LoadCredential=root-kek-next:") {
		t.Fatalf("drop-in missing or wrong: %q %v", string(dropInBytes), err)
	}
	nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
	if _, err := os.Stat(nextPath); err != nil {
		t.Fatalf("root-kek-next missing: %v", err)
	}

	// Duplicate begin must refuse.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "begin", "--out", filepath.Join(t.TempDir(), "e3"), "--config", in.conf}, &out, &errBuf); code == ExitOK {
		t.Fatal("duplicate rotate begin succeeded")
	}

	// 2. rotate run restarts daemon with both keys, rewraps, verifies, and switches,
	// streaming progress lines to stderr (P3-10).
	out.Reset()
	errBuf.Reset()
	code = Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("rotate run exited %d: out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "Rewrapping Organization") || !strings.Contains(errBuf.String(), "Switching active Root KEK") {
		t.Fatalf("expected progress output on stderr, got %q", errBuf.String())
	}
	assertReadyz(t, activeDaemon.addr)

	// Abort after switch must refuse!
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "abort", "--config", in.conf}, &out, &errBuf); code == ExitOK {
		t.Fatal("rotate abort succeeded after switch")
	}

	// 3. rotate finish without destination and without confirmation refuses in non-TTY.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "finish", "--config", in.conf}, &out, &errBuf); code == ExitOK {
		t.Fatal("rotate finish succeeded without destination or --confirm-no-offhost-backup")
	}

	// With destination configured, finish refuses until a delivered archive for v2 exists.
	destFile := filepath.Join(in.dir, "backup-destinations.json")
	if err := os.WriteFile(destFile, []byte(`{"offsite":{"type":"s3","bucket":"b","region":"us-east-1","endpoint":"https://s3.example"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	in.write(t, "backup_destinations_file = "+destFile+"\nbackup_destination = offsite\n")
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "finish", "--config", in.conf}, &out, &errBuf); code == ExitOK {
		t.Fatal("rotate finish succeeded before delivered archive under v2")
	}

	// Record a verified delivered archive for v2 to a DIFFERENT destination first:
	// finish MUST still refuse because it was not delivered to `offsite` (P3-11).
	conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var instID string
	_ = conn.QueryRow("SELECT id FROM installation LIMIT 1").Scan(&instID)
	_ = conn.Close()
	writeArchiveRecordTo(t, in.data, instID, 2, "other-bucket", "00000000-0000-4000-8000-000000000020")
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "finish", "--config", in.conf}, &out, &errBuf); code == ExitOK {
		t.Fatal("rotate finish succeeded with archive delivered only to another destination")
	}

	// Now record a verified delivered archive for v2 to the configured destination `offsite`.
	writeArchiveRecord(t, in.data, instID, 2, true)

	// 4. rotate finish now succeeds, replaces root-kek, removes drop-in BEFORE root-kek-next, restarts daemon.
	out.Reset()
	errBuf.Reset()
	code = Admin([]string{"kek", "rotate", "finish", "--config", in.conf}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("rotate finish exited %d: out=%q err=%q", code, out.String(), errBuf.String())
	}
	assertReadyz(t, activeDaemon.addr)
	if _, err := os.Stat(dropInPath); !os.IsNotExist(err) {
		t.Fatalf("drop-in still exists after finish: %v", err)
	}
	if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
		t.Fatalf("root-kek-next still exists after finish: %v", err)
	}
	if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
		t.Fatal("root-kek does not hold k2 after finish")
	}

	// Status should now report clean idle on v2.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "status", "--json", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("status failed: %d %q", code, errBuf.String())
	}
	var st kek.Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Open || st.ActiveVersion != 2 || st.OrganizationsByVer[2] != 2 {
		t.Fatalf("final status unexpected: %+v", st)
	}
	activeDaemon.stop(t)
	activeDaemon = nil
}

func TestKekRotateImageFlow(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)

	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_img1")

	// Operator creates root-kek-next on the host.
	k2 := envelope.GenerateKey()
	nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start container with both keys (or begin then restart).
	r = start(t, in)
	var out, errBuf bytes.Buffer
	code := Admin([]string{"kek", "rotate", "begin", "--confirm-escrow", "--custody-method", "copy", "--config", in.conf}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("image begin failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Daemon started before begin so it did not load k2; rotate run must ask for container restart.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "restart the container") {
		t.Fatalf("expected restart container refusal, got %d err=%q", code, errBuf.String())
	}
	// Restart container so both keys load.
	r.stop(t)
	r = start(t, in)
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("image run failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Finish prints host commands in order.
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
		t.Fatalf("image finish failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "root-kek.new") || !strings.Contains(out.String(), "rm ") {
		t.Fatalf("image finish did not print host commands: %q", out.String())
	}
	r.stop(t)

	// Simulate operator running the host commands and restarting container.
	if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(nextPath)
	r = start(t, in)
	assertReadyz(t, r.addr)
	r.stop(t)

	// installation.kek_retired must have been recorded at start.
	conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var cnt int
	if err := conn.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.kek_retired'").Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("installation.kek_retired count = %d, err = %v", cnt, err)
	}
}

// TestKekRotateRestartTable tests every single row (rows 1 through 10) of
// ADR-0066 1b's crash/restart table.
func TestKekRotateRestartTable(t *testing.T) {
	setupRotated := func(t *testing.T) (install, []byte, []byte, string) {
		t.Helper()
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		k1 := readKeyHex(t, in.kekFile)
		seedTestOrgs(t, in, k1, 1, "org_t1", "org_t2")
		conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		var instID string
		_ = conn.QueryRow("SELECT id FROM installation LIMIT 1").Scan(&instID)
		_ = conn.Close()
		return in, k1, envelope.GenerateKey(), instID
	}

	makeCanary := func(t *testing.T, k []byte, instID string) string {
		t.Helper()
		c, err := envelope.NewCanary(k, instID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(c)
		return string(b)
	}

	// Row 1: Stopped/crashed after begin before its transaction (stray root-kek-next).
	t.Run("row1_crash_after_begin_before_tx", func(t *testing.T) {
		in, _, k2, _ := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Next start serves under N, ignores stray file.
		r := start(t, in)
		assertReadyz(t, r.addr)
		r.stop(t)

		// rotate abort removes the stray file; then begin works.
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "abort", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("abort stray failed: %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatal("stray root-kek-next not removed by abort")
		}
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "begin", "--out", filepath.Join(t.TempDir(), "escrow"), "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin after abort stray failed: %d err=%q", code, errBuf.String())
		}
	})

	// Row 2: Stopped/crashed after begin (idle, pending row, N & N+1 on disk).
	t.Run("row2_crash_after_begin", func(t *testing.T) {
		in, _, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			if _, err := kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now); err != nil {
				t.Fatal(err)
			}
		})
		// Next start serves under N and loads N+1; rotate run continues and switches.
		r := start(t, in)
		defer r.stop(t)
		assertReadyz(t, r.addr)
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("run after begin crash failed: %d err=%q", code, errBuf.String())
		}
		// Verify switched to 2.
		conn, _ := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
		defer conn.Close()
		var ver int64
		var state string
		_ = conn.QueryRow("SELECT root_kek_version, key_rotation_state FROM installation LIMIT 1").Scan(&ver, &state)
		if ver != 2 || state != "idle" {
			t.Fatalf("after run: ver=%d state=%q", ver, state)
		}
	})

	// Row 3: Crashed during run while rewrapping (some orgs on N+1).
	t.Run("row3_crash_while_rewrapping", func(t *testing.T) {
		in, _, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			if _, err := kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now); err != nil {
				t.Fatal(err)
			}
			// Move into rewrapping and rewrap only org_t1 (leaving org_t2 on v1).
			ring := envelope.NewKeyRing(1, readKeyHex(t, in.kekFile))
			ring.SetKey(2, k2)
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			eng := &kek.Engine{Writer: w, RootKeys: ring}
			_, _ = eng.Run(runCtx, func(p kek.Progress) {
				if p.Phase == "rewrapping" && p.Done == 1 {
					cancel()
				}
			})
		})

		// First: verify missing root-kek-next exits 78 naming rewrapping state.
		_ = os.Remove(nextPath)
		var serveErr bytes.Buffer
		if code := Serve(Options{ConfigPath: in.conf, Stderr: &serveErr}); code != ExitConfig || !strings.Contains(serveErr.String(), "rewrapping") {
			t.Fatalf("missing next during rewrapping: code=%d stderr=%q", code, serveErr.String())
		}

		// Restore root-kek-next; next start resumes rewrapping -> verifying -> switch automatically!
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := start(t, in)
		defer r.stop(t)
		assertReadyz(t, r.addr)
		waitForCondition(t, 10*time.Second, "resumed rewrap to switch to v2", func() bool {
			conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
			if err != nil {
				return false
			}
			defer conn.Close()
			var ver int64
			var state string
			_ = conn.QueryRow("SELECT root_kek_version, key_rotation_state FROM installation LIMIT 1").Scan(&ver, &state)
			return ver == 2 && state == "idle"
		})
	})

	// Row 4: Crashed during run while verifying (all orgs on N+1).
	t.Run("row4_crash_while_verifying", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			if _, err := kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now); err != nil {
				t.Fatal(err)
			}
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			eng := &kek.Engine{Writer: w, RootKeys: ring}
			_, _ = eng.Run(runCtx, func(p kek.Progress) {
				if p.Phase == "verifying" {
					cancel()
				}
			})
		})
		// First: missing root-kek-next while verifying MUST exit 78 naming verifying (P2-2).
		_ = os.Remove(nextPath)
		var serveErr bytes.Buffer
		if code := Serve(Options{ConfigPath: in.conf, Stderr: &serveErr}); code != ExitConfig || !strings.Contains(serveErr.String(), "verifying") {
			t.Fatalf("missing next during verifying: code=%d stderr=%q", code, serveErr.String())
		}
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Next start resumes verifying -> switch automatically!
		r := start(t, in)
		defer r.stop(t)
		assertReadyz(t, r.addr)
		waitForCondition(t, 10*time.Second, "resumed verify to switch to v2", func() bool {
			conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
			if err != nil {
				return false
			}
			defer conn.Close()
			var ver int64
			var state string
			_ = conn.QueryRow("SELECT root_kek_version, key_rotation_state FROM installation LIMIT 1").Scan(&ver, &state)
			return ver == 2 && state == "idle"
		})
	})

	// Row 5: Stopped/crashed after switch (root-kek=N, root-kek-next=N+1).
	t.Run("row5_crash_after_switch", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			_, _ = kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now)
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		r := start(t, in)
		defer r.stop(t)
		assertReadyz(t, r.addr)
		if !strings.Contains(r.stderr.String(), "rotate finish") {
			t.Fatalf("expected finish warning in log after switch, got %q", r.stderr.String())
		}
	})

	// Row 6: Crashed after finish (a) (both files hold N+1, drop-in still present).
	t.Run("row6_crash_after_finish_a", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			_, _ = kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now)
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		// Finish step (a) happened: root-kek now also holds k2.
		if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sysDir := t.TempDir()
		unitPath := filepath.Join(sysDir, "varlatchd.service")
		dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
		_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)
		_ = os.MkdirAll(filepath.Dir(dropInPath), 0o755)
		_ = os.WriteFile(dropInPath, []byte("[Service]\nLoadCredential=root-kek-next:"+nextPath+"\n"), 0o644)
		origHost := kekRotateHost
		t.Cleanup(func() { kekRotateHost = origHost })
		kekRotateHost = func() *rotationHost {
			return &rotationHost{unitPath: unitPath, dropInPath: dropInPath, unitName: "varlatchd", systemctl: func(args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "is-active" {
					return nil, os.ErrNotExist
				}
				return nil, nil
			}}
		}

		// Serves under N+1 (k1 no longer loaded).
		r := start(t, in)
		assertReadyz(t, r.addr)
		r.stop(t)

		// Running finish again completes steps (b) and (c).
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("finish retry after (a) failed: %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(dropInPath); !os.IsNotExist(err) {
			t.Fatal("drop-in still exists")
		}
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatal("root-kek-next still exists")
		}
	})

	// Row 7: Crashed after finish (b) (both hold N+1, drop-in already removed).
	t.Run("row7_crash_after_finish_b", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			_, _ = kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now)
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Serves under N+1; finish again removes leftover root-kek-next.
		r := start(t, in)
		assertReadyz(t, r.addr)
		r.stop(t)
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("finish retry after (b) failed: %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatal("leftover root-kek-next not removed")
		}
	})

	// Row 8: After finish (c) and (d) (root-kek holds N+1 alone).
	t.Run("row8_after_finish_c_and_d", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			_, _ = kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now)
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		_ = os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600)
		_ = os.Remove(nextPath)
		r := start(t, in)
		assertReadyz(t, r.addr)
		r.stop(t)
		conn, _ := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
		defer conn.Close()
		var cnt int
		_ = conn.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.kek_retired'").Scan(&cnt)
		if cnt != 1 {
			t.Fatalf("expected installation.kek_retired recorded at start, got %d", cnt)
		}
	})

	// Row 9: Crashed during abort while rewrapping back (aborting row, state rewrapping).
	t.Run("row9_crash_during_abort", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			_, _ = kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now)
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			// Rewrap all orgs to v2, stop in verifying, then start abort and crash after 1 org moved back.
			vCtx, vCancel := context.WithCancel(ctx)
			defer vCancel()
			_, _ = (&kek.Engine{Writer: w, RootKeys: ring}).Run(vCtx, func(p kek.Progress) {
				if p.Phase == "verifying" {
					vCancel()
				}
			})
			aCtx, aCancel := context.WithCancel(ctx)
			defer aCancel()
			_, _ = (&kek.Engine{Writer: w, RootKeys: ring}).Abort(aCtx, func(p kek.Progress) {
				if p.Phase == "aborting" && p.Done == 1 {
					aCancel()
				}
			})
		})
		// Next start MUST resume the abort (never forward rotation!), returning all orgs to v1 and idle.
		r := start(t, in)
		defer r.stop(t)
		assertReadyz(t, r.addr)
		waitForCondition(t, 10*time.Second, "resumed abort to return to idle on v1", func() bool {
			conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
			if err != nil {
				return false
			}
			defer conn.Close()
			var ver int64
			var state string
			var v1Orgs int
			_ = conn.QueryRow("SELECT root_kek_version, key_rotation_state FROM installation LIMIT 1").Scan(&ver, &state)
			_ = conn.QueryRow("SELECT COUNT(*) FROM organizations WHERE root_kek_version = 1").Scan(&v1Orgs)
			return ver == 1 && state == "idle" && v1Orgs == 2
		})
	})

	// Row 10: Crashed after abort's last transaction (idle, no pending row, leftover files).
	t.Run("row10_crash_after_abort_last_tx", func(t *testing.T) {
		in, k1, k2, instID := setupRotated(t)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			_, _ = kek.BeginRecord(ctx, w, nil, 2, makeCanary(t, k2, instID), "copy", time.Now)
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Abort(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		// Leftover root-kek-next is still on disk. Next start serves under N ignoring it.
		r := start(t, in)
		assertReadyz(t, r.addr)
		r.stop(t)
		// Running abort again removes the leftover file.
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "abort", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("abort cleanup failed: %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatal("leftover root-kek-next not removed by second abort")
		}
	})
}

// TestKekRotateBeginRefusesNonTTYWithoutPrintingKey verifies P2-1: without a
// terminal on stdin/stderr (e.g. `begin 2>>log`), rotate begin refuses BEFORE
// printing any Root KEK bytes and directs the operator to --out.
func TestKekRotateBeginRefusesNonTTYWithoutPrintingKey(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	defer r.stop(t)

	var out, errBuf bytes.Buffer
	code := Admin([]string{"kek", "rotate", "begin", "--config", in.conf}, &out, &errBuf)
	if code == ExitOK {
		t.Fatal("rotate begin without --out succeeded on non-TTY")
	}
	if !strings.Contains(errBuf.String(), "--out") {
		t.Fatalf("expected error pointing to --out, got %q", errBuf.String())
	}
	hex64 := regexp.MustCompile(`[0-9a-fA-F]{64}`)
	if hex64.MatchString(out.String()) || hex64.MatchString(errBuf.String()) {
		t.Fatalf("non-TTY begin leaked key-like hex material: stdout=%q stderr=%q", out.String(), errBuf.String())
	}
	nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
	if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
		t.Fatal("non-TTY refusal still wrote root-kek-next")
	}
}

// TestKekRotateFinishAndAbortStepOrderingAndFaultInjection verifies P2-2 and
// P3-6: exercises the REAL runKekRotateFinish and runKekRotateAbort with fault
// injection between steps (a), (b), (c), and (d), asserting drop-in is ALWAYS
// removed before root-kek-next, primary file mode is preserved, and re-running
// completes cleanly.
func TestKekRotateFinishAndAbortStepOrderingAndFaultInjection(t *testing.T) {
	t.Run("finish_faults_between_a_b_c_d_and_order", func(t *testing.T) {
		in := newInstall(t, "")
		// Set non-default 0400 mode on root-kek to verify finish preserves it (P3-6).
		if err := os.Chmod(in.kekFile, 0o400); err != nil {
			t.Fatal(err)
		}
		r := start(t, in)
		r.stop(t)

		k1 := readKeyHex(t, in.kekFile)
		seedTestOrgs(t, in, k1, 1, "org_f1")

		sysDir := t.TempDir()
		unitPath := filepath.Join(sysDir, "varlatchd.service")
		dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
		if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		var activeDaemon *running
		failStage := ""
		dropInRemovedBeforeNext := false
		origHost := kekRotateHost
		t.Cleanup(func() {
			kekRotateHost = origHost
			if activeDaemon != nil {
				activeDaemon.stop(t)
			}
		})
		kekRotateHost = func() *rotationHost {
			return &rotationHost{
				unitPath:   unitPath,
				dropInPath: dropInPath,
				unitName:   "varlatchd",
				systemctl: func(args ...string) ([]byte, error) {
					if len(args) > 0 && args[0] == "is-active" {
						if activeDaemon != nil {
							return nil, nil
						}
						return nil, os.ErrNotExist
					}
					if len(args) > 0 && args[0] == "restart" {
						if failStage == "d" {
							return []byte("simulated restart failure"), errors.New("exit status 1")
						}
						if activeDaemon != nil {
							activeDaemon.stop(t)
							activeDaemon = nil
						}
						activeDaemon = start(t, in)
						return nil, nil
					}
					return nil, nil
				},
				afterReplacePrimary: func() error {
					if failStage == "a" {
						return errors.New("injected crash after (a)")
					}
					return nil
				},
				beforeRemoveDropIn: func() error {
					// When drop-in is about to be removed, root-kek-next MUST still exist!
					if _, err := os.Stat(dropInPath); err == nil {
						if _, err := os.Stat(nextPath); err != nil {
							t.Errorf("root-kek-next already missing before drop-in removal: %v", err)
						}
					}
					return nil
				},
				afterRemoveDropIn: func() error {
					// Immediately after drop-in removal, drop-in must be gone and root-kek-next MUST still exist!
					if _, err := os.Stat(dropInPath); !os.IsNotExist(err) {
						t.Errorf("drop-in still exists in afterRemoveDropIn")
					}
					if _, err := os.Stat(nextPath); err == nil {
						dropInRemovedBeforeNext = true
					} else {
						t.Errorf("root-kek-next missing before step (c): %v", err)
					}
					if failStage == "b" {
						return errors.New("injected crash after (b)")
					}
					return nil
				},
				afterRemoveNext: func() error {
					if failStage == "c" {
						return errors.New("injected crash after (c)")
					}
					return nil
				},
			}
		}

		activeDaemon = start(t, in)
		var out, errBuf bytes.Buffer
		escrowPath := filepath.Join(t.TempDir(), "escrow")
		if code := Admin([]string{"kek", "rotate", "begin", "--out", escrowPath, "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin failed: %d %q", code, errBuf.String())
		}
		k2 := readKeyHex(t, escrowPath)
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("run failed: %d %q", code, errBuf.String())
		}

		// Inject crash after (a): root-kek now holds k2, drop-in and root-kek-next still exist.
		failStage = "a"
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code == ExitOK {
			t.Fatal("expected injected crash after (a)")
		}
		if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
			t.Fatal("root-kek not replaced at step (a)")
		}
		if info, err := os.Stat(in.kekFile); err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("root-kek mode after (a) = %o, want 0400", info.Mode().Perm())
		}
		if _, err := os.Stat(dropInPath); err != nil {
			t.Fatal("drop-in should still exist after crash at (a)")
		}

		// Retry finish, crash after (b): drop-in removed BEFORE root-kek-next!
		failStage = "b"
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code == ExitOK {
			t.Fatal("expected injected crash after (b)")
		}
		if !dropInRemovedBeforeNext {
			t.Fatal("expected drop-in to be removed strictly before root-kek-next")
		}
		if _, err := os.Stat(nextPath); err != nil {
			t.Fatal("root-kek-next should still exist after crash at (b)")
		}

		// Retry finish, crash after (c): root-kek-next removed, restart not run yet.
		failStage = "c"
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code == ExitOK {
			t.Fatal("expected injected crash after (c)")
		}
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatal("root-kek-next should be gone after (c)")
		}

		// Re-create leftover root-kek-next and test failing systemctl restart at (d).
		_ = os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600)
		failStage = "d"
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code == ExitOK {
			t.Fatal("expected injected systemctl restart failure at (d)")
		}

		// Final re-run of finish succeeds idempotently and records installation.kek_retired!
		failStage = ""
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("final finish failed: %d err=%q", code, errBuf.String())
		}
		conn, _ := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
		defer conn.Close()
		var cnt int
		_ = conn.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.kek_retired'").Scan(&cnt)
		if cnt != 1 {
			t.Fatalf("installation.kek_retired count = %d, want 1", cnt)
		}
	})

	t.Run("abort_dropin_removed_before_next_and_retry", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		sysDir := t.TempDir()
		unitPath := filepath.Join(sysDir, "varlatchd.service")
		dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
		_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")

		dropInRemovedBeforeNext := false
		failAfterDropIn := true
		origHost := kekRotateHost
		t.Cleanup(func() { kekRotateHost = origHost })
		kekRotateHost = func() *rotationHost {
			return &rotationHost{
				unitPath:   unitPath,
				dropInPath: dropInPath,
				unitName:   "varlatchd",
				systemctl: func(args ...string) ([]byte, error) {
					if len(args) > 0 && args[0] == "is-active" {
						return nil, os.ErrNotExist
					}
					return nil, nil
				},
				afterRemoveDropIn: func() error {
					if _, err := os.Stat(nextPath); err == nil {
						dropInRemovedBeforeNext = true
					}
					if failAfterDropIn {
						return errors.New("injected crash after abort drop-in removal")
					}
					return nil
				},
			}
		}

		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "begin", "--out", filepath.Join(t.TempDir(), "e"), "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin failed: %d %q", code, errBuf.String())
		}
		// First abort removes drop-in BEFORE root-kek-next, then crashes.
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "abort", "--config", in.conf}, &out, &errBuf); code == ExitOK {
			t.Fatal("expected injected crash in abort")
		}
		if !dropInRemovedBeforeNext {
			t.Fatal("abort did not remove drop-in before root-kek-next")
		}
		if _, err := os.Stat(nextPath); err != nil {
			t.Fatal("root-kek-next should still exist after crash before removal")
		}
		// Retry abort cleans up leftover root-kek-next.
		failAfterDropIn = false
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "abort", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("retry abort failed: %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
			t.Fatal("root-kek-next still present after retry abort")
		}
	})
}

// TestKekRotateStartupResumeStatusAndRunMessages verifies P3-9: startup resume
// errors are surfaced by `rotate status`, and running `rotate run` after a
// startup resume already switched reports "already completed".
func TestKekRotateStartupResumeStatusAndRunMessages(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	k1 := readKeyHex(t, in.kekFile)
	k2 := envelope.GenerateKey()
	nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
	_ = os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600)

	// Corrupt a signing key's envelope after entering verifying so startup
	// succeeds (org KEKs open) while the startup resume's Verify fails (P3-8/P3-9).
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		inst, _ := query.New(w.Store.Reader()).GetInstallation(ctx)
		c2, _ := envelope.NewCanary(k2, inst.ID)
		c2Raw, _ := json.Marshal(c2)
		_, _ = kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now)
		_, env, _ := envelope.WrapOrgKEK(k1, "org_ok")
		eb, _ := json.Marshal(env)
		_ = w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			if err := query.New(tx).InsertOrganization(ctx, query.InsertOrganizationParams{
				ID: "org_ok", Slug: "org-ok", Name: "OK",
				WrappedOrgKek: sql.NullString{String: string(eb), Valid: true}, RootKekVersion: 1,
			}); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO signing_keys (id, algorithm, public_jwk, private_key_wrapped) VALUES ('sk_resume_bad', 'ES256', '{}', '{"v":1,"alg":"aes-256-gcm","iv":"AAAA","ct":"BBBB","tag":"CCCC"}')`)
			return err
		})
		ring := envelope.NewKeyRing(1, k1)
		ring.SetKey(2, k2)
		vCtx, vCancel := context.WithCancel(ctx)
		defer vCancel()
		_, _ = (&kek.Engine{Writer: w, RootKeys: ring}).Run(vCtx, func(p kek.Progress) {
			if p.Phase == "verifying" {
				vCancel()
			}
		})
	})

	r = start(t, in)
	assertReadyz(t, r.addr)
	waitForCondition(t, 10*time.Second, "startup resume error recorded in status", func() bool {
		var out, errBuf bytes.Buffer
		if Admin([]string{"kek", "rotate", "status", "--json", "--config", in.conf}, &out, &errBuf) != ExitOK {
			return false
		}
		var st kek.Status
		if json.Unmarshal(out.Bytes(), &st) != nil {
			return false
		}
		return st.Resume != nil && !st.Resume.Active && strings.Contains(st.Resume.Error, "sk_resume_bad")
	})
	var out, errBuf bytes.Buffer
	if code := Admin([]string{"kek", "rotate", "status", "--config", in.conf}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "Startup resume error:") {
		t.Fatalf("human status missing startup resume error: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	r.stop(t)

	// Fix sk_resume_bad's envelope so next start resumes and switches to v2; then `rotate run` says "already completed".
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		goodJWT, _ := envelope.Seal(k1, []byte(`{"kty":"EC"}`), envelope.JWTSigningKeyContext("sk_resume_bad"))
		goodJWTRaw, _ := json.Marshal(goodJWT)
		_ = w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE signing_keys SET private_key_wrapped = ? WHERE id = 'sk_resume_bad'`, string(goodJWTRaw))
			return err
		})
	})
	r = start(t, in)
	defer r.stop(t)
	assertReadyz(t, r.addr)
	waitForCondition(t, 10*time.Second, "startup resume switches to v2", func() bool {
		var o, e bytes.Buffer
		if Admin([]string{"kek", "rotate", "status", "--json", "--config", in.conf}, &o, &e) != ExitOK {
			return false
		}
		var st kek.Status
		return json.Unmarshal(o.Bytes(), &st) == nil && st.ActiveVersion == 2 && st.ActiveFromNext
	})
	out.Reset()
	errBuf.Reset()
	if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "already completed") {
		t.Fatalf("rotate run after startup resume completed = %d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
