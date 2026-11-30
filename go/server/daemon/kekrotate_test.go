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
	"fmt"
	"io"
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
	"github.com/varlatch/varlatch/go/server/config"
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
	// One command, run in bash: refuse a symlink or directory root-kek,
	// check root-kek-next is the file finish verified before writing
	// anything, stage a copy in a new file made by mktemp (never
	// root-kek.new), check it, rename it, check root-kek, check
	// root-kek-next is still that file, and only then remove it.
	standIn := filepath.Join(t.TempDir(), "version-2")
	// Stand in for the staged copy and the installed root-kek, so their
	// printed checks can run.
	if err := os.WriteFile(standIn, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nextCheck := assertHostCheck(t, out.String(), nextPath)
	stagedCheck := assertHostCheckWord(t, out.String(), `"$t"`, standIn)
	primaryCheck := assertHostCheckWord(t, out.String(), in.kekFile, standIn)
	wantChain := "  bash -c 'set -o pipefail &&\n" +
		"    sudo test ! -L " + in.kekFile + " && sudo test ! -d " + in.kekFile + " &&\n" +
		"    " + nextCheck + " &&\n" +
		"    t=$(sudo mktemp " + in.kekFile + ".staged.XXXXXXXXXX) &&\n" +
		"    sudo install -m 400 -o 65532 -g 65532 " + nextPath + " \"$t\" &&\n" +
		"    " + stagedCheck + " &&\n" +
		"    sudo mv -T \"$t\" " + in.kekFile + " &&\n" +
		"    " + primaryCheck + " &&\n" +
		"    " + nextCheck + " &&\n" +
		"    sudo rm " + nextPath + "'\n"
	if !strings.Contains(out.String(), wantChain) {
		t.Fatalf("image finish output = %q, want the host commands chained %q", out.String(), wantChain)
	}
	if strings.Contains(out.String(), "sudo install -m 400 -o 65532 -g 65532 "+nextPath+" "+in.kekFile+".new") {
		t.Fatal("finish's command writes root-kek.new")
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
		var sysCalls []string
		kekRotateHost = func() *rotationHost {
			return &rotationHost{
				unitPath:   unitPath,
				dropInPath: dropInPath,
				unitName:   "varlatchd",
				systemctl: func(args ...string) ([]byte, error) {
					sysCalls = append(sysCalls, strings.Join(args, " "))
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

		// Re-run finish WITHOUT recreating root-kek-next while daemon still has v1+v2 loaded,
		// and inject systemctl restart failure at (d) (P3-a).
		restartsBeforeD := 0
		for _, c := range sysCalls {
			if strings.HasPrefix(c, "restart ") {
				restartsBeforeD++
			}
		}
		failStage = "d"
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code == ExitOK {
			t.Fatal("expected injected systemctl restart failure at (d) even after (c) removed root-kek-next")
		}

		// Final re-run of finish MUST actually restart varlatchd to unload v1, then record installation.kek_retired!
		failStage = ""
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("final finish failed: %d err=%q", code, errBuf.String())
		}
		restartsAfterFinish := 0
		for _, c := range sysCalls {
			if strings.HasPrefix(c, "restart ") {
				restartsAfterFinish++
			}
		}
		if restartsAfterFinish <= restartsBeforeD+1 {
			t.Fatalf("expected finish re-run after (c)/(d) to call systemctl restart (beforeD=%d, after=%d, calls=%v)", restartsBeforeD, restartsAfterFinish, sysCalls)
		}
		if !strings.Contains(out.String(), "restarted varlatchd") {
			t.Fatalf("expected finish output to confirm restart, got %q", out.String())
		}
		conn, _ := sql.Open("sqlite", "file:"+filepath.Join(in.data, "varlatch.db")+"?mode=ro")
		defer conn.Close()
		var cnt int
		_ = conn.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.kek_retired'").Scan(&cnt)
		if cnt != 1 {
			t.Fatalf("installation.kek_retired count = %d, want 1", cnt)
		}
	})

	t.Run("image_finish_rerun_before_container_restart_instructs_restart", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)

		t.Setenv(keyenv.ImageMarker, "1")
		k2 := envelope.GenerateKey()
		nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "begin", "--confirm-escrow", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("image begin = %d err=%q", code, errBuf.String())
		}
		// Start container daemon with both k1 and k2 loaded, then run switch.
		r = start(t, in)
		defer r.stop(t)
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("image run = %d err=%q", code, errBuf.String())
		}
		// Operator replaces root-kek and removes root-kek-next on host, BEFORE restarting container.
		if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(nextPath)
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("image finish before restart = %d err=%q", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "Restart") || !strings.Contains(out.String(), "still has retired") {
			t.Fatalf("expected restart instruction when container still has retired key loaded, got %q", out.String())
		}
	})

	t.Run("finish_rerun_queryLoaded_error_fails_closed_host_and_image", func(t *testing.T) {
		// Setup a rotated installation whose files are already cleaned up to v2,
		// with no installation.kek_retired recorded yet.
		setupSwitchedCleaned := func(t *testing.T) install {
			t.Helper()
			in := newInstall(t, "")
			r := start(t, in)
			r.stop(t)
			k1 := readKeyHex(t, in.kekFile)
			k2 := envelope.GenerateKey()
			withStore(t, in, func(ctx context.Context, w *write.Writer) {
				inst, _ := query.New(w.Store.Reader()).GetInstallation(ctx)
				c2, _ := envelope.NewCanary(k2, inst.ID)
				c2Raw, _ := json.Marshal(c2)
				if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
					t.Fatal(err)
				}
				ring := envelope.NewKeyRing(1, k1)
				ring.SetKey(2, k2)
				if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
					t.Fatal(err)
				}
			})
			if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return in
		}

		// 1. Host (systemd active): daemon was started with k1+k2 (pre-restart state after
		// step (c)), then files were cleaned up to k2 alone. A queryLoaded error MUST treat
		// as restart needed, call systemctl restart, and NOT record retirement if restart fails.
		inHost := newInstall(t, "")
		r0 := start(t, inHost)
		r0.stop(t)
		k1Host := readKeyHex(t, inHost.kekFile)
		k2Host := envelope.GenerateKey()
		nextHost := filepath.Join(filepath.Dir(inHost.kekFile), "root-kek-next")
		if err := os.WriteFile(nextHost, []byte(hex.EncodeToString(k2Host)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withStore(t, inHost, func(ctx context.Context, w *write.Writer) {
			inst, _ := query.New(w.Store.Reader()).GetInstallation(ctx)
			c2, _ := envelope.NewCanary(k2Host, inst.ID)
			c2Raw, _ := json.Marshal(c2)
			if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
				t.Fatal(err)
			}
			ring := envelope.NewKeyRing(1, k1Host)
			ring.SetKey(2, k2Host)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		sysDir := t.TempDir()
		unitPath := filepath.Join(sysDir, "varlatchd.service")
		dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
		_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)
		var activeDaemon *running
		restartCount := 0
		failRestart := true
		origHost := kekRotateHost
		origQuery := kekRotateQueryLoaded
		t.Cleanup(func() {
			kekRotateHost = origHost
			kekRotateQueryLoaded = origQuery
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
						return nil, nil
					}
					if len(args) > 0 && args[0] == "restart" {
						restartCount++
						if failRestart {
							return []byte("boom"), errors.New("exit status 1")
						}
						if activeDaemon != nil {
							activeDaemon.stop(t)
							activeDaemon = nil
						}
						activeDaemon = start(t, inHost)
						return nil, nil
					}
					return nil, nil
				},
			}
		}
		// Start daemon with both k1 and k2 loaded (so single-key start retirement has NOT happened),
		// then clean up disk files to k2 alone (simulating crash after step (c)).
		activeDaemon = start(t, inHost)
		if err := os.WriteFile(inHost.kekFile, []byte(hex.EncodeToString(k2Host)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(nextHost)
		kekRotateQueryLoaded = func(*config.Config, string) ([]int64, *kek.ResumeState, error) {
			return nil, nil, errors.New("simulated control socket failure")
		}

		var out, errBuf bytes.Buffer
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", inHost.conf}, &out, &errBuf); code == ExitOK {
			t.Fatalf("expected finish to attempt restart and fail when restart fails, got exit 0 out=%q", out.String())
		}
		if restartCount != 1 {
			t.Fatalf("restartCount = %d, want 1", restartCount)
		}
		connHost, _ := sql.Open("sqlite", "file:"+filepath.Join(inHost.data, "varlatch.db")+"?mode=ro")
		var cnt int
		_ = connHost.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.kek_retired'").Scan(&cnt)
		_ = connHost.Close()
		if cnt != 0 {
			t.Fatalf("installation.kek_retired recorded despite failed restart (count=%d)", cnt)
		}

		// When restart succeeds, finish records retirement.
		failRestart = false
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", inHost.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("host finish after restart recovery = %d err=%q", code, errBuf.String())
		}
		if restartCount != 2 || !strings.Contains(out.String(), "restarted varlatchd") {
			t.Fatalf("expected restart on recovery: restartCount=%d out=%q", restartCount, out.String())
		}

		// 2. Image mode: queryLoaded error MUST tell operator to restart container and NOT record retirement.
		inImg := setupSwitchedCleaned(t)
		t.Setenv(keyenv.ImageMarker, "1")
		out.Reset()
		errBuf.Reset()
		if code := Admin([]string{"kek", "rotate", "finish", "--json", "--confirm-no-offhost-backup", "--config", inImg.conf}, &out, &errBuf); code != ExitOK {
			t.Fatalf("image finish on queryLoaded error = %d err=%q", code, errBuf.String())
		}
		var imgResp struct {
			Finished      bool   `json:"finished"`
			RestartNeeded bool   `json:"restartNeeded"`
			LoadedError   string `json:"loadedError"`
		}
		if err := json.Unmarshal(out.Bytes(), &imgResp); err != nil || imgResp.Finished || !imgResp.RestartNeeded || !strings.Contains(imgResp.LoadedError, "simulated control socket failure") {
			t.Fatalf("unexpected image finish JSON on queryLoaded error: %s (err=%v)", out.String(), err)
		}
		connImg, _ := sql.Open("sqlite", "file:"+filepath.Join(inImg.data, "varlatch.db")+"?mode=ro")
		cnt = 0
		_ = connImg.QueryRow("SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.kek_retired'").Scan(&cnt)
		_ = connImg.Close()
		if cnt != 0 {
			t.Fatalf("installation.kek_retired recorded in image mode despite queryLoaded error (count=%d)", cnt)
		}
	})

	t.Run("finish_rerun_retire_error_surfaced", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		k1 := readKeyHex(t, in.kekFile)
		k2 := envelope.GenerateKey()
		withStore(t, in, func(ctx context.Context, w *write.Writer) {
			inst, _ := query.New(w.Store.Reader()).GetInstallation(ctx)
			c2, _ := envelope.NewCanary(k2, inst.ID)
			c2Raw, _ := json.Marshal(c2)
			if _, err := kek.BeginRecord(ctx, w, nil, 2, string(c2Raw), "copy", time.Now); err != nil {
				t.Fatal(err)
			}
			ring := envelope.NewKeyRing(1, k1)
			ring.SetKey(2, k2)
			if _, err := (&kek.Engine{Writer: w, RootKeys: ring}).Run(ctx, nil); err != nil {
				t.Fatal(err)
			}
		})
		if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		origRunDB := kekRotateRunDB
		t.Cleanup(func() { kekRotateRunDB = origRunDB })
		kekRotateRunDB = func(cfg *config.Config, configPath string, dbArgs []string, stdout, stderr io.Writer) int {
			if len(dbArgs) > 0 && dbArgs[0] == "retire" {
				fmt.Fprintln(stderr, "simulated retire write failure")
				return ExitFailure
			}
			return origRunDB(cfg, configPath, dbArgs, stdout, stderr)
		}

		var out, errBuf bytes.Buffer
		code := Admin([]string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}, &out, &errBuf)
		if code == ExitOK {
			t.Fatalf("expected non-zero exit when retire fails, got 0 out=%q", out.String())
		}
		if !strings.Contains(errBuf.String(), "simulated retire write failure") {
			t.Fatalf("expected retire error on stderr, got %q", errBuf.String())
		}
		if strings.Contains(out.String(), "already finished") {
			t.Fatalf("must not print already finished when retire fails, got %q", out.String())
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

	t.Run("daemon_reload_failure_after_dropin_remove_retries_reload_on_finish_and_abort", func(t *testing.T) {
		for _, mode := range []string{"finish", "abort"} {
			t.Run(mode, func(t *testing.T) {
				in := newInstall(t, "")
				r := start(t, in)
				r.stop(t)
				sysDir := t.TempDir()
				unitPath := filepath.Join(sysDir, "varlatchd.service")
				dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
				_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)
				nextPath := filepath.Join(filepath.Dir(in.kekFile), "root-kek-next")

				var activeDaemon *running
				// Simulate systemd's cached unit state: stale after drop-in file is removed
				// until daemon-reload succeeds; restart fails with 243/CREDENTIALS if stale
				// and root-kek-next is gone!
				unitHasDropInLoaded := false
				failNextReload := false
				reloadsOnRetry := 0
				restartsOnRetry := 0
				inRetry := false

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
							if len(args) == 0 {
								return nil, nil
							}
							switch args[0] {
							case "is-active":
								if activeDaemon != nil {
									return nil, nil
								}
								return nil, os.ErrNotExist
							case "daemon-reload":
								if failNextReload {
									failNextReload = false
									return []byte("simulated daemon-reload failure"), errors.New("exit status 1")
								}
								if inRetry {
									reloadsOnRetry++
								}
								_, err := os.Stat(dropInPath)
								unitHasDropInLoaded = err == nil
								return nil, nil
							case "show":
								// NeedDaemonReload is "yes" whenever on-disk drop-in disagrees with loaded state.
								_, err := os.Stat(dropInPath)
								onDisk := err == nil
								if onDisk != unitHasDropInLoaded {
									return []byte("yes\n"), nil
								}
								return []byte("no\n"), nil
							case "restart":
								if unitHasDropInLoaded {
									if _, err := os.Stat(nextPath); os.IsNotExist(err) {
										return []byte("status=243/CREDENTIALS"), errors.New("exit status 1")
									}
								}
								if inRetry {
									restartsOnRetry++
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
					}
				}

				activeDaemon = start(t, in)
				var out, errBuf bytes.Buffer
				if code := Admin([]string{"kek", "rotate", "begin", "--out", filepath.Join(t.TempDir(), "escrow"), "--config", in.conf}, &out, &errBuf); code != ExitOK {
					t.Fatalf("begin failed: %d err=%q", code, errBuf.String())
				}
				if mode == "finish" {
					out.Reset()
					errBuf.Reset()
					if code := Admin([]string{"kek", "rotate", "run", "--config", in.conf}, &out, &errBuf); code != ExitOK {
						t.Fatalf("run failed: %d err=%q", code, errBuf.String())
					}
				}

				// Inject failure right after os.Remove(dropInPath) and before daemon-reload!
				failNextReload = true
				out.Reset()
				errBuf.Reset()
				var cmdArgs []string
				if mode == "finish" {
					cmdArgs = []string{"kek", "rotate", "finish", "--confirm-no-offhost-backup", "--config", in.conf}
				} else {
					cmdArgs = []string{"kek", "rotate", "abort", "--config", in.conf}
				}
				if code := Admin(cmdArgs, &out, &errBuf); code == ExitOK {
					t.Fatalf("%s unexpectedly succeeded despite daemon-reload failure", mode)
				}
				// Drop-in is now gone on disk, systemd STILL thinks drop-in is loaded,
				// and root-kek-next was NOT deleted yet!
				if _, err := os.Stat(dropInPath); !os.IsNotExist(err) {
					t.Fatalf("expected drop-in to be removed before failed daemon-reload")
				}
				if !unitHasDropInLoaded {
					t.Fatal("expected simulated systemd to still have stale drop-in loaded")
				}
				if _, err := os.Stat(nextPath); err != nil {
					t.Fatalf("root-kek-next should still exist after failed daemon-reload: %v", err)
				}

				// Re-run finish/abort: removeDropIn MUST still run daemon-reload even though
				// dropInPath is already gone, and restart MUST succeed without 243/CREDENTIALS!
				inRetry = true
				out.Reset()
				errBuf.Reset()
				if code := Admin(cmdArgs, &out, &errBuf); code != ExitOK {
					t.Fatalf("retry %s failed: %d out=%q err=%q", mode, code, out.String(), errBuf.String())
				}
				if reloadsOnRetry == 0 {
					t.Fatalf("expected daemon-reload to run on %s retry even when drop-in was already removed", mode)
				}
				if restartsOnRetry == 0 {
					t.Fatalf("expected restart to succeed on %s retry", mode)
				}
				if unitHasDropInLoaded {
					t.Fatalf("stale drop-in still loaded after %s retry", mode)
				}
				if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
					t.Fatalf("root-kek-next still present after %s retry", mode)
				}
			})
		}
	})

	t.Run("restartAndWait_reloads_when_NeedDaemonReload_is_yes", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		cfg, err := config.Load(in.conf)
		if err != nil {
			t.Fatal(err)
		}
		sysDir := t.TempDir()
		unitPath := filepath.Join(sysDir, "varlatchd.service")
		_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)

		var calls []string
		needReload := true
		activeDaemon := r
		t.Cleanup(func() {
			if activeDaemon != nil {
				activeDaemon.stop(t)
			}
		})
		h := &rotationHost{
			unitPath: unitPath,
			unitName: "varlatchd",
			systemctl: func(args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(args, " "))
				if len(args) == 0 {
					return nil, nil
				}
				switch args[0] {
				case "show":
					if needReload {
						return []byte("yes\n"), nil
					}
					return []byte("no\n"), nil
				case "daemon-reload":
					needReload = false
					return nil, nil
				case "restart":
					if needReload {
						return []byte("stale unit"), errors.New("restart called before daemon-reload")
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
		}
		if err := h.restartAndWait(cfg, in.conf, 10*time.Second); err != nil {
			t.Fatalf("restartAndWait failed: %v (calls=%v)", err, calls)
		}
		if len(calls) < 3 ||
			calls[0] != "show -p NeedDaemonReload --value varlatchd" ||
			calls[1] != "daemon-reload" ||
			calls[2] != "restart varlatchd" {
			t.Fatalf("unexpected systemctl call order: %v", calls)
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

// TestKekRotateBeginPasteBack verifies P3-c: interactive paste-back succeeds
// on matching input (including after a typo), refuses after 3 mismatches, and
// writes nothing (no root-kek-next, no drop-in, no pending DB row) on refusal.
func TestKekRotateBeginPasteBack(t *testing.T) {
	origTTY := kekRotateIsTTY
	t.Cleanup(func() { kekRotateIsTTY = origTTY })
	kekRotateIsTTY = func(io.Reader, io.Writer) bool { return true }

	key := envelope.GenerateKey()
	goodHex := hex.EncodeToString(key)
	wrongHex := hex.EncodeToString(envelope.GenerateKey())

	t.Run("pasteBackKey_succeeds_first_and_second_attempt", func(t *testing.T) {
		var errBuf bytes.Buffer
		if err := pasteBackKey(strings.NewReader(goodHex+"\n"), &errBuf, key, 2, true); err != nil {
			t.Fatalf("first-attempt match failed: %v", err)
		}
		if !strings.Contains(errBuf.String(), goodHex) {
			t.Fatal("expected show=true to print key once")
		}
		errBuf.Reset()
		if err := pasteBackKey(strings.NewReader(wrongHex+"\n"+goodHex+"\n"), &errBuf, key, 2, false); err != nil {
			t.Fatalf("second-attempt match failed: %v", err)
		}
		if strings.Contains(errBuf.String(), goodHex) {
			t.Fatal("show=false must not print key")
		}
	})

	t.Run("pasteBackKey_refuses_after_three_mismatches", func(t *testing.T) {
		var errBuf bytes.Buffer
		input := strings.Join([]string{wrongHex, "not-hex", wrongHex}, "\n") + "\n"
		err := pasteBackKey(strings.NewReader(input), &errBuf, key, 2, true)
		if err == nil || !strings.Contains(err.Error(), "did not match three times") {
			t.Fatalf("3-attempt mismatch err = %v, want 3-attempt refusal", err)
		}
	})

	t.Run("host_begin_writes_nothing_on_three_mismatches", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg, err := config.Load(in.conf)
		if err != nil {
			t.Fatal(err)
		}
		sysDir := t.TempDir()
		unitPath := filepath.Join(sysDir, "varlatchd.service")
		dropInPath := filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
		_ = os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644)
		origHost := kekRotateHost
		t.Cleanup(func() { kekRotateHost = origHost })
		kekRotateHost = func() *rotationHost {
			return &rotationHost{unitPath: unitPath, dropInPath: dropInPath, unitName: "varlatchd"}
		}

		var out, errBuf bytes.Buffer
		badInput := strings.Repeat(wrongHex+"\n", 3)
		code := runKekRotateBegin(cfg, in.conf, nil, strings.NewReader(badInput), &out, &errBuf)
		if code == ExitOK || !strings.Contains(errBuf.String(), "did not match three times") {
			t.Fatalf("begin mismatch = %d out=%q err=%q", code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(cfg.NextRootKEKFile()); !os.IsNotExist(err) {
			t.Fatal("root-kek-next was written despite paste-back mismatch")
		}
		if _, err := os.Stat(dropInPath); !os.IsNotExist(err) {
			t.Fatal("drop-in was written despite paste-back mismatch")
		}
		conn, err := openReadOnly(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var pending int
		if err := conn.QueryRow(`SELECT COUNT(*) FROM root_kek_versions WHERE state = 'pending'`).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 0 {
			t.Fatalf("pending rows = %d, want 0 after paste-back refusal", pending)
		}
	})

	t.Run("image_begin_paste_back_success_and_refusal", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg, err := config.Load(in.conf)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(keyenv.ImageMarker, "1")
		k2 := envelope.GenerateKey()
		k2Hex := hex.EncodeToString(k2)
		if err := os.WriteFile(cfg.NextRootKEKFile(), []byte(k2Hex+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 3 mismatches write no DB row.
		var out, errBuf bytes.Buffer
		code := runKekRotateBegin(cfg, in.conf, nil, strings.NewReader(strings.Repeat(wrongHex+"\n", 3)), &out, &errBuf)
		if code == ExitOK || !strings.Contains(errBuf.String(), "did not match three times") {
			t.Fatalf("image begin mismatch = %d err=%q", code, errBuf.String())
		}
		conn, _ := openReadOnly(cfg)
		var pending int
		_ = conn.QueryRow(`SELECT COUNT(*) FROM root_kek_versions WHERE state = 'pending'`).Scan(&pending)
		_ = conn.Close()
		if pending != 0 {
			t.Fatalf("pending rows after image mismatch = %d, want 0", pending)
		}

		// Matching paste-back commits pending v2 row.
		out.Reset()
		errBuf.Reset()
		code = runKekRotateBegin(cfg, in.conf, nil, strings.NewReader(k2Hex+"\n"), &out, &errBuf)
		if code != ExitOK || !strings.Contains(out.String(), "version 2 is pending") {
			t.Fatalf("image begin match = %d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})
}

// TestRemoveDropInReloadsWhenTheFileIsAlreadyGone pins the guarantee on its
// own: a retry after "drop-in removed, reload failed" must still reload
// systemd, independently of restartAndWait's NeedDaemonReload check.
func TestRemoveDropInReloadsWhenTheFileIsAlreadyGone(t *testing.T) {
	dir := t.TempDir()
	unitPath := filepath.Join(dir, "varlatchd.service")
	if err := os.WriteFile(unitPath, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dir, "varlatchd.service.d", "rotation.conf")
	var calls []string
	h := &rotationHost{unitPath: unitPath, dropInPath: dropInPath, unitName: "varlatchd", systemctl: func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}}

	// The drop-in file does not exist (an earlier attempt removed it).
	if err := h.removeDropIn(); err != nil {
		t.Fatalf("removeDropIn: %v", err)
	}
	if len(calls) != 1 || calls[0] != "daemon-reload" {
		t.Fatalf("systemctl calls = %q, want exactly [daemon-reload]", calls)
	}

	// A sibling drop-in in the same directory survives.
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(dropInPath), "other.conf")
	if err := os.WriteFile(other, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if err := h.removeDropIn(); err != nil {
		t.Fatalf("removeDropIn: %v", err)
	}
	if _, err := os.Stat(dropInPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("drop-in still present: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("sibling drop-in removed: %v", err)
	}
	if len(calls) != 1 || calls[0] != "daemon-reload" {
		t.Fatalf("systemctl calls = %q, want exactly [daemon-reload]", calls)
	}

	// A failed reload is reported, so the caller stops before removing root-kek-next.
	h.systemctl = func(args ...string) ([]byte, error) { return []byte("denied"), errors.New("exit status 1") }
	if err := h.removeDropIn(); err == nil {
		t.Fatal("removeDropIn: want an error when daemon-reload fails")
	}

	// In the image there is no systemd: nothing is touched or reloaded.
	t.Setenv(keyenv.ImageMarker, "1")
	calls = nil
	h.systemctl = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	if err := h.removeDropIn(); err != nil || len(calls) != 0 {
		t.Fatalf("in the image: err=%v calls=%q, want nil and none", err, calls)
	}
}
