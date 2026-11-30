// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/kek"
)

// rotationRows counts the pending rows and the Custody Attestations for
// Root KEK version ver.
func rotationRows(t *testing.T, cfg *config.Config, ver int64) (pending, attested int) {
	t.Helper()
	conn, err := openReadOnly(cfg)
	if err != nil || conn == nil {
		t.Fatalf("open database: %v", err)
	}
	defer conn.Close()
	if err := conn.QueryRow(`SELECT COUNT(*) FROM root_kek_versions WHERE state = 'pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type = 'installation.custody_attested' AND json_extract(metadata, '$.keyVersion') = ?`, ver).Scan(&attested); err != nil {
		t.Fatal(err)
	}
	return pending, attested
}

// fakeSystemdHost points kekRotateHost at a unit and drop-in under a test
// directory, with a systemctl that succeeds and starts nothing.
func fakeSystemdHost(t *testing.T, dropInPath string) {
	t.Helper()
	unitPath := filepath.Join(t.TempDir(), "varlatchd.service")
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origHost := kekRotateHost
	t.Cleanup(func() { kekRotateHost = origHost })
	kekRotateHost = func() *rotationHost {
		return &rotationHost{unitPath: unitPath, dropInPath: dropInPath, unitName: "varlatchd",
			systemctl: func(args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "is-active" {
					return nil, errors.New("inactive")
				}
				return nil, nil
			}}
	}
}

// noSystemdHost points kekRotateHost at a host without a unit.
func noSystemdHost(t *testing.T, h *rotationHost) {
	t.Helper()
	origHost := kekRotateHost
	t.Cleanup(func() { kekRotateHost = origHost })
	kekRotateHost = func() *rotationHost {
		cp := *h
		return &cp
	}
}

func loadConfig(t *testing.T, in install) *config.Config {
	t.Helper()
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestKekRotateBeginCrashOrder pins ADR-0066 1b step 1: the escrow copy,
// root-kek-next and the drop-in are on disk before the one transaction that
// inserts the pending row and the attestation, so a crash between the two
// leaves a stray file, never a row for a key that exists nowhere on the host.
func TestKekRotateBeginCrashOrder(t *testing.T) {
	t.Run("crash_at_the_transaction_leaves_files_and_no_row", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		dropInPath := filepath.Join(t.TempDir(), "varlatchd.service.d", "rotation.conf")
		fakeSystemdHost(t, dropInPath)
		escrow := filepath.Join(t.TempDir(), "escrow-v2.key")
		nextPath := cfg.NextRootKEKFile()

		origRunDB := kekRotateRunDB
		t.Cleanup(func() { kekRotateRunDB = origRunDB })
		reached := false
		filesBeforeTx := false
		kekRotateRunDB = func(cfg *config.Config, configPath string, dbArgs []string, stdout, stderr io.Writer) int {
			if len(dbArgs) > 0 && dbArgs[0] == "begin" {
				reached = true
				escrowed, eErr := os.ReadFile(escrow)
				written, nErr := os.ReadFile(nextPath)
				_, dErr := os.Stat(dropInPath)
				filesBeforeTx = eErr == nil && nErr == nil && dErr == nil && bytes.Equal(escrowed, written)
				fmt.Fprintln(stderr, "injected crash before the begin transaction")
				return ExitFailure
			}
			return origRunDB(cfg, configPath, dbArgs, stdout, stderr)
		}

		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code == ExitOK {
			t.Fatalf("begin succeeded through an injected crash: out=%q", out.String())
		}
		if !reached {
			t.Fatalf("begin never reached its transaction: err=%q", errBuf.String())
		}
		if !filesBeforeTx {
			t.Fatal("at begin's transaction, the escrow copy, root-kek-next and the drop-in were not all on disk (ADR-0066 1b step 1)")
		}
		if _, err := os.Stat(nextPath); err != nil {
			t.Fatalf("root-kek-next after the crash: %v, want it on disk", err)
		}
		if _, err := os.Stat(dropInPath); err != nil {
			t.Fatalf("drop-in after the crash: %v, want it on disk", err)
		}
		if pending, attested := rotationRows(t, cfg, 2); pending != 0 || attested != 0 {
			t.Fatalf("after the crash: pending=%d attested=%d, want 0 and 0", pending, attested)
		}

		// Table row 1: abort removes the stray files, then begin again works.
		kekRotateRunDB = origRunDB
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("abort of the stray files = %d err=%q", code, errBuf.String())
		}
		for _, p := range []string{nextPath, dropInPath} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s after abort: %v, want removed", p, err)
			}
		}
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow + ".2"}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin after abort = %d err=%q", code, errBuf.String())
		}
		if pending, attested := rotationRows(t, cfg, 2); pending != 1 || attested != 1 {
			t.Fatalf("after begin: pending=%d attested=%d, want 1 and 1", pending, attested)
		}
	})

	failures := map[string]func(t *testing.T, in install, sysDir string) string{
		"drop_in_write_fails": func(t *testing.T, in install, sysDir string) string {
			blocker := filepath.Join(sysDir, "blocker")
			if err := os.WriteFile(blocker, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(blocker, "rotation.conf")
		},
		"root_kek_next_write_fails": func(t *testing.T, in install, sysDir string) string {
			keysDir := filepath.Dir(in.kekFile)
			if err := os.Chmod(keysDir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(keysDir, 0o700) })
			return filepath.Join(sysDir, "varlatchd.service.d", "rotation.conf")
		},
	}
	for name, breakIt := range failures {
		t.Run(name+"_writes_no_row", func(t *testing.T) {
			in := newInstall(t, "")
			r := start(t, in)
			r.stop(t)
			cfg := loadConfig(t, in)
			dropInPath := breakIt(t, in, t.TempDir())
			fakeSystemdHost(t, dropInPath)

			origRunDB := kekRotateRunDB
			t.Cleanup(func() { kekRotateRunDB = origRunDB })
			reached := false
			kekRotateRunDB = func(cfg *config.Config, configPath string, dbArgs []string, stdout, stderr io.Writer) int {
				if len(dbArgs) > 0 && dbArgs[0] == "begin" {
					reached = true
				}
				return origRunDB(cfg, configPath, dbArgs, stdout, stderr)
			}

			var out, errBuf bytes.Buffer
			if code := runKekRotateBegin(cfg, in.conf, []string{"--out", filepath.Join(t.TempDir(), "escrow")}, nil, &out, &errBuf); code == ExitOK {
				t.Fatalf("begin succeeded although a file write failed: out=%q", out.String())
			}
			if reached {
				t.Fatal("begin ran its transaction although a file write failed")
			}
			if pending, attested := rotationRows(t, cfg, 2); pending != 0 || attested != 0 {
				t.Fatalf("after the failed write: pending=%d attested=%d, want 0 and 0", pending, attested)
			}
		})
	}
}

// TestKekRotateAbortWithSwappedKeyFiles: with a pending row the rotation has
// not switched, so abort must not refuse as "already switched" when the key
// files were swapped by hand (root-kek holds N+1, root-kek-next the active N).
// It aborts, and puts N back in root-kek before removing root-kek-next.
func TestKekRotateAbortWithSwappedKeyFiles(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_s1")
	noSystemdHost(t, &rotationHost{})

	escrow := filepath.Join(t.TempDir(), "escrow")
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("begin = %d err=%q", code, errBuf.String())
	}
	k2 := readKeyHex(t, escrow)
	nextPath := cfg.NextRootKEKFile()
	if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := runKekRotateStatus(cfg, in.conf, []string{"--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("status = %d err=%q", code, errBuf.String())
	}
	var st kek.Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.InFlightVersion != 2 || !st.ActiveFromNext {
		t.Fatalf("status with swapped files = %+v, want in-flight 2 and activeFromNext", st)
	}

	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("abort with swapped files = %d out=%q err=%q, want it to abort", code, out.String(), errBuf.String())
	}
	if strings.Contains(errBuf.String(), "already switched") {
		t.Fatalf("abort claimed the rotation switched: %q", errBuf.String())
	}
	if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k1) {
		t.Fatal("root-kek does not hold the active version 1 after abort")
	}
	if _, err := os.Stat(nextPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root-kek-next after abort: %v, want removed", err)
	}
	if pending, _ := rotationRows(t, cfg, 2); pending != 0 {
		t.Fatalf("pending rows after abort = %d, want 0", pending)
	}
	r = start(t, in)
	assertReadyz(t, r.addr)
	r.stop(t)
}

// TestKekRotateImageBeginRefusesAbortedKey: in the image, abort cannot remove
// /keys/root-kek-next; begin must not register that aborted key again, and
// abort's output says to delete it.
func TestKekRotateImageBeginRefusesAbortedKey(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	nextPath := cfg.NextRootKEKFile()
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(nextPath, old, old); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin = %d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image abort = %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "delete "+nextPath) || !strings.Contains(out.String(), "aborted Root KEK version 2") {
		t.Fatalf("image abort output = %q, want it to say to delete %s", out.String(), nextPath)
	}
	// The deletion runs only once root-kek is checked to hold version 1
	// and root-kek-next to be the file abort read.
	check := assertHostCheck(t, out.String(), cfg.RootKEKFile)
	nextCheck := assertHostCheck(t, out.String(), nextPath)
	// assertHostCheck rewrote it: give it back its pre-abort time.
	if err := os.Chtimes(nextPath, old, old); err != nil {
		t.Fatal(err)
	}
	if wantChain := "  bash -c 'set -o pipefail &&\n    " + check + " &&\n    " + nextCheck + " &&\n    sudo rm " + nextPath + "'\n"; !strings.Contains(out.String(), wantChain) {
		t.Fatalf("image abort output = %q, want the deletion chained after the root-kek and root-kek-next checks %q", out.String(), wantChain)
	}

	// The operator did not delete it: begin refuses the aborted key.
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "aborted key is never registered again") {
		t.Fatalf("image begin with the aborted key = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
	}
	if pending, attested := rotationRows(t, cfg, 2); pending != 0 || attested != 1 {
		t.Fatalf("after the refusal: pending=%d attested=%d, want 0 and 1 (the first begin's)", pending, attested)
	}

	// A freshly made key is accepted.
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(nextPath, fresh, fresh); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin with a fresh key = %d err=%q", code, errBuf.String())
	}
	if pending, _ := rotationRows(t, cfg, 2); pending != 1 {
		t.Fatalf("pending after the fresh begin = %d, want 1", pending)
	}
}

// TestKekRotateFinishLeftoverNew: finish's step (a) goes through the fixed
// name root-kek.new (ADR-0066 1b); a crash between its write and the rename
// leaves it, status reports it, and finish (or abort) removes it.
func TestKekRotateFinishLeftoverNew(t *testing.T) {
	t.Run("finish", func(t *testing.T) {
		in := newInstall(t, "")
		if err := os.Chmod(in.kekFile, 0o400); err != nil {
			t.Fatal(err)
		}
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		k1 := readKeyHex(t, in.kekFile)
		seedTestOrgs(t, in, k1, 1, "org_n1")
		crash := true
		noSystemdHost(t, &rotationHost{afterWriteNew: func() error {
			if crash {
				return errors.New("injected crash after writing root-kek.new")
			}
			return nil
		}})

		escrow := filepath.Join(t.TempDir(), "escrow")
		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin = %d err=%q", code, errBuf.String())
		}
		k2 := readKeyHex(t, escrow)
		r = start(t, in)
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateRun(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("run = %d err=%q", code, errBuf.String())
		}
		r.stop(t)

		newPath := in.kekFile + ".new"
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK {
			t.Fatal("finish succeeded through an injected crash")
		}
		if got := readKeyHex(t, newPath); !bytes.Equal(got, k2) {
			t.Fatal("root-kek.new does not hold version 2")
		}
		if info, err := os.Stat(newPath); err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("root-kek.new mode = %v (%v), want root-kek's 0400", info.Mode().Perm(), err)
		}
		if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k1) {
			t.Fatal("root-kek changed before the rename")
		}
		if tmps, _ := filepath.Glob(filepath.Join(filepath.Dir(in.kekFile), ".root-kek.*")); len(tmps) != 0 {
			t.Fatalf("random temporary files left: %v", tmps)
		}

		out.Reset()
		errBuf.Reset()
		if code := runKekRotateStatus(cfg, in.conf, []string{"--json"}, &out, &errBuf); code != ExitOK {
			t.Fatalf("status = %d err=%q", code, errBuf.String())
		}
		var st kek.Status
		if err := json.Unmarshal(out.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if !st.LeftoverNew || st.NewFile != newPath {
			t.Fatalf("status = %+v, want leftoverNew for %s", st, newPath)
		}
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateStatus(cfg, in.conf, nil, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "leftover:      "+newPath) {
			t.Fatalf("status text = %d %q, want the leftover root-kek.new", code, out.String())
		}

		crash = false
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("finish again = %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("root-kek.new after finish: %v, want removed", err)
		}
		if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
			t.Fatal("root-kek does not hold version 2 after finish")
		}
		if info, err := os.Stat(in.kekFile); err != nil || info.Mode().Perm() != 0o400 {
			t.Fatalf("root-kek mode after finish = %v (%v), want 0400", info.Mode().Perm(), err)
		}
	})

	t.Run("abort", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		noSystemdHost(t, &rotationHost{})
		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", filepath.Join(t.TempDir(), "escrow")}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin = %d err=%q", code, errBuf.String())
		}
		newPath := in.kekFile + ".new"
		if err := os.WriteFile(newPath, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("abort = %d err=%q", code, errBuf.String())
		}
		if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("root-kek.new after abort: %v, want removed", err)
		}
	})
}

// TestKekRotateImageBeginRefusesOut: in the image begin never writes an
// escrow file (the key is made on the host), so --out is refused before
// anything is recorded, never reported as written.
func TestKekRotateImageBeginRefusesOut(t *testing.T) {
	t.Setenv(keyenv.ImageMarker, "1")
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	if err := os.WriteFile(cfg.NextRootKEKFile(), []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	escrow := filepath.Join(t.TempDir(), "escrow")
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow, "--confirm-escrow"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "--out does not apply in the container image") {
		t.Fatalf("image begin --out = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), "Escrow copy written") {
		t.Fatalf("image begin claimed an escrow copy: %q", out.String())
	}
	if _, err := os.Stat(escrow); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("escrow file after the refusal: %v, want none", err)
	}
	if pending, attested := rotationRows(t, cfg, 2); pending != 0 || attested != 0 {
		t.Fatalf("after the refusal: pending=%d attested=%d, want 0 and 0", pending, attested)
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("image begin without --out = %d err=%q", code, errBuf.String())
	}
}

// TestKekRotateBeginLeftoverNew: a root-kek.new left by an interrupted
// finish: begin refuses it in the image (/keys is read-only: removed on the
// host), and removes it, then proceeds, on a host.
func TestKekRotateBeginLeftoverNew(t *testing.T) {
	t.Run("image", func(t *testing.T) {
		t.Setenv(keyenv.ImageMarker, "1")
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		if err := os.WriteFile(cfg.NextRootKEKFile(), []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		newPath := in.kekFile + ".new"
		if err := os.WriteFile(newPath, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := runKekRotateStatus(cfg, in.conf, nil, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "remove it on the host") || strings.Contains(out.String(), "`rotate finish` or `rotate abort` removes it") {
			t.Fatalf("image status = %d %q, want removal on the host", code, out.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "leftover "+newPath) || !strings.Contains(errBuf.String(), "remove it on the host") {
			t.Fatalf("image begin with root-kek.new = %d out=%q err=%q, want a refusal naming it", code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(newPath); err != nil {
			t.Fatalf("root-kek.new after the image refusal: %v, want it left for the host", err)
		}
		if pending, attested := rotationRows(t, cfg, 2); pending != 0 || attested != 0 {
			t.Fatalf("after the refusal: pending=%d attested=%d, want 0 and 0", pending, attested)
		}
		_ = os.Remove(newPath)
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateBegin(cfg, in.conf, []string{"--confirm-escrow"}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("image begin once removed = %d err=%q", code, errBuf.String())
		}
	})

	t.Run("host", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		noSystemdHost(t, &rotationHost{})
		newPath := in.kekFile + ".new"
		if err := os.WriteFile(newPath, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", filepath.Join(t.TempDir(), "escrow")}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("host begin with root-kek.new = %d err=%q, want it removed and begin to proceed", code, errBuf.String())
		}
		if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("root-kek.new after host begin: %v, want removed", err)
		}
		if pending, _ := rotationRows(t, cfg, 2); pending != 1 {
			t.Fatalf("pending after host begin = %d, want 1", pending)
		}
	})
}

// TestKekRotateCopyBackRechecksActiveCanary: finish and abort copy
// root-kek-next over root-kek only if it opens the installation's ACTIVE
// canary when the copy is made, not merely when the command read the status.
func TestKekRotateCopyBackRechecksActiveCanary(t *testing.T) {
	swapNext := func(t *testing.T, path string) func() error {
		return func() error {
			return os.WriteFile(path, []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600)
		}
	}
	noNew := func(t *testing.T, kekFile string) {
		t.Helper()
		if _, err := os.Stat(kekFile + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("root-kek.new: %v, want none", err)
		}
	}

	t.Run("abort", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		k1 := readKeyHex(t, in.kekFile)
		seedTestOrgs(t, in, k1, 1, "org_c1")
		noSystemdHost(t, &rotationHost{})
		escrow := filepath.Join(t.TempDir(), "escrow")
		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin = %d err=%q", code, errBuf.String())
		}
		k2 := readKeyHex(t, escrow)
		nextPath := cfg.NextRootKEKFile()
		// Swapped by hand: root-kek holds the pending 2, root-kek-next the active 1.
		if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k1)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		noSystemdHost(t, &rotationHost{beforeReplacePrimary: swapNext(t, nextPath)})
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "does not hold the active Root KEK version 1") {
			t.Fatalf("abort with root-kek-next replaced before the copy = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k2) {
			t.Fatal("root-kek was replaced by a key that does not open the active canary")
		}
		noNew(t, in.kekFile)
	})

	t.Run("finish", func(t *testing.T) {
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		k1 := readKeyHex(t, in.kekFile)
		seedTestOrgs(t, in, k1, 1, "org_c2")
		noSystemdHost(t, &rotationHost{})
		var out, errBuf bytes.Buffer
		if code := runKekRotateBegin(cfg, in.conf, []string{"--out", filepath.Join(t.TempDir(), "escrow")}, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin = %d err=%q", code, errBuf.String())
		}
		r = start(t, in)
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateRun(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("run = %d err=%q", code, errBuf.String())
		}
		r.stop(t)
		noSystemdHost(t, &rotationHost{beforeReplacePrimary: swapNext(t, cfg.NextRootKEKFile())})
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "does not hold the active Root KEK version 2") {
			t.Fatalf("finish with root-kek-next replaced before the copy = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k1) {
			t.Fatal("root-kek was replaced by a key that does not open the active canary")
		}
		noNew(t, in.kekFile)
	})
}

// TestKekRotateAbortCrashBeforeCopyBack pins the runbook's recovery note: a
// crash after abort's database step and before its copy-back (root-kek-next
// holding the active version) leaves the database idle on the old version
// with root-kek holding the aborted key; abort then refuses (already
// switched) and `rotate finish` copies the active key back.
func TestKekRotateAbortCrashBeforeCopyBack(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	k1 := readKeyHex(t, in.kekFile)
	seedTestOrgs(t, in, k1, 1, "org_x1")
	noSystemdHost(t, &rotationHost{})
	escrow := filepath.Join(t.TempDir(), "escrow")
	var out, errBuf bytes.Buffer
	if code := runKekRotateBegin(cfg, in.conf, []string{"--out", escrow}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("begin = %d err=%q", code, errBuf.String())
	}
	k2 := readKeyHex(t, escrow)
	nextPath := cfg.NextRootKEKFile()
	if err := os.WriteFile(in.kekFile, []byte(hex.EncodeToString(k2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nextPath, []byte(hex.EncodeToString(k1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noSystemdHost(t, &rotationHost{beforeReplacePrimary: func() error { return errors.New("injected crash before the copy-back") }})
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code == ExitOK {
		t.Fatal("abort succeeded through an injected crash")
	}
	if pending, _ := rotationRows(t, cfg, 2); pending != 0 {
		t.Fatalf("pending rows after the crash = %d, want 0 (abort's database step done)", pending)
	}
	noSystemdHost(t, &rotationHost{})
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "already switched") {
		t.Fatalf("abort again = %d out=%q err=%q, want the already-switched refusal", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("finish = %d out=%q err=%q, want it to copy version 1 back", code, out.String(), errBuf.String())
	}
	if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k1) {
		t.Fatal("root-kek does not hold the active version 1 after finish")
	}
	if _, err := os.Stat(nextPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root-kek-next after finish: %v, want removed", err)
	}
	r = start(t, in)
	assertReadyz(t, r.addr)
	r.stop(t)
}

// TestKekRotateInternalDBRefusedFromCLI: `admin kek rotate _db ...` records
// rows and attestations without escrow or key files; the CLI refuses it unless
// runRotateDB's privilege drop started it.
func TestKekRotateInternalDBRefusedFromCLI(t *testing.T) {
	in := newInstall(t, "")
	r := start(t, in)
	r.stop(t)
	cfg := loadConfig(t, in)
	conn, err := openReadOnly(cfg)
	if err != nil || conn == nil {
		t.Fatalf("open database: %v", err)
	}
	var instID string
	if err := conn.QueryRow("SELECT id FROM installation LIMIT 1").Scan(&instID); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	canary, err := envelope.NewCanary(envelope.GenerateKey(), instID)
	if err != nil {
		t.Fatal(err)
	}
	canaryJSON, _ := json.Marshal(canary)
	args := []string{"kek", "rotate", "_db", "begin", "--version", strconv.Itoa(2), "--canary", string(canaryJSON), "--custody-method", "copy", "--config", in.conf}

	t.Setenv(kekRotateInternalEnv, "")
	var out, errBuf bytes.Buffer
	if code := Admin(args, &out, &errBuf); code != 64 || !strings.Contains(errBuf.String(), "internal command") {
		t.Fatalf("_db from the CLI = %d err=%q, want 64 naming an internal command", code, errBuf.String())
	}
	if pending, attested := rotationRows(t, cfg, 2); pending != 0 || attested != 0 {
		t.Fatalf("after the refusal: pending=%d attested=%d, want 0 and 0", pending, attested)
	}

	// The privilege drop's child carries the marker and is served.
	t.Setenv(kekRotateInternalEnv, "1")
	out.Reset()
	errBuf.Reset()
	if code := Admin(args, &out, &errBuf); code != ExitOK {
		t.Fatalf("_db with the internal marker = %d err=%q", code, errBuf.String())
	}
	if pending, attested := rotationRows(t, cfg, 2); pending != 1 || attested != 1 {
		t.Fatalf("with the marker: pending=%d attested=%d, want 1 and 1", pending, attested)
	}
}

// assertHostCheck finds the printed salted check of path and runs it in
// bash, the way the printed command runs it (`bash -c 'set -o pipefail &&
// ...'`): it passes on the file and fails once the file changes.
func assertHostCheck(t *testing.T, out, path string) string {
	t.Helper()
	return assertHostCheckWord(t, out, hostWord(path), path)
}

// assertHostCheckWord finds the printed salted check of the shell word
// word (a path, or "$t" for finish's staged copy) and checks it against the
// file at path: the digest is SHA-256(salt || the file), never a bare hash,
// and the check, run in bash on path, passes on the file and fails once the
// file changes. It returns the check as printed.
func assertHostCheckWord(t *testing.T, out, word, path string) string {
	t.Helper()
	re := regexp.MustCompile(`\{ printf %s ([A-Z2-7]{26}); sudo cat ` + regexp.QuoteMeta(word) + `; \} \| sha256sum \| grep -q "\^([0-9a-f]{64}) "`)
	m := re.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("output = %q, want a salted sha256sum check of %s", out, word)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte(m[1]), raw...))
	if hex.EncodeToString(sum[:]) != m[2] {
		t.Fatalf("printed digest %s is not SHA-256(salt || %s)", m[2], path)
	}
	plain := sha256.Sum256(raw)
	if strings.Contains(out, hex.EncodeToString(plain[:])) {
		t.Fatal("output carries a bare SHA-256 of the key file")
	}
	line := strings.ReplaceAll(m[0], "sudo ", "")
	line = "set -o pipefail && " + strings.Replace(line, "cat "+word+";", "cat "+hostWord(path)+";", 1)
	if b, err := exec.Command("bash", "-c", line).CombinedOutput(); err != nil {
		t.Fatalf("check %q failed on the verified file: %v %s", line, err, b)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("bash", "-c", line).Run(); err == nil {
		t.Fatalf("check %q passed on a changed file", line)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return m[0]
}

// TestKekRotateFinishRefusesWhenNeitherFileHoldsActive: after the switch,
// root-kek-next replaced by a key that is not the active version (and
// root-kek still on the retired one) leaves no file holding the active key.
// finish then refuses and removes nothing: not the drop-in, not
// root-kek-next, not root-kek; in the image it prints no host commands.
func TestKekRotateFinishRefusesWhenNeitherFileHoldsActive(t *testing.T) {
	switched := func(t *testing.T, image bool) (install, *config.Config, []byte, string) {
		t.Helper()
		in := newInstall(t, "")
		r := start(t, in)
		r.stop(t)
		cfg := loadConfig(t, in)
		k1 := readKeyHex(t, in.kekFile)
		seedTestOrgs(t, in, k1, 1, "org_n1")
		dropInPath := filepath.Join(t.TempDir(), "varlatchd.service.d", "rotation.conf")
		fakeSystemdHost(t, dropInPath)
		var out, errBuf bytes.Buffer
		args := []string{"--out", filepath.Join(t.TempDir(), "escrow")}
		if image {
			if err := os.WriteFile(cfg.NextRootKEKFile(), []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			args = []string{"--confirm-escrow"}
		}
		if code := runKekRotateBegin(cfg, in.conf, args, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("begin = %d err=%q", code, errBuf.String())
		}
		r = start(t, in)
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateRun(cfg, in.conf, nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("run = %d err=%q", code, errBuf.String())
		}
		r.stop(t)
		// root-kek-next changes after the operator checked it.
		if err := os.WriteFile(cfg.NextRootKEKFile(), []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return in, cfg, k1, dropInPath
	}

	t.Run("host", func(t *testing.T) {
		in, cfg, k1, dropInPath := switched(t, false)
		if _, err := os.Stat(dropInPath); err != nil {
			t.Fatalf("drop-in before finish: %v, want it on disk", err)
		}
		changed, err := os.ReadFile(cfg.NextRootKEKFile())
		if err != nil {
			t.Fatal(err)
		}
		// A root-kek.new left by an interrupted finish may be the one copy
		// of the active key: a refusal keeps it and names it.
		newPath := in.kekFile + ".new"
		staged := []byte("staged copy\n")
		if err := os.WriteFile(newPath, staged, 0o400); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "neither") || !strings.Contains(errBuf.String(), "holds the active Root KEK version 2; nothing was removed") || !strings.Contains(errBuf.String(), "from your escrow") || !strings.Contains(errBuf.String(), newPath+", left by an interrupted finish, was kept") {
			t.Fatalf("finish with neither file holding version 2 = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		kept := func(what string) {
			t.Helper()
			if _, err := os.Stat(dropInPath); err != nil {
				t.Fatalf("drop-in after %s: %v, want it kept", what, err)
			}
			if got, err := os.ReadFile(cfg.NextRootKEKFile()); err != nil || !bytes.Equal(got, changed) {
				t.Fatalf("root-kek-next after %s: err=%v, want it kept unchanged", what, err)
			}
			if got := readKeyHex(t, in.kekFile); !bytes.Equal(got, k1) {
				t.Fatalf("root-kek changed by %s", what)
			}
			if got, err := os.ReadFile(newPath); err != nil || !bytes.Equal(got, staged) {
				t.Fatalf("root-kek.new after %s: err=%v, want the staged copy kept", what, err)
			}
		}
		kept("finish's refusal")
		// abort's idle cleanup must not remove root-kek-next either.
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "holds the active Root KEK version 2; nothing was removed") {
			t.Fatalf("abort with neither file holding version 2 = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		kept("abort's refusal")
	})

	t.Run("image", func(t *testing.T) {
		t.Setenv(keyenv.ImageMarker, "1")
		in, cfg, _, _ := switched(t, true)
		var out, errBuf bytes.Buffer
		if code := runKekRotateFinish(cfg, in.conf, []string{"--confirm-no-offhost-backup"}, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "holds the active Root KEK version 2; nothing was removed") {
			t.Fatalf("image finish with neither file holding version 2 = %d out=%q err=%q, want a refusal", code, out.String(), errBuf.String())
		}
		if strings.Contains(out.String(), "rm ") || strings.Contains(out.String(), "install ") {
			t.Fatalf("image finish printed host commands despite the refusal: %q", out.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := runKekRotateAbort(cfg, in.conf, nil, &out, &errBuf); code == ExitOK || !strings.Contains(errBuf.String(), "holds the active Root KEK version 2; nothing was removed") || strings.Contains(out.String(), "rm ") {
			t.Fatalf("image abort with neither file holding version 2 = %d out=%q err=%q, want a refusal and no host commands", code, out.String(), errBuf.String())
		}
	})
}
