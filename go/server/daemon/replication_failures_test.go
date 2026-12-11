// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/replication"
)

func TestReplicationErrorsNeverStopServing(t *testing.T) {
	t.Run("truncated_spool_json", func(t *testing.T) {
		in := newInstall(t, "")
		if err := replication.SaveConfig(filepath.Dir(in.conf), replication.Config{Enabled: true, Capture: true}); err != nil {
			t.Fatal(err)
		}
		spoolDir := filepath.Join(in.data, "replica", "spool")
		if err := os.MkdirAll(spoolDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(spoolDir, "spool.json"), []byte(`{"formatVersion":1`), 0o600); err != nil {
			t.Fatal(err)
		}
		r := start(t, in)
		// API serves normally.
		resp, err := http.Get("http://" + r.addr + "/health")
		if err != nil {
			t.Fatalf("GET /health failed: %v", err)
		}
		_ = resp.Body.Close()

		// Status reports unavailable + reason in both JSON and text.
		st := readRepStatusJSON(t, in.conf)
		if !st.Running || st.Capture != "off" || st.Shipping != "stopped" || st.Reason != replicationReasonUnavailable || !strings.Contains(st.ReasonText, "spool.json") {
			t.Fatalf("JSON status = %+v, want replication_unavailable citing spool.json", st)
		}
		if !slices.Contains(st.Degraded, "unavailable") {
			t.Fatalf("service startup failure lacked an unavailable health warning: %+v", st)
		}
		code, out, errOut := runAdmin(t, "replication", "status", "--config", in.conf)
		if code != ExitOK || !strings.Contains(out, "replication: unavailable") || !strings.Contains(out, "spool.json") {
			t.Fatalf("text status = (%d, %q, %q)", code, out, errOut)
		}
	})

	t.Run("unreadable_or_corrupt_replication_json", func(t *testing.T) {
		in := newInstall(t, "")
		repPath := filepath.Join(filepath.Dir(in.conf), replication.ConfigFileName)
		if err := os.WriteFile(repPath, []byte(`{broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		r := start(t, in)
		resp, err := http.Get("http://" + r.addr + "/health")
		if err != nil {
			t.Fatalf("GET /health failed: %v", err)
		}
		_ = resp.Body.Close()

		st := readRepStatusJSON(t, in.conf)
		if !st.Running || st.Capture != "off" || st.Reason != replicationReasonUnavailable || !strings.Contains(st.ReasonText, "replication.json") {
			t.Fatalf("JSON status = %+v, want replication_unavailable citing replication.json", st)
		}
		code, out, errOut := runAdmin(t, "replication", "status", "--config", in.conf)
		if code != ExitOK || !strings.Contains(out, "replication: unavailable") || !strings.Contains(out, "replication.json") {
			t.Fatalf("text status = (%d, %q, %q)", code, out, errOut)
		}
	})
}

func TestCaptureConfigOwnershipAndReload(t *testing.T) {
	bekPath := filepath.Join(t.TempDir(), "bek.key")
	if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bytes.Repeat([]byte{0x52}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, "backup_key_file = "+bekPath+"\n")
	cfgDir := filepath.Dir(in.conf)
	repPath := filepath.Join(cfgDir, replication.ConfigFileName)
	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	start(t, in)

	// Record the preserveFileOwner call through the daemon seam while preserving real behavior.
	var sawOwnerInfo fs.FileInfo
	origPreserve := repPreserveOwner
	repPreserveOwner = func(src fs.FileInfo, dst *os.File) error {
		sawOwnerInfo = src
		return origPreserve(src, dst)
	}
	t.Cleanup(func() { repPreserveOwner = origPreserve })

	code, out, errOut := runAdmin(t, "replication", "capture", "off", "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "Replication capture: off") {
		t.Fatalf("capture off = (%d, %q, %q)", code, out, errOut)
	}
	if sawOwnerInfo == nil {
		t.Fatalf("capture off did not pass existing file owner info to preserveFileOwner")
	}
	fi, err := os.Stat(repPath)
	if err != nil {
		t.Fatalf("stat replication.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("replication.json mode = %o, want 0600", fi.Mode().Perm())
	}
	gotStat := fi.Sys().(*syscall.Stat_t)
	dataStat := mustStatSys(t, in.data)
	if gotStat.Uid != dataStat.Uid || gotStat.Gid != dataStat.Gid {
		t.Fatalf("replication.json owner = %d:%d, want service owner %d:%d", gotStat.Uid, gotStat.Gid, dataStat.Uid, dataStat.Gid)
	}
	// _reload succeeded live.
	st := readRepStatusJSON(t, in.conf)
	if !st.Running || st.Capture != "off" || st.Reason != replication.ReasonCaptureDisabledByOperator {
		t.Fatalf("post-capture-off status = %+v", st)
	}

	// Simulate root creating replication.json over a service-owned data directory:
	// replicationTargetOwner must select the data directory's owner so the service user can read it at 0600.
	origEUID := repGeteuid
	repGeteuid = func() int { return 0 }
	t.Cleanup(func() { repGeteuid = origEUID })
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	target := replicationTargetOwner(cfg, nil)
	if target == nil || statOwner(target) != int(dataStat.Uid) {
		t.Fatalf("root-created target owner = %v, want dataDir uid %d", target, dataStat.Uid)
	}
}

func mustStatSys(t *testing.T, p string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t)
}

func TestFailedCaptureRestoresPreviousFile(t *testing.T) {
	restore := storage.SetWALHookFailureForTest(errors.New("injected wal_hook unavailable"))
	defer restore()

	bekPath := filepath.Join(t.TempDir(), "bek.key")
	if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bytes.Repeat([]byte{0x6b}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, "backup_key_file = "+bekPath+"\n")
	cfgDir := filepath.Dir(in.conf)
	repPath := filepath.Join(cfgDir, replication.ConfigFileName)
	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(repPath, 0o640); err != nil {
		t.Fatal(err)
	}
	beforeBytes, err := os.ReadFile(repPath)
	if err != nil {
		t.Fatal(err)
	}
	start(t, in)

	code, _, errOut := runAdmin(t, "replication", "capture", "on", "--config", in.conf)
	if code == ExitOK || !strings.Contains(errOut, replication.ReasonWALHookUnavailable) {
		t.Fatalf("capture on with unavailable WAL hook = (%d, %q), want failure with %q", code, errOut, replication.ReasonWALHookUnavailable)
	}
	afterBytes, err := os.ReadFile(repPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("failed capture on did not restore replication.json: got %q, want %q", string(afterBytes), string(beforeBytes))
	}
	fi, err := os.Stat(repPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("failed capture on did not restore mode: got %o, want 0640", fi.Mode().Perm())
	}
}

func TestCaptureOffDisabledErrorsAndCreatesNoFile(t *testing.T) {
	t.Run("absent_replication_json", func(t *testing.T) {
		in := newInstall(t, "")
		repPath := filepath.Join(filepath.Dir(in.conf), replication.ConfigFileName)
		code, _, errOut := runAdmin(t, "replication", "capture", "off", "--config", in.conf)
		if code == ExitOK || !strings.Contains(errOut, "not enabled") {
			t.Fatalf("capture off (absent) = (%d, %q), want non-zero with 'not enabled'", code, errOut)
		}
		if _, err := os.Stat(repPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("capture off created replication.json when absent: %v", err)
		}
	})

	t.Run("disabled_replication_json", func(t *testing.T) {
		in := newInstall(t, "")
		cfgDir := filepath.Dir(in.conf)
		repPath := filepath.Join(cfgDir, replication.ConfigFileName)
		if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: false, Capture: false}); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(repPath)
		code, _, errOut := runAdmin(t, "replication", "capture", "off", "--config", in.conf)
		if code == ExitOK || !strings.Contains(errOut, "not enabled") {
			t.Fatalf("capture off (disabled) = (%d, %q), want non-zero with 'not enabled'", code, errOut)
		}
		after, _ := os.ReadFile(repPath)
		if !bytes.Equal(before, after) {
			t.Fatalf("capture off modified disabled replication.json")
		}
	})
}
