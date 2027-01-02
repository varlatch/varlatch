// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/doctor"
	"github.com/varlatch/varlatch/go/server/replication"
)

type repStatusJSON struct {
	Running bool `json:"running"`
	replication.Status
}

func TestOfflineReplicaRestoreStartsHeld(t *testing.T) {
	bekPath := filepath.Join(t.TempDir(), "bek.key")
	if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extra := "backup_key_file = " + bekPath + "\nbackup_interval = off\n"
	in := newInstall(t, extra)
	if err := replication.SaveConfig(in.dir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	running := start(t, in)
	var meta struct{ InstallationID string }
	if code := getJSON(t, "http://"+running.addr+"/v1/meta", &meta); code != 200 || meta.InstallationID == "" {
		t.Fatalf("source metadata returned %d and %+v", code, meta)
	}
	var status repStatusJSON
	pollUntil(t, 20*time.Second, "replica base ready", func() bool {
		status = readRepStatusJSON(t, in.conf)
		return status.ChainID != ""
	})
	running.stop(t)
	chain, err := replica.ParseChainID(status.ChainID)
	if err != nil {
		t.Fatal(err)
	}
	spool := replication.NewLeafStore(in.data).SpoolDir()
	base, err := os.ReadFile(filepath.Join(spool, replication.SpoolObjectName(chain, 0)))
	if err != nil {
		t.Fatal(err)
	}
	objects := t.TempDir()
	if err := os.WriteFile(filepath.Join(objects, "b.vltrep"), base, 0o600); err != nil {
		t.Fatal(err)
	}
	target := newInstall(t, extra)
	target.kekFile = in.kekFile
	target.write(t, extra)
	restoreID := replica.RestoreID(chain, 0)
	code, out, errOut := runAdmin(t, "backup", "restore", "--replica-dir", objects, "--chain", chain.String(), "--seq", "0", "--config", target.conf)
	if code != ExitOK || !strings.Contains(out, "from replica "+restoreID) {
		t.Fatalf("offline replica restore = (%d, %q, %q)", code, out, errOut)
	}
	if hold, err := backup.ReadHold(target.data); err != nil || hold == nil || hold.ArchiveID != restoreID {
		t.Fatalf("restore hold: %+v, %v", hold, err)
	}
	restored := start(t, target)
	var again struct{ InstallationID string }
	if code := getJSON(t, "http://"+restored.addr+"/v1/meta", &again); code != 200 || again.InstallationID != meta.InstallationID {
		t.Fatalf("restored metadata returned %d and %+v, want %+v", code, again, meta)
	}
}

func readRepStatusJSON(t *testing.T, conf string) repStatusJSON {
	t.Helper()
	code, out, errOut := runAdmin(t, "replication", "status", "--json", "--config", conf)
	if code != ExitOK {
		t.Fatalf("replication status --json failed (%d): out=%q err=%q", code, out, errOut)
	}
	var st repStatusJSON
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("unmarshal replication status %q: %v", out, err)
	}
	return st
}

func pollUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestReplicationDefaultOffDaemonStartsCreatesNothing(t *testing.T) {
	in := newInstall(t, "")
	// Offline status with no replication.json creates nothing.
	off := readRepStatusJSON(t, in.conf)
	if off.Running || off.Enabled || off.Capture != "off" || off.Reason != replication.ReasonReplicationDisabled {
		t.Fatalf("offline default-off status = %+v", off)
	}
	if _, err := os.Stat(filepath.Join(in.data, "replica")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("offline status created replica dir: %v", err)
	}

	start(t, in)
	live := readRepStatusJSON(t, in.conf)
	if !live.Running || live.Enabled || live.Capture != "off" {
		t.Fatalf("live default-off status = %+v", live)
	}
	if _, err := os.Stat(filepath.Join(in.data, "replica")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("running daemon created replica dir when default off: %v", err)
	}
	code, out, errOut := runAdmin(t, "doctor", "--json", "--config", in.conf)
	if code != ExitOK && code != 1 {
		t.Fatalf("doctor --live --json exit=%d err=%q", code, errOut)
	}
	var rep doctor.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("unmarshal doctor report: %v\n%s", err, out)
	}
	found := false
	for _, c := range rep.Checks {
		if c.ID == "replication" {
			found = true
			if c.Status != doctor.Pass || !strings.Contains(c.Detail, "disabled") {
				t.Fatalf("doctor replication check (default off) = %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("doctor report missing replication check")
	}
}

func TestReplicationLiveCaptureToggleStatusAndDoctor(t *testing.T) {
	bekPath := filepath.Join(t.TempDir(), "bek.key")
	if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, "backup_key_file = "+bekPath+"\n")
	cfgDir := filepath.Dir(in.conf)
	if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	start(t, in)

	// Wait for initial base to complete on the live daemon.
	var st1 repStatusJSON
	pollUntil(t, 15*time.Second, "initial replication base", func() bool {
		st1 = readRepStatusJSON(t, in.conf)
		return st1.Running && st1.Enabled && st1.Capture == "on" && st1.ChainID != ""
	})
	if st1.Shipping != "paused" {
		t.Fatalf("expected shipping=paused without a shipper, got %+v", st1)
	}
	code, textOut, errOut := runAdmin(t, "replication", "status", "--config", in.conf)
	if code != ExitOK || !strings.Contains(textOut, "enabled=true capture=on") {
		t.Fatalf("replication status text = (%d, %q, %q)", code, textOut, errOut)
	}

	// doctor --live --json surfaces replication status and histograms.
	_, docOut, _ := runAdmin(t, "doctor", "--json", "--config", in.conf)
	var docRep doctor.Report
	if err := json.Unmarshal([]byte(docOut), &docRep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if docRep.Facts.Replication == nil || !docRep.Facts.Replication.Enabled || docRep.Facts.Replication.Capture != "on" {
		t.Fatalf("doctor Facts.Replication = %+v", docRep.Facts.Replication)
	}
	if !strings.Contains(docOut, `"captureDuration"`) {
		t.Fatalf("doctor JSON missing captureDuration histogram")
	}

	// Live capture off over control socket, without restarting varlatchd.
	code, out, errOut := runAdmin(t, "replication", "capture", "off", "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "Replication capture: off") {
		t.Fatalf("replication capture off = (%d, %q, %q)", code, out, errOut)
	}
	stOff := readRepStatusJSON(t, in.conf)
	if !stOff.Running || stOff.Capture != "off" || stOff.Shipping != "stopped" || stOff.Reason != replication.ReasonCaptureDisabledByOperator {
		t.Fatalf("status after capture off = %+v", stOff)
	}
	cfgAfterOff, exists, err := replication.LoadConfig(cfgDir)
	if err != nil || !exists || !cfgAfterOff.Enabled || cfgAfterOff.Capture {
		t.Fatalf("replication.json after capture off = (%+v, %v, %v)", cfgAfterOff, exists, err)
	}

	// Live capture on over control socket, without restarting varlatchd: starts a fresh chain.
	code, out, errOut = runAdmin(t, "replication", "capture", "on", "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "Replication capture: on") {
		t.Fatalf("replication capture on = (%d, %q, %q)", code, out, errOut)
	}
	var stOn repStatusJSON
	pollUntil(t, 15*time.Second, "fresh base after live capture on", func() bool {
		stOn = readRepStatusJSON(t, in.conf)
		return stOn.Running && stOn.Capture == "on" && stOn.ChainID != "" && stOn.ChainID != st1.ChainID
	})
}

func TestReplicationDaemonWALHookUnavailable(t *testing.T) {
	restore := storage.SetWALHookFailureForTest(errors.New("injected wal_hook unavailable"))
	defer restore()

	bekPath := filepath.Join(t.TempDir(), "bek.key")
	if err := os.WriteFile(bekPath, []byte(hex.EncodeToString(bytes.Repeat([]byte{0x6b}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, "backup_key_file = "+bekPath+"\n")
	if err := replication.SaveConfig(filepath.Dir(in.conf), replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	start(t, in)

	st := readRepStatusJSON(t, in.conf)
	if !st.Running || !st.Enabled || st.Capture != "off" || st.Shipping != "stopped" || st.Reason != replication.ReasonWALHookUnavailable || !strings.Contains(st.ReasonText, "WAL hook") {
		t.Fatalf("WAL hook unavailable status = %+v", st)
	}
	// Attempting to enable capture live via control socket refuses with wal_hook_unavailable.
	code, _, errOut := runAdmin(t, "replication", "capture", "on", "--config", in.conf)
	if code == ExitOK || !strings.Contains(errOut, replication.ReasonWALHookUnavailable) {
		t.Fatalf("capture on with unavailable WAL hook = (%d, %q), want non-zero with %q", code, errOut, replication.ReasonWALHookUnavailable)
	}
}

// A clean stop and start keep the replica's chain: the writes on both sides of
// it ship as segments of one base, up to the last write before the last stop.
func TestReplicationCleanStopKeepsTheChain(t *testing.T) {
	withFastReplicationTick(t)
	in := newInstall(t, bekConf(t, t.TempDir()))
	if err := replication.SaveConfig(in.dir, replication.Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	run := start(t, in)
	var first repStatusJSON
	pollUntil(t, 20*time.Second, "the first base", func() bool {
		first = readRepStatusJSON(t, in.conf)
		return first.ChainID != ""
	})
	for range 2 {
		commitOnce(t, in)
		run.stop(t)
		run = start(t, in)
		commitOnce(t, in)
		seq := readRepStatusJSON(t, in.conf).LastSeq
		pollUntil(t, 20*time.Second, "a tick after the restart", func() bool {
			st := readRepStatusJSON(t, in.conf)
			return st.Running && st.LastSeq > seq+1
		})
	}
	commitOnce(t, in)
	run.stop(t)

	st, err := replication.NewLeafStore(in.data).LoadState()
	if err != nil || st.ChainID.String() != first.ChainID || st.Broken {
		t.Fatalf("chain after two clean restarts = %s (broken %t, %s), %v; want %s", st.ChainID, st.Broken, st.BrokenReason, err, first.ChainID)
	}
	spool := replication.NewLeafStore(in.data).SpoolDir()
	read := func(seq uint64) []byte {
		b, err := os.ReadFile(filepath.Join(spool, replication.SpoolObjectName(st.ChainID, seq)))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	src := &replica.MemoryObjectSource{BaseBytes: read(0), Segments: map[uint64][]byte{}}
	for seq := uint64(1); seq <= st.LastSeq; seq++ {
		src.Segments[seq] = read(seq)
	}
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	bek, err := replication.LoadBEKFile(cfg.BackupKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := filepath.Join(t.TempDir(), "rebuilt.db")
	if _, err := replica.RebuildChain(src, bek, rebuilt, t.TempDir(), replica.RebuildOptions{Inspector: replication.SQLiteTipInspector{Context: t.Context()}}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile(filepath.Join(in.data, config.DatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, live) {
		t.Fatalf("the chain rebuilds to %d bytes that differ from the stopped database's %d", len(got), len(live))
	}
}

// commitOnce makes the running varlatchd commit.
func commitOnce(t *testing.T, in install) {
	t.Helper()
	code, _, errOut := runAdmin(t, "bootstrap", "--cli-credential", "--config", in.conf)
	if code != ExitOK {
		id := regexp.MustCompile(`idn_[0-9a-z]+`).FindString(errOut)
		code, _, errOut = runAdmin(t, "recover", "--identity", id, "--config", in.conf)
	}
	if code != ExitOK {
		t.Fatalf("no commit: %d, %q", code, errOut)
	}
}
