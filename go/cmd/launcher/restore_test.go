// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
	"github.com/varlatch/varlatch/go/server/db"
)

func buildVarlatchdForTest(t *testing.T, outDir, name, version string, tags []string) []byte {
	t.Helper()
	out := filepath.Join(outDir, name)
	args := []string{"build", "-trimpath"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, " "))
	}
	args = append(args,
		"-ldflags", "-X github.com/varlatch/varlatch/go/lib/buildinfo.Version="+version,
		"-o", out,
		"../varlatchd",
	)
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v failed: %v\n%s", args, err, string(b))
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func randomHexKey(t *testing.T) string {
	t.Helper()
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf[:])
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitHTTP200(t *testing.T, url string, timeout time.Duration) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for HTTP 200 from %s (last error: %v)", url, lastErr)
}

func makeIrreversibleStagedReleaseDir(t *testing.T, runtimeDir, dirName, version, prevVersion string, prevSchema, schema int64, varlatchdBytes, varlatchBytes []byte) string {
	t.Helper()
	dir := filepath.Join(runtimeDir, dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if varlatchdBytes == nil {
		varlatchdBytes = []byte("#!/bin/sh\necho varlatchd-" + version + "\n")
	}
	if varlatchBytes == nil {
		varlatchBytes = []byte("#!/bin/sh\necho varlatch-" + version + "\n")
	}
	manifest, err := release.NewManifest(version, release.Declaration{
		SchemaVersion:      schema,
		CompatibleFrom:     schema,
		RollbackSafe:       false,
		Previous:           &release.Previous{Version: prevVersion, SchemaVersion: prevSchema},
		EndsRollbackWindow: true,
	})
	if err != nil {
		t.Fatalf("NewManifest(%s): %v", version, err)
	}
	manifestBytes, err := manifest.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	arch := runtime.GOARCH
	files := map[string][]byte{
		release.ManifestAsset:                     manifestBytes,
		"varlatchd-" + version + "-linux-" + arch: varlatchdBytes,
		"varlatch-" + version + "-linux-" + arch:  varlatchBytes,
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	var sumsBuf strings.Builder
	for _, n := range names {
		fmt.Fprintf(&sumsBuf, "%s  %s\n", sha256Hex(files[n]), n)
	}
	write := func(name string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("varlatchd", varlatchdBytes, 0o555)
	write("varlatch", varlatchBytes, 0o555)
	write(release.ManifestAsset, manifestBytes, 0o444)
	write("SHA256SUMS", []byte(sumsBuf.String()), 0o444)
	write("UNSIGNED", []byte("unsigned development build\n"), 0o444)
	return dir
}

// setupRestoreUnitFixture creates a managed-mode installation that has already
// committed an irreversible upgrade 0.60.0 -> 0.61.0 with snapshot op-irr-1.
func setupRestoreUnitFixture(t *testing.T, floor string) (seedFixture, *dataDirHandle, *fakeEngine, string) {
	t.Helper()
	fx := makeSeedFixture(t, "0.60.0", false, []byte("#!/bin/sh\nexit 0\n"), []byte("#!/bin/sh\nexit 0\n"))
	fx.paths.LauncherVersion = "0.60.0"
	fx.paths.CheckRuntimeVolume = okRuntimeCheck
	fx.paths.ProbeLandlock = okSandboxProbe
	fx.paths.StubExeOverride = os.Args[0]
	fx.paths.HealthSocketOverride = filepath.Join(shortTempDir(t), "no-launcher.sock")
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	// Publish 0.60.0 (from) and 0.61.0 (current) into runtime/releases/.
	seed060, err := verifySeed(fx.paths, "")
	if err != nil {
		t.Fatal(err)
	}
	rel060, err := publishSeedToRuntime(fx.paths, seed060)
	if err != nil {
		t.Fatal(err)
	}
	staged61 := makeIrreversibleStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61", "0.61.0", "0.60.0", 18, 19, nil, nil)
	ver61, err := verifyStagedReleaseDir(fx.paths, staged61, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ver61.Close()
	rel061, err := publishReleaseToRuntime(fx.paths, staged61, ver61)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(staged61)

	// Write kept pre-upgrade snapshot in runtime/snapshots/op-irr-1/snapshot.vltbak.
	sourceOpID := "op-irr-1"
	snapBytes := []byte("fake-encrypted-pre-upgrade-snapshot-0.60.0")
	snapSHA := sha256Hex(snapBytes)
	snapDir := filepath.Join(fx.paths.RuntimeDir, "snapshots", sourceOpID)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "snapshot.vltbak"), snapBytes, 0o400); err != nil {
		t.Fatal(err)
	}

	if floor == "" {
		floor = BuiltinMinimumFloor
	}
	rec := &Record{
		Format:   RecordFormat,
		Launcher: fx.paths.LauncherVersion,
		Current:  rel061,
		Previous: rel060,
		PreviousSnapshot: &PairSnapshot{
			OperationID: sourceOpID,
			ArchiveID:   "arc_pre_060",
			SHA256:      snapSHA,
			Class:       OpClassIrreversible,
		},
		Floor: floor,
		LastOperation: &CompletedOperation{
			ID:                sourceOpID,
			Kind:              OpKindUpgrade,
			Class:             OpClassIrreversible,
			From:              "0.60.0",
			To:                "0.61.0",
			FloorBefore:       BuiltinMinimumFloor,
			FloorAfter:        floor,
			Outcome:           "committed",
			SnapshotArchiveID: "arc_pre_060",
			SnapshotSHA256:    snapSHA,
			SnapshotPath:      snapshotRelPath(sourceOpID),
			StartedAt:         "2026-12-09T08:00:00Z",
			FinishedAt:        "2026-12-09T08:01:00Z",
		},
		SeenOperations: []string{sourceOpID},
	}
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
		t.Fatal(err)
	}

	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dh.Close() })

	eng := newFakeEngine()
	eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
		var st schemaStatusReport
		st.Binary.SchemaVersion = 18
		st.Binary.CompatibleFrom = 18
		st.Database = &struct {
			SchemaVersion    int64  `json:"schemaVersion"`
			CompatibleFrom   int64  `json:"compatibleFrom"`
			CreatedByRelease string `json:"createdByRelease"`
			UpdatedByRelease string `json:"updatedByRelease"`
		}{SchemaVersion: 18, CompatibleFrom: 18}
		st.Opens = true
		st.KeyRotationStatus = "idle"
		return st, nil
	}
	fx.paths.Engine = eng
	return fx, dh, eng, sourceOpID
}

// TestRestoreEndToEndRealVarlatchd proves the full real end-to-end flow:
//  1. Adopt real 0.60.0 (schema 19), start it, record a pre-upgrade custody attestation.
//  2. Upgrade irreversibly to real 0.61.0 (g6fixture+g6unsafe, schema 20, compatibleFrom=20).
//  3. Record a post-upgrade custody attestation on 0.61.0 and confirm fast-path rollback
//     refuses with `launcher restore <opID>`.
//  4. Stop 0.61.0, run `launcher restore <opID>` (real sandboxed 0.60.0 `admin backup restore`).
//  5. Start the container from the rewritten record -> 0.60.0 serves the restored schema-19
//     database (pre-upgrade attestation present, post-upgrade attestation reverted,
//     restore-hold active, 0.61.0 in undone, floor unchanged).
func TestRestoreEndToEndRealVarlatchd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real varlatchd e2e test in -short mode")
	}
	if probe := probeLandlock(sandboxPolicy{}); !probe.Available || probe.ABI < requiredLandlockABI {
		t.Skipf("Landlock ABI %d unavailable on this host (%s)", requiredLandlockABI, probe.Reason)
	}

	binDir := t.TempDir()
	varlatchBytes := buildRealVarlatchForTests(t)
	v60Bytes := buildVarlatchdForTest(t, binDir, "varlatchd-0.60.0", "0.60.0", nil)
	v61Bytes := buildVarlatchdForTest(t, binDir, "varlatchd-0.61.0", "0.61.0", []string{"g6fixture", "g6unsafe"})

	fx := makeSeedFixture(t, "0.60.0", false, v60Bytes, varlatchBytes)
	fx.paths.LauncherVersion = "0.60.0"
	fx.paths.MinFloor = BuiltinMinimumFloor
	fx.paths.CheckRuntimeVolume = okRuntimeCheck
	fx.paths.StubExeOverride = os.Args[0]
	fx.paths.StopGrace = 5 * time.Second
	fx.paths.ChannelStartTimeout = 15 * time.Second
	fx.paths.HealthSocketOverride = filepath.Join(shortTempDir(t), "launcher.sock")
	t.Setenv("SQLITE_TMPDIR", fx.paths.DataDir)

	// Rewrite seed release.json to declare current db.SchemaVersion cleanly.
	arch := runtime.GOARCH
	m60, err := release.NewManifest("0.60.0", release.Declaration{
		SchemaVersion:      db.SchemaVersion,
		CompatibleFrom:     db.CompatibleFrom,
		RollbackSafe:       true,
		Previous:           &release.Previous{Version: "0.59.0", SchemaVersion: db.SchemaVersion},
		EndsRollbackWindow: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	m60Bytes, err := m60.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(fx.paths.SeedDir, "release.json"), 0o644)
	if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, "release.json"), m60Bytes, 0o444); err != nil {
		t.Fatal(err)
	}
	seedSums := releasetest.SeedSums("0.60.0", map[string][]byte{
		"release.json":                   m60Bytes,
		"varlatchd-0.60.0-linux-" + arch: v60Bytes,
		"varlatch-0.60.0-linux-" + arch:  varlatchBytes,
	})
	_ = os.Chmod(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"), 0o644)
	if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"), seedSums, 0o444); err != nil {
		t.Fatal(err)
	}

	// Write real keys and varlatchd.conf.
	rootKEKPath := filepath.Join(fx.paths.KeysDir, "root-kek")
	backupKeyPath := filepath.Join(fx.paths.KeysDir, "backup-key")
	if err := os.WriteFile(rootKEKPath, []byte(randomHexKey(t)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupKeyPath, []byte(randomHexKey(t)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	listenAddr := reserveLoopbackAddr(t)
	confText := fmt.Sprintf("listen = %s\npublic_url = http://%s\ndata_dir = %s\nroot_kek_file = %s\nbackup_key_file = %s\nbackup_interval = off\nreleases = managed\n",
		listenAddr, listenAddr, fx.paths.DataDir, rootKEKPath, backupKeyPath)
	if err := os.WriteFile(fx.paths.ConfPath, []byte(confText), 0o640); err != nil {
		t.Fatal(err)
	}

	// Adopt 0.60.0.
	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dh.Close()

	rec, refusal := performAdoption(fx.paths, fx.paths.ConfPath, "new", dh, newLogger(io.Discard))
	if refusal != nil {
		t.Fatalf("adoption refused: %+v", refusal)
	}

	// Helper to run a sandboxed admin command against a recorded release.
	realEng := &realOpEngine{paths: fx.paths, confPath: fx.paths.ConfPath, dataDir: dh, log: newLogger(io.Discard)}
	realSnap := &trustedBackupSnapshotter{engine: realEng}
	serveArgs := []string{"serve", "--config", fx.paths.ConfPath}
	starter := &realChildStarter{paths: fx.paths, serveArgs: serveArgs, log: newLogger(io.Discard)}

	// Start 0.60.0 held and open it so SQLite initializes its schema-19 DB.
	child60, err := starter.StartHeld(rec.Current, rec.Floor, 0, false)
	if err != nil {
		t.Fatalf("starting 0.60.0: %v", err)
	}
	ctxReady, cancelReady := context.WithTimeout(context.Background(), 15*time.Second)
	rep60, err := child60.WaitReady(ctxReady)
	cancelReady()
	if err != nil {
		child60.Stop(fx.paths.StopGrace)
		t.Fatalf("0.60.0 WaitReady: %v", err)
	}
	if rep60.Version != "0.60.0" || rep60.SchemaVersion != db.SchemaVersion {
		child60.Stop(fx.paths.StopGrace)
		t.Fatalf("unexpected 0.60.0 ready report: %+v", rep60)
	}
	if err := child60.Open(nil); err != nil {
		child60.Stop(fx.paths.StopGrace)
		t.Fatalf("0.60.0 Open: %v", err)
	}
	waitHTTP200(t, "http://"+listenAddr+"/readyz", 10*time.Second)

	// Record a pre-upgrade custody attestation for root-kek while 0.60.0 serves.
	if _, err := realEng.runVarlatchdAdmin(context.Background(), rec.Current, rec.Floor, 15*time.Second,
		"admin", "custody", "attest", "--key", "root-kek", "--method", "copy"); err != nil {
		child60.Stop(fx.paths.StopGrace)
		t.Fatalf("pre-upgrade custody attest root-kek: %v", err)
	}

	// Stage irreversible 0.61.0 (schema = db.SchemaVersion+1, compatibleFrom = db.SchemaVersion+1, rollbackSafe = false).
	staged61 := makeIrreversibleStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-61-e2e", "0.61.0", "0.60.0",
		db.SchemaVersion, db.SchemaVersion+1, v61Bytes, varlatchBytes)

	// Run the real irreversible upgrade 0.60.0 -> 0.61.0!
	upPaths := fx.paths
	setAcceptEnv(&upPaths, "0.61.0")
	// Real KillAllOtherProcesses uses kill(-1, SIGKILL) only when PID 1; in test
	// process (not PID 1) it skips kill(-1). Still ensure KillOtherProcesses is a no-op.
	upPaths.KillOtherProcesses = func(int) error { return nil }
	realEng.paths = upPaths

	machine := newOpMachine(upPaths, upPaths.ConfPath, "0.60.0", dh, realEng, realSnap, starter, nil, newLogger(io.Discard))
	upgradeOpID := "op-e2e-irr-61"
	child61, recAfterUp, err := machine.RunUpgrade(context.Background(), child60, StartUpgradeRequest{
		OperationID:   upgradeOpID,
		RequestID:     "req-e2e-irr-61",
		RequestSHA256: sha256Hex([]byte("req-e2e-irr-61")),
		ReleaseDir:    staged61,
	})
	if err != nil {
		t.Fatalf("real irreversible upgrade 0.60.0 -> 0.61.0 failed: %v", err)
	}
	waitHTTP200(t, "http://"+listenAddr+"/readyz", 10*time.Second)

	if recAfterUp.Current.Version != "0.61.0" || recAfterUp.Previous == nil || recAfterUp.Previous.Version != "0.60.0" {
		child61.Stop(fx.paths.StopGrace)
		t.Fatalf("unexpected record after upgrade: current=%v prev=%v", recAfterUp.Current, recAfterUp.Previous)
	}
	if recAfterUp.PreviousSnapshot == nil || recAfterUp.PreviousSnapshot.OperationID != upgradeOpID || recAfterUp.PreviousSnapshot.Class != OpClassIrreversible {
		child61.Stop(fx.paths.StopGrace)
		t.Fatalf("unexpected previousSnapshot: %+v", recAfterUp.PreviousSnapshot)
	}

	// Write a post-upgrade change on 0.61.0 (custody attest for backup-key)
	// that MUST disappear after restoring the pre-upgrade snapshot.
	if _, err := realEng.runVarlatchdAdmin(context.Background(), recAfterUp.Current, recAfterUp.Floor, 15*time.Second,
		"admin", "custody", "attest", "--key", "backup-key", "--method", "copy"); err != nil {
		child61.Stop(fx.paths.StopGrace)
		t.Fatalf("post-upgrade custody attest backup-key: %v", err)
	}

	// Confirm fast-path rollback refuses and points to `launcher restore <opID>`.
	_, _, rbErr := machine.RunRollback(context.Background(), child61, StartRollbackRequest{
		OperationID:   "op-e2e-rb-refused",
		RequestID:     "req-e2e-rb-refused",
		RequestSHA256: sha256Hex([]byte("req-e2e-rb-refused")),
	})
	if rbErr == nil || !strings.Contains(rbErr.Error(), "launcher restore "+upgradeOpID) {
		child61.Stop(fx.paths.StopGrace)
		t.Fatalf("expected rollback refusal naming `launcher restore %s`, got: %v", upgradeOpID, rbErr)
	}

	// Stop 0.61.0 (container stopped) before running `launcher restore <opID>`.
	child61.Stop(fx.paths.StopGrace)

	var restoreOut, restoreErr bytes.Buffer
	code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, upgradeOpID}, fx.paths, &restoreOut, &restoreErr)
	if code != exitOK {
		t.Fatalf("launcher restore exited %d\nstdout:\n%s\nstderr:\n%s", code, restoreOut.String(), restoreErr.String())
	}
	if !strings.Contains(restoreOut.String(), "Restored 0.60.0 (was 0.61.0)") ||
		!strings.Contains(restoreOut.String(), "docker compose up -d") ||
		!strings.Contains(restoreOut.String(), "Deploy or Redeploy") ||
		!strings.Contains(restoreOut.String(), "admin restore resume") {
		t.Fatalf("unexpected launcher restore stdout:\n%s", restoreOut.String())
	}
	if !strings.Contains(restoreErr.String(), `"event":"launcher.restore"`) ||
		!strings.Contains(restoreErr.String(), `"opId":"`+upgradeOpID+`"`) ||
		!strings.Contains(restoreErr.String(), `"from":"0.61.0"`) ||
		!strings.Contains(restoreErr.String(), `"to":"0.60.0"`) {
		t.Fatalf("expected structured INFO log in stderr, got:\n%s", restoreErr.String())
	}

	// Inspect record.json after restore.
	recRestored, recErr := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
	if recErr != nil || recRestored == nil {
		t.Fatalf("reading record after restore: %v", recErr)
	}
	if recRestored.Current.Version != "0.60.0" {
		t.Fatalf("record.current = %s, want 0.60.0", recRestored.Current.Version)
	}
	if recRestored.Previous != nil || recRestored.PreviousSnapshot != nil {
		t.Fatalf("expected previous and previousSnapshot cleared after restore, got prev=%+v snap=%+v", recRestored.Previous, recRestored.PreviousSnapshot)
	}
	if recRestored.Operation != nil {
		t.Fatalf("expected active operation cleared after restore, got %+v", recRestored.Operation)
	}
	if recRestored.Floor != recAfterUp.Floor {
		t.Fatalf("floor changed from %s to %s", recAfterUp.Floor, recRestored.Floor)
	}
	if !slices.Contains(recRestored.Undone, "0.61.0") {
		t.Fatalf("expected 0.61.0 in undone, got %v", recRestored.Undone)
	}
	if recRestored.LastOperation == nil || recRestored.LastOperation.Kind != OpKindRestore ||
		recRestored.LastOperation.From != "0.61.0" || recRestored.LastOperation.To != "0.60.0" ||
		recRestored.LastOperation.Outcome != "committed" {
		t.Fatalf("unexpected LastOperation after restore: %+v", recRestored.LastOperation)
	}

	// Start container normally from the record: 0.60.0 MUST start and serve the restored data!
	dec := evaluateStart(fx.paths, fx.paths.ConfPath, dh, newLogger(io.Discard))
	defer dec.closeFiles()
	if dec.refusal != nil || dec.target == nil || dec.target.version != "0.60.0" {
		t.Fatalf("evaluateStart after restore: refusal=%+v target=%+v", dec.refusal, dec.target)
	}
	childRestored, err := starter.StartHeld(recRestored.Current, recRestored.Floor, 0, false)
	if err != nil {
		t.Fatalf("starting restored 0.60.0: %v", err)
	}
	defer childRestored.Stop(fx.paths.StopGrace)
	ctxReady2, cancelReady2 := context.WithTimeout(context.Background(), 15*time.Second)
	repRestored, err := childRestored.WaitReady(ctxReady2)
	cancelReady2()
	if err != nil {
		t.Fatalf("restored 0.60.0 WaitReady: %v", err)
	}
	if repRestored.Version != "0.60.0" || repRestored.SchemaVersion != db.SchemaVersion {
		t.Fatalf("unexpected restored 0.60.0 ready report: %+v", repRestored)
	}
	if err := childRestored.Open(nil); err != nil {
		t.Fatalf("restored 0.60.0 Open: %v", err)
	}
	waitHTTP200(t, "http://"+listenAddr+"/readyz", 10*time.Second)

	// Prove the restored data is served: root-kek attestation present, backup-key gone!
	cust, err := realEng.CustodyStatus(context.Background(), recRestored.Current, recRestored.Floor)
	if err != nil {
		t.Fatalf("custody status on restored 0.60.0: %v", err)
	}
	hasAttest := func(k string) bool {
		raw, ok := cust.Attestations[k]
		s := strings.TrimSpace(string(raw))
		return ok && s != "" && s != "null"
	}
	if !hasAttest("root-kek") {
		t.Fatalf("expected pre-upgrade root-kek attestation to be restored, got %+v", cust.Attestations)
	}
	if hasAttest("backup-key") {
		t.Fatalf("expected post-upgrade backup-key attestation to be reverted, got %+v", cust.Attestations)
	}

	// Prove restore hold is active and `admin restore resume` ends it cleanly.
	holdOut, err := realEng.runVarlatchdAdmin(context.Background(), recRestored.Current, recRestored.Floor, 15*time.Second,
		"admin", "restore", "status")
	if err != nil {
		t.Fatalf("admin restore status: %v", err)
	}
	if !strings.Contains(string(holdOut), `"held":true`) && !strings.Contains(string(holdOut), `"held": true`) {
		t.Fatalf("expected restored installation to be held, got: %s", string(holdOut))
	}
	if _, err := realEng.runVarlatchdAdmin(context.Background(), recRestored.Current, recRestored.Floor, 15*time.Second,
		"admin", "restore", "resume"); err != nil {
		t.Fatalf("admin restore resume: %v", err)
	}

	// Prove `clear-undone 0.61.0` re-arms 0.61.0.
	var cuOut, cuErr bytes.Buffer
	if code := run([]string{"launcher", "clear-undone", "0.61.0"}, fx.paths, &cuOut, &cuErr); code != exitOK {
		t.Fatalf("clear-undone 0.61.0 failed (%d): %s", code, cuErr.String())
	}
	recCleared, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
	if slices.Contains(recCleared.Undone, "0.61.0") {
		t.Fatalf("expected 0.61.0 removed from undone after clear-undone, got %v", recCleared.Undone)
	}
}

// TestRestoreRefusals verifies every required refusal path leaves the record
// and database untouched.
func TestRestoreRefusals(t *testing.T) {
	t.Run("running_server_health_socket", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		hs, err := startHealthServer(fx.paths, HealthReport{
			Healthy: true, State: "serving", Mode: "managed", LauncherVersion: fx.paths.LauncherVersion,
		}, dh)
		if err != nil {
			t.Fatal(err)
		}
		defer hs.Close()

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code == exitOK || !strings.Contains(errBuf.String(), "container launcher is running") {
			t.Fatalf("expected running launcher refusal, got code=%d stderr=%q", code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run while launcher is running")
		}
	})

	t.Run("running_server_data_lock", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }
		eng.lockFreeErr = errors.New("varlatchd.lock is held by another process")

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code == exitOK || !strings.Contains(errBuf.String(), "server is running") {
			t.Fatalf("expected running server lock refusal, got code=%d stderr=%q", code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run while varlatchd.lock is held")
		}
	})

	t.Run("running_server_control_socket", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		sockPath := filepath.Join(fx.paths.DataDir, restoreControlSocketName)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code == exitOK || !strings.Contains(errBuf.String(), "varlatchd is running") {
			t.Fatalf("expected running control socket refusal, got code=%d stderr=%q", code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run while varlatchd.sock is active")
		}
	})

	t.Run("exclusive_operation_lock_held", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		lockPath := filepath.Join(fx.paths.RuntimeDir, "operation.lock")
		fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = unix.Close(fd)
			t.Fatal(err)
		}
		defer unix.Close(fd)

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code == exitOK || !strings.Contains(errBuf.String(), "operation.lock") {
			t.Fatalf("expected operation.lock refusal, got code=%d stderr=%q", code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run while operation.lock is held")
		}
	})

	t.Run("non_managed_mode", func(t *testing.T) {
		fx, _, _, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = pinned\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code != exitConfig || !strings.Contains(errBuf.String(), "managed mode is required") {
			t.Fatalf("expected managed mode refusal, got code=%d stderr=%q", code, errBuf.String())
		}
	})

	t.Run("unknown_op_id", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, "op-does-not-exist"}, fx.paths, &out, &errBuf)
		if code == exitOK || !strings.Contains(errBuf.String(), "unknown operation id") || !strings.Contains(errBuf.String(), opID) {
			t.Fatalf("expected unknown opID refusal naming %s, got code=%d stderr=%q", opID, code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run for unknown opID")
		}
	})

	t.Run("missing_release_files_names_image", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		if err := os.RemoveAll(filepath.Join(fx.paths.RuntimeDir, "releases", "0.60.0")); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code != exitConfig {
			t.Fatalf("expected exitConfig for missing release files, got %d stderr=%q", code, errBuf.String())
		}
		for _, want := range []string{"releases/0.60.0", "missing", "ghcr.io/varlatch/varlatchd", "0.60.0", "varlatchd-image.txt"} {
			if !strings.Contains(errBuf.String(), want) {
				t.Fatalf("missing release files refusal %q missing %q", errBuf.String(), want)
			}
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run when release files are missing")
		}
	})

	t.Run("below_floor", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, "0.61.0")
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code != exitConfig || !strings.Contains(errBuf.String(), "below the recorded security floor 0.61.0") {
			t.Fatalf("expected below-floor refusal, got code=%d stderr=%q", code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run when from release is below floor")
		}
		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rec.Floor != "0.61.0" || rec.Current.Version != "0.61.0" {
			t.Fatalf("floor or current mutated after below-floor refusal: floor=%s current=%s", rec.Floor, rec.Current.Version)
		}
	})

	t.Run("operation_in_progress", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		rec.Operation = &Operation{
			ID:             "op-active-up",
			Kind:           OpKindUpgrade,
			From:           "0.61.0",
			To:             "0.62.0",
			Class:          OpClassBounded,
			Phase:          PhaseVerified,
			StartedAt:      "2026-12-09T09:00:00Z",
			PhaseStartedAt: "2026-12-09T09:00:01Z",
		}
		if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code == exitOK || !strings.Contains(errBuf.String(), "op-active-up") || !strings.Contains(errBuf.String(), "in progress") {
			t.Fatalf("expected operation-in-progress refusal, got code=%d stderr=%q", code, errBuf.String())
		}
		if restoreCalled {
			t.Fatal("RestoreBackup must not run while another operation is in progress")
		}
	})

	t.Run("durability_failure_never_touches_data", func(t *testing.T) {
		fx, _, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		// Succeed on initial runtime probe + startup sync, then fail dir fsync on
		// PhaseRestoring write.
		syncCalls := 0
		fx.paths.SyncRecordDir = func(dir string) error {
			syncCalls++
			if syncCalls >= 3 {
				return syscall.EIO
			}
			return fsyncDir(dir)
		}

		var out, errBuf bytes.Buffer
		code := run([]string{"launcher", "restore", "--config", fx.paths.ConfPath, opID}, fx.paths, &out, &errBuf)
		if code == exitOK {
			t.Fatalf("expected failure when PhaseRestoring dir fsync fails, got exitOK")
		}
		if restoreCalled {
			t.Fatal("RestoreBackup MUST NOT run when PhaseRestoring durability failed")
		}
	})
}

// TestRestoreCrashRecoveryEveryPhase injects a crash at every durable restore
// phase and verifies startup recovery either refuses cleanly with no child
// (never serving a half-restored DB) or finishes forward safely, and that
// re-running `launcher restore <opID>` completes idempotently.
func TestRestoreCrashRecoveryEveryPhase(t *testing.T) {
	t.Run("crash_after_phase_restoring_blocks_start_and_resumes", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreRuns := 0
		eng.restoreBackupFn = func(*RecordedRelease, string) error {
			restoreRuns++
			return nil
		}

		// Run 1: crash right after durable PhaseRestoring is written (before data restore).
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-restoring" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-restoring, got %v", err)
		}
		if restoreRuns != 0 {
			t.Fatalf("expected 0 backup restores before crash, got %d", restoreRuns)
		}

		// Startup recovery MUST refuse clearly and start NO child!
		starter := &fakeStarter{}
		hs, err := startHealthServer(fx.paths, HealthReport{State: "operation", Mode: "managed", LauncherVersion: fx.paths.LauncherVersion}, dh)
		if err != nil {
			t.Fatal(err)
		}
		defer hs.Close()
		mBoot := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, starter, hs, newLogger(io.Discard))
		child, _, rerr := mBoot.RecoverAtStart(context.Background())
		if !errors.Is(rerr, errRestoreIncomplete) || child != nil || len(starter.started) != 0 {
			t.Fatalf("RecoverAtStart at PhaseRestoring: child=%v started=%v err=%v, want errRestoreIncomplete with no child", child, starter.started, rerr)
		}
		st := hs.current()
		if st.Healthy || st.State != "blocked" || st.Refusal == nil || st.Refusal.Code != "restore-incomplete" {
			t.Fatalf("unexpected health state during blocked restore: %+v", st)
		}
		hs.Close()

		// Re-running `launcher restore <opID>` resumes idempotently and succeeds!
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		sum, code, err := m2.RunRestore(context.Background(), opID)
		if err != nil || code != exitOK || sum.To != "0.60.0" {
			t.Fatalf("resumed RunRestore failed: sum=%+v code=%d err=%v", sum, code, err)
		}
		if restoreRuns != 1 {
			t.Fatalf("expected 1 backup restore run on resume, got %d", restoreRuns)
		}
		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rec.Operation != nil || rec.Current.Version != "0.60.0" || !slices.Contains(rec.Undone, "0.61.0") {
			t.Fatalf("unexpected record after resumed restore: %+v", rec)
		}
	})

	t.Run("crash_mid_backup_restore_half_restored_db_never_served", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		// Simulate crash inside `admin backup restore` leaving a restore gate open!
		first := true
		eng.restoreBackupFn = func(*RecordedRelease, string) error {
			if first {
				first = false
				gateBytes, _ := json.Marshal(backup.Gate{ID: "gate-1", Kind: "restore", Phase: "replace"})
				_ = os.WriteFile(filepath.Join(fx.paths.DataDir, backup.GateFile), gateBytes, 0o600)
				return errSimulatedCrash
			}
			_ = os.Remove(filepath.Join(fx.paths.DataDir, backup.GateFile))
			holdBytes, _ := json.Marshal(backup.Hold{ArchiveID: "arc_pre_060", RestoredAt: "2026-12-09T09:05:00Z"})
			_ = os.WriteFile(filepath.Join(fx.paths.DataDir, backup.HoldFile), holdBytes, 0o600)
			return nil
		}

		m1 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); err == nil {
			t.Fatal("expected failure on mid-backup-restore crash")
		}

		// Startup recovery MUST refuse with NO child started on half-restored DB!
		starter := &fakeStarter{}
		mBoot := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, starter, nil, newLogger(io.Discard))
		child, _, rerr := mBoot.RecoverAtStart(context.Background())
		if !errors.Is(rerr, errRestoreIncomplete) || child != nil || len(starter.started) != 0 {
			t.Fatalf("half-restored DB recovery must refuse with no child: child=%v started=%v err=%v", child, starter.started, rerr)
		}

		// Re-running `launcher restore <opID>` completes the restore cleanly!
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, code, err := m2.RunRestore(context.Background(), opID); err != nil || code != exitOK {
			t.Fatalf("resume after half-restored DB failed: code=%d err=%v", code, err)
		}
		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rec.Current.Version != "0.60.0" || rec.Operation != nil || !slices.Contains(rec.Undone, "0.61.0") {
			t.Fatalf("unexpected record after resume: %+v", rec)
		}
	})

	t.Run("crash_after_restore_applied_before_phase_restored", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-applied" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-applied, got %v", err)
		}

		// Record is still at PhaseRestoring -> startup recovery refuses with no child.
		starter := &fakeStarter{}
		mBoot := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, starter, nil, newLogger(io.Discard))
		child, _, rerr := mBoot.RecoverAtStart(context.Background())
		if !errors.Is(rerr, errRestoreIncomplete) || child != nil || len(starter.started) != 0 {
			t.Fatalf("expected errRestoreIncomplete at restore-applied, got child=%v err=%v", child, rerr)
		}

		// Re-running `launcher restore <opID>` completes cleanly.
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, code, err := m2.RunRestore(context.Background(), opID); err != nil || code != exitOK {
			t.Fatalf("resume after restore-applied failed: code=%d err=%v", code, err)
		}
	})

	t.Run("crash_after_phase_restored_startup_recovery_finishes_forward", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-restored" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-restored, got %v", err)
		}

		// Startup recovery sees durable PhaseRestored -> commits Current=0.60.0,
		// Undone+=0.61.0, Floor unchanged, starts & opens 0.60.0, clears Operation!
		starter := &fakeStarter{}
		mBoot := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, starter, nil, newLogger(io.Discard))
		child, recAfter, err := mBoot.RecoverAtStart(context.Background())
		if err != nil || child == nil {
			t.Fatalf("RecoverAtStart from PhaseRestored failed: child=%v err=%v", child, err)
		}
		if !slices.Equal(starter.started, []string{"0.60.0"}) {
			t.Fatalf("started = %v, want [0.60.0]", starter.started)
		}
		if recAfter.Current.Version != "0.60.0" || recAfter.Operation != nil || !slices.Contains(recAfter.Undone, "0.61.0") || recAfter.Floor != BuiltinMinimumFloor {
			t.Fatalf("unexpected record after PhaseRestored recovery: %+v", recAfter)
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Kind != OpKindRestore || recAfter.LastOperation.Outcome != "committed" {
			t.Fatalf("unexpected LastOperation: %+v", recAfter.LastOperation)
		}
	})

	t.Run("crash_after_phase_restored_rerun_restore_commits_without_reapplying", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreRuns := 0
		eng.restoreBackupFn = func(*RecordedRelease, string) error {
			restoreRuns++
			return nil
		}
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-restored" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-restored, got %v", err)
		}
		if restoreRuns != 1 {
			t.Fatalf("expected 1 restore run before crash, got %d", restoreRuns)
		}

		// Re-running `launcher restore <opID>` from PhaseRestored commits without re-running RestoreBackup.
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, code, err := m2.RunRestore(context.Background(), opID); err != nil || code != exitOK {
			t.Fatalf("resumed RunRestore from PhaseRestored failed: code=%d err=%v", code, err)
		}
		if restoreRuns != 1 {
			t.Fatalf("expected RestoreBackup NOT to re-run from PhaseRestored, got %d runs", restoreRuns)
		}
		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rec.Current.Version != "0.60.0" || rec.Operation != nil || !slices.Contains(rec.Undone, "0.61.0") {
			t.Fatalf("unexpected record after PhaseRestored re-run: %+v", rec)
		}
	})

	t.Run("crash_after_phase_committed_startup_recovery_finalizes", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-committed" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-committed, got %v", err)
		}

		// Verify record on disk already has Current=0.60.0, Undone+=0.61.0, Phase=committed.
		midRec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if midRec.Current.Version != "0.60.0" || !slices.Contains(midRec.Undone, "0.61.0") || midRec.Operation == nil || midRec.Operation.Phase != PhaseCommitted {
			t.Fatalf("unexpected mid-crash committed record: %+v", midRec)
		}

		// Startup recovery finishes forward: starts 0.60.0 and clears Operation!
		starter := &fakeStarter{}
		mBoot := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, starter, nil, newLogger(io.Discard))
		child, recAfter, err := mBoot.RecoverAtStart(context.Background())
		if err != nil || child == nil {
			t.Fatalf("RecoverAtStart from PhaseCommitted failed: child=%v err=%v", child, err)
		}
		if !slices.Equal(starter.started, []string{"0.60.0"}) {
			t.Fatalf("started = %v, want [0.60.0]", starter.started)
		}
		if recAfter.Current.Version != "0.60.0" || recAfter.Operation != nil || !slices.Contains(recAfter.Undone, "0.61.0") {
			t.Fatalf("unexpected record after PhaseCommitted recovery: %+v", recAfter)
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Kind != OpKindRestore || recAfter.LastOperation.SnapshotPath != snapshotRelPath(opID) {
			t.Fatalf("unexpected LastOperation after PhaseCommitted recovery: %+v", recAfter.LastOperation)
		}
	})
}

// TestRestorePinnedRecoveryAtPhaseRestored verifies S1: pinned containers
// agree on op.To at PhaseRestored, commit and serve with the op.To seed, give
// consistent single-image/single-action refusal text on mismatch, and refuse
// with restore-incomplete at PhaseRestoring.
func TestRestorePinnedRecoveryAtPhaseRestored(t *testing.T) {
	t.Run("pinned_op_to_seed_commits_and_serves", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-restored" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-restored, got %v", err)
		}

		// Switch config to pinned mode; fx.paths.SeedDir is 0.60.0 (op.To).
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = pinned\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		dec := evaluateStart(fx.paths, fx.paths.ConfPath, dh, newLogger(io.Discard))
		defer dec.closeFiles()
		if dec.refusal != nil {
			t.Fatalf("evaluateStart refused pinned op.To seed at PhaseRestored: %+v", dec.refusal)
		}
		if !dec.needsRecovery {
			t.Fatalf("expected needsRecovery=true at PhaseRestored")
		}

		starter := &fakeStarter{
			startFn: func(rel *RecordedRelease, expectedSchema int64) (childHandle, error) {
				ch := newFakeChild(4201, rel.Version, 18)
				// Exit cleanly right after Open so runManagedServe returns.
				go func() {
					deadline := time.Now().Add(5 * time.Second)
					for time.Now().Before(deadline) {
						ch.mu.Lock()
						opened := ch.opened
						ch.mu.Unlock()
						if opened {
							ch.exitCh <- childExit{Code: 0}
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}()
				return ch, nil
			},
		}
		pBoot := fx.paths
		pBoot.Engine = eng
		pBoot.ChildStarter = starter
		pBoot.ExitOnRefusal = true
		var errBuf bytes.Buffer
		code := runManagedServe(pBoot, pBoot.ConfPath, []string{"serve"}, dec, dh, "0.60.0", false, newLogger(io.Discard), &errBuf)
		if code != exitOK {
			t.Fatalf("runManagedServe pinned PhaseRestored exited %d: %s", code, errBuf.String())
		}
		if !slices.Equal(starter.started, []string{"0.60.0"}) {
			t.Fatalf("started = %v, want [0.60.0]", starter.started)
		}
		recAfter, err := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if err != nil {
			t.Fatal(err)
		}
		if recAfter.Current.Version != "0.60.0" || recAfter.Operation != nil || !slices.Contains(recAfter.Undone, "0.61.0") {
			t.Fatalf("unexpected record after pinned PhaseRestored recovery: %+v", recAfter)
		}
	})

	t.Run("pinned_mismatched_seed_names_op_to_and_restore_cmd", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-restored" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-restored, got %v", err)
		}

		// Use a 0.61.0 seed (still rec.Current, NOT op.To=0.60.0) in pinned mode.
		fx61 := makeSeedFixture(t, "0.61.0", false, []byte("#!/bin/sh\nexit 0\n"), []byte("#!/bin/sh\nexit 0\n"))
		pMismatch := fx.paths
		pMismatch.SeedDir = fx61.paths.SeedDir
		pMismatch.OptDir = fx61.paths.OptDir
		pMismatch.TrustedRoot = fx61.paths.TrustedRoot
		if err := os.WriteFile(pMismatch.ConfPath, []byte("releases = pinned\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		dec := evaluateStart(pMismatch, pMismatch.ConfPath, dh, newLogger(io.Discard))
		defer dec.closeFiles()
		if dec.refusal == nil || dec.refusal.Code != "pinned-seed-mismatch" {
			t.Fatalf("expected pinned-seed-mismatch from evaluateStart, got %+v", dec.refusal)
		}
		if !strings.Contains(dec.refusal.Reason, "restore target (0.60.0)") || strings.Contains(dec.refusal.Reason, "recorded current") {
			t.Fatalf("unexpected evaluateStart refusal reason: %s", dec.refusal.Reason)
		}
		if !strings.Contains(dec.refusal.Remedy, "0.60.0") || !strings.Contains(dec.refusal.Remedy, "launcher restore "+opID) {
			t.Fatalf("unexpected evaluateStart refusal remedy: %s", dec.refusal.Remedy)
		}

		// Also verify RecoverAtStart agrees when called directly with mismatched seed.
		seed61, err := verifySeed(pMismatch, "")
		if err != nil {
			t.Fatal(err)
		}
		mBoot := newOpMachine(pMismatch, pMismatch.ConfPath, "0.61.0", dh, eng, nil, &fakeStarter{}, nil, newLogger(io.Discard))
		mBoot.pinnedMode = true
		mBoot.pinnedSeed = seed61
		_, _, rerr := mBoot.RecoverAtStart(context.Background())
		var pinErr *pinnedSeedMismatchError
		if !errors.As(rerr, &pinErr) {
			t.Fatalf("expected pinnedSeedMismatchError from RecoverAtStart, got %v", rerr)
		}
		if pinErr.currentVersion != "0.60.0" || pinErr.restoreOpID != opID {
			t.Fatalf("unexpected pinnedSeedMismatchError: %+v", pinErr)
		}
		if strings.Contains(pinErr.Error(), "recorded current") || !strings.Contains(pinErr.Error(), "restore target (0.60.0)") {
			t.Fatalf("unexpected RecoverAtStart mismatch text: %s", pinErr.Error())
		}
	})

	t.Run("pinned_phase_restoring_refuses_restore_incomplete", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p1 := fx.paths
		p1.CrashHook = func(pt string) bool { return pt == "restore-restoring" }
		m1 := newOpMachine(p1, p1.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, _, err := m1.RunRestore(context.Background(), opID); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash at restore-restoring, got %v", err)
		}
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = pinned\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		dec := evaluateStart(fx.paths, fx.paths.ConfPath, dh, newLogger(io.Discard))
		defer dec.closeFiles()
		if dec.refusal != nil || !dec.needsRecovery {
			t.Fatalf("expected evaluateStart to route PhaseRestoring to recovery, got needsRecovery=%v refusal=%+v", dec.needsRecovery, dec.refusal)
		}
		starter := &fakeStarter{}
		mBoot := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, starter, nil, newLogger(io.Discard))
		mBoot.pinnedMode = true
		mBoot.pinnedSeed = dec.seed
		child, _, rerr := mBoot.RecoverAtStart(context.Background())
		if !errors.Is(rerr, errRestoreIncomplete) || child != nil {
			t.Fatalf("expected errRestoreIncomplete with nil child, got child=%v err=%v", child, rerr)
		}
		if len(starter.started) != 0 {
			t.Fatalf("no child may start during PhaseRestoring, started=%v", starter.started)
		}
	})
}

// TestRestoreFailClosedRunningChecks verifies S2a: unreadable health replies,
// non-socket paths, and non-ENOENT/non-ECONNREFUSED errors fail closed, while
// a stale ECONNREFUSED control socket is treated as definite "no server".
func TestRestoreFailClosedRunningChecks(t *testing.T) {
	t.Run("health_socket_unreadable_reply_refuses", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		sockPath := filepath.Join(shortTempDir(t), "bad-health.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("not-valid-json{{{"))
				_ = c.Close()
			}
		}()

		p := fx.paths
		p.HealthSocketOverride = sockPath
		m := newOpMachine(p, p.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		_, code, err := m.RunRestore(context.Background(), opID)
		if err == nil || code == exitOK {
			t.Fatalf("expected fail-closed refusal on unreadable health reply, got code=%d err=%v", code, err)
		}
		if restoreCalled {
			t.Fatalf("RestoreBackup must not run when health socket accepted a connection")
		}
	})

	t.Run("health_socket_non_socket_file_refuses", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		fakeSock := filepath.Join(shortTempDir(t), "regular-file.sock")
		if err := os.WriteFile(fakeSock, []byte("not a socket"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := fx.paths
		p.HealthSocketOverride = fakeSock
		m := newOpMachine(p, p.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		_, code, err := m.RunRestore(context.Background(), opID)
		if err == nil || code == exitOK || !strings.Contains(err.Error(), "not a socket") {
			t.Fatalf("expected fail-closed non-socket refusal, got code=%d err=%v", code, err)
		}
		if restoreCalled {
			t.Fatalf("RestoreBackup must not run on non-socket health path")
		}
	})

	t.Run("control_socket_non_socket_file_refuses", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		restoreCalled := false
		eng.restoreBackupFn = func(*RecordedRelease, string) error { restoreCalled = true; return nil }

		ctrlPath := filepath.Join(fx.paths.DataDir, restoreControlSocketName)
		if err := os.WriteFile(ctrlPath, []byte("not a socket"), 0o600); err != nil {
			t.Fatal(err)
		}
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		_, code, err := m.RunRestore(context.Background(), opID)
		if err == nil || code == exitOK || !strings.Contains(err.Error(), "not a socket") {
			t.Fatalf("expected fail-closed control-socket non-socket refusal, got code=%d err=%v", code, err)
		}
		if restoreCalled {
			t.Fatalf("RestoreBackup must not run on non-socket control path")
		}
	})

	t.Run("control_socket_stale_econnrefused_allows_restore", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		// Create a socket file and close the listener so dialing gets ECONNREFUSED,
		// keeping the stale socket inode on disk via a raw Unix socket bind.
		ctrlPath := filepath.Join(fx.paths.DataDir, restoreControlSocketName)
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Bind(fd, &unix.SockaddrUnix{Name: ctrlPath}); err != nil {
			_ = unix.Close(fd)
			t.Fatal(err)
		}
		_ = unix.Close(fd) // leaves stale socket inode with no listener -> ECONNREFUSED

		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		_, code, err := m.RunRestore(context.Background(), opID)
		if err != nil || code != exitOK {
			t.Fatalf("expected stale ECONNREFUSED control socket to allow restore, got code=%d err=%v", code, err)
		}
	})
}

func buildGatedChannelChild(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

func main() {
	if p := os.Getenv("FAKE_STARTING_FILE"); p != "" {
		_ = os.WriteFile(p, []byte("starting"), 0o600)
	}
	if gate := os.Getenv("FAKE_RELEASE_READY_FILE"); gate != "" {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(gate); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	fd, err := strconv.Atoi(os.Getenv(launcherchan.EnvFD))
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad fd: %v\n", err)
		os.Exit(2)
	}
	f := os.NewFile(uintptr(fd), "chan")
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		os.Exit(3)
	}
	defer conn.Close()

	ver := os.Getenv("FAKE_CHAN_VERSION")
	if ver == "" {
		ver = "0.61.0"
	}
	if err := launcherchan.WriteMessage(conn, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeReady,
		Ready: &launcherchan.ReadyReport{
			Version:       ver,
			SchemaVersion: 19,
			Serving:       true,
			Healthy:       true,
			Checks:        launcherchan.ReadyChecks{Schema: true, RootKEK: true, Installation: true},
		},
	}); err != nil {
		os.Exit(4)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		os.Exit(0)
	}()

	if exitFile := os.Getenv("FAKE_EXIT_FILE"); exitFile != "" {
		go func() {
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(exitFile); err == nil {
					os.Exit(0)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
	}

	for {
		msg, err := launcherchan.ReadMessage(conn)
		if err != nil {
			os.Exit(0)
		}
		switch msg.Type {
		case launcherchan.TypeHealthReq:
			_ = launcherchan.WriteMessage(conn, launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeHealthResp,
				Health: &launcherchan.HealthCheck{
					Healthy:       true,
					Serving:       true,
					Version:       ver,
					SchemaVersion: 19,
					Checks:        launcherchan.ReadyChecks{Schema: true, RootKEK: true, Installation: true},
					Detail:        "ok",
				},
			})
		case launcherchan.TypeStop:
			_ = launcherchan.WriteMessage(conn, launcherchan.Message{
				ProtocolVersion: launcherchan.ProtocolVersion,
				Type:            launcherchan.TypeStopAck,
			})
			os.Exit(0)
		}
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "gated-child")
	cmd := exec.Command("go", "build", "-o", out, filepath.Join(dir, "main.go"))
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building gated channel child: %v\n%s", err, string(b))
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRestoreRacesStartupSharedLock verifies S2b: both managed mode and pinned
// mode (with a managed record) hold the shared operation lock from their final
// record read until the child holds the data-directory lock (Ready + Open),
// refusing any concurrent `launcher restore` across the entire window.
func TestRestoreRacesStartupSharedLock(t *testing.T) {
	t.Run("managed_mode_holds_shared_lock_until_child_ready", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		dec := evaluateStart(fx.paths, fx.paths.ConfPath, dh, newLogger(io.Discard))
		defer dec.closeFiles()
		if dec.refusal != nil {
			t.Fatalf("evaluateStart refused: %+v", dec.refusal)
		}

		var raceErr error
		raceRan := false
		starter := &fakeStarter{
			startFn: func(rel *RecordedRelease, expectedSchema int64) (childHandle, error) {
				// Simulate a concurrent `launcher restore <opID>` while managed
				// startup is between its final record read and WaitReady.
				// Use a separate Paths with no health socket so the refusal MUST
				// come from the shared operation.lock held across startup.
				pRestore := fx.paths
				pRestore.HealthSocketOverride = filepath.Join(shortTempDir(t), "no-launcher.sock")
				mRestore := newOpMachine(pRestore, pRestore.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
				_, _, raceErr = mRestore.RunRestore(context.Background(), opID)
				raceRan = true

				ch := newFakeChild(5101, rel.Version, 19)
				go func() {
					// Wait until Open completes (and startLock is released), then exit cleanly.
					deadline := time.Now().Add(5 * time.Second)
					for time.Now().Before(deadline) {
						ch.mu.Lock()
						opened := ch.opened
						ch.mu.Unlock()
						if opened {
							// Confirm exclusive operation.lock is released once serving!
							if lk, err := acquireExclusiveOpLock(fx.paths.RuntimeDir); err == nil {
								_ = lk.Close()
								ch.exitCh <- childExit{Code: 0}
								return
							}
						}
						time.Sleep(15 * time.Millisecond)
					}
					ch.exitCh <- childExit{Code: 1}
				}()
				return ch, nil
			},
		}

		pServe := fx.paths
		pServe.Engine = eng
		pServe.ChildStarter = starter
		pServe.ExitOnRefusal = true
		var errBuf bytes.Buffer
		code := runManagedServe(pServe, pServe.ConfPath, []string{"serve"}, dec, dh, "0.60.0", false, newLogger(io.Discard), &errBuf)
		if code != exitOK {
			t.Fatalf("runManagedServe exited %d: %s", code, errBuf.String())
		}
		if !raceRan {
			t.Fatalf("expected StartHeld race hook to run")
		}
		if raceErr == nil || !strings.Contains(raceErr.Error(), "operation.lock") {
			t.Fatalf("expected concurrent RunRestore to be refused by shared operation.lock, got %v", raceErr)
		}
		recAfter, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if recAfter.Current.Version != "0.61.0" {
			t.Fatalf("record.current mutated despite startup lock: %s", recAfter.Current.Version)
		}
	})

	t.Run("pinned_mode_holds_shared_lock_until_channel_ready", func(t *testing.T) {
		if probe := probeLandlock(sandboxPolicy{}); !probe.Available || probe.ABI < requiredLandlockABI {
			t.Skipf("Landlock ABI %d unavailable on this host (%s)", requiredLandlockABI, probe.Reason)
		}
		childBin := buildGatedChannelChild(t)
		fx := makeSeedFixture(t, "0.61.0", false, childBin, []byte("#!/bin/sh\nexit 0\n"))
		fx.paths.LauncherVersion = "0.61.0"
		fx.paths.MinFloor = BuiltinMinimumFloor
		fx.paths.CheckRuntimeVolume = okRuntimeCheck
		fx.paths.StubExeOverride = os.Args[0]
		fx.paths.ChannelStartTimeout = 15 * time.Second
		fx.paths.StopGrace = 5 * time.Second
		fx.paths.HealthSocketOverride = filepath.Join(shortTempDir(t), "pinned-health.sock")
		fx.paths.ExitOnRefusal = true

		// Publish 0.60.0 (previous) and 0.61.0 (current = seed) into runtime/releases/.
		staged60 := makeStagedReleaseDir(t, fx.paths.RuntimeDir, "staged-60", "0.60.0", "0.59.0", 18, 18, true, false, nil, nil, nil)
		ver60, err := verifyStagedReleaseDir(fx.paths, staged60, "")
		if err != nil {
			t.Fatal(err)
		}
		rel60, err := publishReleaseToRuntime(fx.paths, staged60, ver60)
		if err != nil {
			t.Fatal(err)
		}
		seed61, err := verifySeed(fx.paths, "")
		if err != nil {
			t.Fatal(err)
		}
		rel61, err := publishSeedToRuntime(fx.paths, seed61)
		if err != nil {
			t.Fatal(err)
		}

		opID := "op-pin-race-1"
		snapBytes := []byte("fake-vltbak-bytes-pin-race")
		snapDir := filepath.Join(fx.paths.RuntimeDir, "snapshots", opID)
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, "snapshot.vltbak"), snapBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		rec := &Record{
			Format:   RecordFormat,
			Launcher: fx.paths.LauncherVersion,
			Current:  rel61,
			Previous: rel60,
			Floor:    BuiltinMinimumFloor,
			PreviousSnapshot: &PairSnapshot{
				OperationID: opID,
				Class:       OpClassIrreversible,
				ArchiveID:   "arc_pin_race",
				SHA256:      sha256Hex(snapBytes),
			},
		}
		if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = pinned\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		startingFile := filepath.Join(fx.paths.DataDir, "child-starting")
		releaseReadyFile := filepath.Join(fx.paths.DataDir, "release-ready")
		exitFile := filepath.Join(fx.paths.DataDir, "child-exit")
		t.Setenv("FAKE_STARTING_FILE", startingFile)
		t.Setenv("FAKE_RELEASE_READY_FILE", releaseReadyFile)
		t.Setenv("FAKE_EXIT_FILE", exitFile)
		t.Setenv("FAKE_CHAN_VERSION", "0.61.0")

		serveDone := make(chan int, 1)
		var serveErr bytes.Buffer
		go func() {
			serveDone <- runServe(fx.paths, []string{"--config", fx.paths.ConfPath}, io.Discard, &serveErr)
		}()

		// Wait until the pinned child has started (meaning pinned runServe is
		// between its final record read and OnChannelReady).
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(startingFile); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := os.Stat(startingFile); err != nil {
			t.Fatalf("timed out waiting for pinned child to start (stderr: %s)", serveErr.String())
		}

		// Concurrent `launcher restore` MUST be refused by operation.lock (even
		// with health socket override pointed away so only the lock blocks it).
		dh, err := openDataDir(fx.paths.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer dh.Close()
		eng := newFakeEngine()
		pRestore := fx.paths
		pRestore.HealthSocketOverride = filepath.Join(shortTempDir(t), "no-launcher.sock")
		mRestore := newOpMachine(pRestore, pRestore.ConfPath, "0.61.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		_, rcode, rerr := mRestore.RunRestore(context.Background(), opID)
		if rerr == nil || rcode == exitOK || !strings.Contains(rerr.Error(), "operation.lock") {
			_ = os.WriteFile(releaseReadyFile, []byte("go"), 0o600)
			_ = os.WriteFile(exitFile, []byte("exit"), 0o600)
			t.Fatalf("expected pinned startup shared operation.lock to refuse concurrent RunRestore, got code=%d err=%v", rcode, rerr)
		}

		// Release the child to send TypeReady -> pinned runServe releases shared lock.
		if err := os.WriteFile(releaseReadyFile, []byte("go"), 0o600); err != nil {
			t.Fatal(err)
		}
		deadline = time.Now().Add(10 * time.Second)
		released := false
		for time.Now().Before(deadline) {
			if rep, err := queryHealth(fx.paths); err == nil && rep.State == "serving" {
				if lk, lerr := acquireExclusiveOpLock(fx.paths.RuntimeDir); lerr == nil {
					_ = lk.Close()
					released = true
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = os.WriteFile(exitFile, []byte("exit"), 0o600)
		select {
		case code := <-serveDone:
			if code != exitOK {
				t.Fatalf("pinned runServe exited %d: %s", code, serveErr.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for pinned runServe to exit")
		}
		if !released {
			t.Fatalf("expected shared operation.lock to be released once pinned child reached serving")
		}
	})

	t.Run("pinned_mode_refuses_when_restore_holds_exclusive_lock", func(t *testing.T) {
		fx, _, _, _ := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		// Match seed (0.60.0) to record.current (0.60.0) so evaluateStart passes
		// and pinned startup reaches the shared operation.lock check.
		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		rec.Current = rec.Previous
		rec.Previous = nil
		rec.PreviousSnapshot = nil
		if err := writeRecordDurably(fx.paths.RuntimeDir, rec, fx.paths.LauncherVersion, nil); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = pinned\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		exLock, err := acquireExclusiveOpLock(fx.paths.RuntimeDir)
		if err != nil {
			t.Fatal(err)
		}
		defer exLock.Close()

		p := fx.paths
		p.ExitOnRefusal = true
		var errBuf bytes.Buffer
		code := runServe(p, []string{"--config", p.ConfPath}, io.Discard, &errBuf)
		if code != exitConfig || !strings.Contains(errBuf.String(), "operation.lock") {
			t.Fatalf("expected pinned runServe to refuse with operation.lock held, got code=%d stderr=%q", code, errBuf.String())
		}
	})
}

// TestRestoreKeepsUndoneReleaseFilesAndDurabilityRetry verifies Nits 1 and 3:
// restored-from release files are preserved while in rec.Undone, and a
// transient dir-fsync failure on PhaseRestored recovers via retry-sync/re-read.
func TestRestoreKeepsUndoneReleaseFilesAndDurabilityRetry(t *testing.T) {
	t.Run("keeps_restored_from_release_while_undone", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, code, err := m.RunRestore(context.Background(), opID); err != nil || code != exitOK {
			t.Fatalf("RunRestore failed: code=%d err=%v", code, err)
		}
		// 0.61.0 is now in rec.Undone and MUST still be on disk after prune.
		rel61Dir := filepath.Join(fx.paths.RuntimeDir, "releases", "0.61.0")
		if _, err := os.Stat(rel61Dir); err != nil {
			t.Fatalf("expected restored-from release 0.61.0 to be kept while undone: %v", err)
		}
		// After clear-undone + prune, 0.61.0 is no longer pinned by Undone.
		var out, errBuf bytes.Buffer
		if code := runClearUndone(fx.paths, []string{"0.61.0"}, &out, &errBuf); code != exitOK {
			t.Fatalf("clear-undone failed (%d): %s", code, errBuf.String())
		}
		recCleared, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		pruneRuntimeRetention(fx.paths.RuntimeDir, recCleared, "0.60.0", time.Now())
		if _, err := os.Stat(rel61Dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected 0.61.0 pruned once cleared from undone, stat err=%v", err)
		}
	})

	t.Run("phase_restored_durability_error_rereads_and_commits", func(t *testing.T) {
		fx, dh, eng, opID := setupRestoreUnitFixture(t, BuiltinMinimumFloor)
		p := fx.paths
		syncCalls := 0
		p.SyncRecordDir = func(dir string) error {
			syncCalls++
			// Call 1: ensureRecordDurable at start.
			// Call 2: writeRecord(PhaseRestoring).
			// Call 3: setPhase(PhaseRestored) -> inject transient dir fsync error AFTER rename!
			// Call 4: retrySyncAndReadRecord() -> succeeds!
			if syncCalls == 3 {
				return errors.New("transient dir fsync error on PhaseRestored")
			}
			return fsyncDir(dir)
		}
		m := newOpMachine(p, p.ConfPath, "0.60.0", dh, eng, nil, nil, nil, newLogger(io.Discard))
		if _, code, err := m.RunRestore(context.Background(), opID); err != nil || code != exitOK {
			t.Fatalf("expected transient PhaseRestored durability error to recover via re-read, got code=%d err=%v", code, err)
		}
		rec, _ := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if rec.Current.Version != "0.60.0" || rec.Operation != nil || !slices.Contains(rec.Undone, "0.61.0") {
			t.Fatalf("unexpected record after PhaseRestored durability recovery: %+v", rec)
		}
	})
}
