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
