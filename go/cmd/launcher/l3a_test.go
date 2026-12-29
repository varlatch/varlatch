// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// stageContainerUpgrade writes a container upgrade request and its staged
// release files into <dataDir>/upgrade-staging/<reqID>/ and
// <dataDir>/upgrade-request/request.json.
type stageReleaseOpts struct {
	version            string
	prevVersion        string
	schema             int64
	compatFrom         int64
	rollbackSafe       bool
	endsRollbackWindow bool
	securityFloor      string
	minimumLauncher    string
	unsigned           bool
	sig                *releasetest.Sigstore
	varlatchdBytes     []byte
	varlatchBytes      []byte
	now                time.Time
	requestedAt        *time.Time
	expiresAt          *time.Time
	extraTUF           map[string][]byte
	plantTrustedRoot   []byte
	withoutOffsite     bool
}

var l3aReqSeq int

func nextL3aReqID() string {
	l3aReqSeq++
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	var b [26]byte
	n := l3aReqSeq
	for i := 25; i >= 0; i-- {
		b[i] = alpha[n%len(alpha)]
		n /= len(alpha)
	}
	return "upr_" + string(b[:])
}

const l3aTestIdentity = "idn_aaaaaaaaaaaaaaaaaaaaaaaaaa"

func stageContainerUpgrade(t *testing.T, dataDir string, opts stageReleaseOpts) (upgraderequest.ContainerRequest, string) {
	t.Helper()
	if opts.version == "" {
		opts.version = "0.61.0"
	}
	if opts.prevVersion == "" {
		opts.prevVersion = "0.60.0"
	}
	if opts.schema == 0 {
		opts.schema = 18
	}
	if opts.compatFrom == 0 {
		opts.compatFrom = opts.schema
	}
	if opts.now.IsZero() {
		opts.now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	}
	reqID := nextL3aReqID()
	req := upgraderequest.NewContainerUpgradeRequest(reqID, opts.version, reqID, l3aTestIdentity, opts.now)
	req.WithoutOffsiteBackup = opts.withoutOffsite
	if opts.requestedAt != nil {
		req.RequestedAt = opts.requestedAt.UTC().Format(upgraderequest.TimeLayout)
	}
	if opts.expiresAt != nil {
		req.ExpiresAt = opts.expiresAt.UTC().Format(upgraderequest.TimeLayout)
	}

	stageDir := filepath.Join(dataDir, upgraderequest.StagingDir, req.StagingID)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}

	varlatchdBytes := opts.varlatchdBytes
	if varlatchdBytes == nil {
		varlatchdBytes = []byte("#!/bin/sh\necho varlatchd-" + opts.version + "\n")
	}
	varlatchBytes := opts.varlatchBytes
	if varlatchBytes == nil {
		varlatchBytes = []byte("#!/bin/sh\necho varlatch-" + opts.version + "\n")
	}

	prevSchema := opts.compatFrom
	if !opts.rollbackSafe && opts.schema == prevSchema {
		opts.schema = prevSchema + 1
		opts.compatFrom = opts.schema
	}
	decl := release.Declaration{
		SchemaVersion:      opts.schema,
		CompatibleFrom:     opts.compatFrom,
		RollbackSafe:       opts.rollbackSafe,
		Previous:           &release.Previous{Version: opts.prevVersion, SchemaVersion: prevSchema},
		EndsRollbackWindow: true,
	}
	manifest, err := release.NewManifest(opts.version, decl)
	if err != nil {
		t.Fatalf("NewManifest: %v", err)
	}
	manifestBytes, err := manifest.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if opts.minimumLauncher != "" || opts.securityFloor != "" {
		var raw map[string]any
		if err := json.Unmarshal(manifestBytes, &raw); err != nil {
			t.Fatal(err)
		}
		if opts.minimumLauncher != "" {
			raw["minimumLauncher"] = opts.minimumLauncher
		}
		if opts.securityFloor != "" {
			raw["securityFloor"] = opts.securityFloor
		}
		manifestBytes, err = json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
	}

	arch := runtime.GOARCH
	files := map[string][]byte{
		"release.json": manifestBytes,
		"varlatchd-" + opts.version + "-linux-" + arch: varlatchdBytes,
		"varlatch-" + opts.version + "-linux-" + arch:  varlatchBytes,
	}
	sumsBytes := releasetest.Sums(files)

	writeFile := func(name string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(stageDir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		mode := os.FileMode(0o644)
		if name != "release.json" {
			mode = 0o755
		}
		writeFile(name, data, mode)
	}
	writeFile("SHA256SUMS", sumsBytes, 0o644)
	if opts.unsigned {
		writeFile("UNSIGNED", []byte("dev\n"), 0o644)
	} else {
		if opts.sig == nil {
			t.Fatal("signed release staging requires sigstore fixture")
		}
		bundle := opts.sig.Sign(sumsBytes, release.Identity(opts.version), release.Issuer)
		writeFile("SHA256SUMS.sigstore.json", bundle, 0o644)
	}
	if len(opts.plantTrustedRoot) > 0 {
		writeFile("trusted_root.json", opts.plantTrustedRoot, 0o644)
	}
	if len(opts.extraTUF) > 0 {
		tufDir := filepath.Join(stageDir, upgraderequest.StagedTUFDir)
		if err := os.MkdirAll(tufDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range opts.extraTUF {
			if err := os.WriteFile(filepath.Join(tufDir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	_ = os.Remove(filepath.Join(dataDir, upgraderequest.Dir, upgraderequest.RequestFile))
	if err := upgraderequest.WriteContainerRequest(dataDir, req); err != nil {
		t.Fatalf("WriteContainerRequest: %v", err)
	}
	reqBytes, err := os.ReadFile(filepath.Join(dataDir, upgraderequest.Dir, upgraderequest.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	return req, sha256Hex(reqBytes)
}

func setupL3aFixture(t *testing.T, signed bool) (seedFixture, *Record, *dataDirHandle, *fakeEngine, *fakeSnapshotter, *fakeStarter, *fakeChild, *healthServer) {
	t.Helper()
	fx := makeSeedFixture(t, "0.60.0", signed, nil, nil)
	fx.paths.LauncherVersion = "0.60.0"
	fx.paths.CheckRuntimeVolume = okRuntimeCheck
	fx.paths.ProbeLandlock = okSandboxProbe
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fx.paths.Now = func() time.Time { return now }

	makeAdoptedRecord(t, fx)
	rec, recErr := readRecord(fx.paths.RuntimeDir, "0.1.0")
	if recErr != nil {
		t.Fatalf("readRecord: %v", recErr)
	}
	dh, err := openDataDir(fx.paths.DataDir)
	if err != nil {
		t.Fatalf("openDataDir: %v", err)
	}
	t.Cleanup(func() { dh.Close() })

	eng := newFakeEngine()
	snap := &fakeSnapshotter{}
	starter := &fakeStarter{}
	curChild := newFakeChild(100, "0.60.0", 18)
	hs, err := startHealthServer(fx.paths, HealthReport{Mode: "managed", State: "serving", Healthy: true}, dh)
	if err != nil {
		t.Fatalf("startHealthServer: %v", err)
	}
	t.Cleanup(func() { hs.Close() })
	return fx, rec, dh, eng, snap, starter, curChild, hs
}

// --- 1. Hostile files at claim time & planted trusted_root.json ---

func TestL3aClaimHostileFiles(t *testing.T) {
	t.Run("symlink_request_json", func(t *testing.T) {
		fx, rec, dh, _, _, _, _, _ := setupL3aFixture(t, false)
		target := filepath.Join(fx.paths.DataDir, "decoy.json")
		if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		reqDir := filepath.Join(fx.paths.DataDir, upgraderequest.Dir)
		if err := os.MkdirAll(reqDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(reqDir, upgraderequest.RequestFile)); err != nil {
			t.Fatal(err)
		}
		claimed, refused, err := claimStagedRequest(fx.paths, dh, rec, fx.paths.now())
		if err != nil || claimed != nil || refused == nil {
			t.Fatalf("expected clean refusal for symlink request.json, got claimed=%v refused=%v err=%v", claimed, refused, err)
		}
	})

	t.Run("symlink_staged_binary", func(t *testing.T) {
		fx, rec, dh, _, _, _, _, _ := setupL3aFixture(t, false)
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		arch := runtime.GOARCH
		binPath := filepath.Join(fx.paths.DataDir, upgraderequest.StagingDir, req.ID, "varlatch-0.61.0-linux-"+arch)
		if err := os.Remove(binPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/passwd", binPath); err != nil {
			t.Fatal(err)
		}
		claimed, refused, err := claimStagedRequest(fx.paths, dh, rec, fx.paths.now())
		if err != nil || claimed != nil || refused == nil {
			t.Fatalf("expected refusal for symlinked staged binary, got claimed=%v refused=%v err=%v", claimed, refused, err)
		}
	})

	t.Run("symlink_in_tuf_dir", func(t *testing.T) {
		fx, rec, dh, _, _, _, _, _ := setupL3aFixture(t, false)
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
			extraTUF: map[string][]byte{"root.json": []byte(`{"signed":{}}`)},
		})
		tufFile := filepath.Join(fx.paths.DataDir, upgraderequest.StagingDir, req.ID, upgraderequest.StagedTUFDir, "evil.json")
		if err := os.Symlink("/etc/hosts", tufFile); err != nil {
			t.Fatal(err)
		}
		claimed, refused, err := claimStagedRequest(fx.paths, dh, rec, fx.paths.now())
		if err != nil || claimed != nil || refused == nil {
			t.Fatalf("expected refusal for symlink in tuf/, got claimed=%v refused=%v err=%v", claimed, refused, err)
		}
	})

	t.Run("fifo_request_json_does_not_block", func(t *testing.T) {
		fx, rec, dh, _, _, _, _, _ := setupL3aFixture(t, false)
		reqDir := filepath.Join(fx.paths.DataDir, upgraderequest.Dir)
		if err := os.MkdirAll(reqDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fifoPath := filepath.Join(reqDir, upgraderequest.RequestFile)
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan struct{})
		var refused *claimRefusal
		go func() {
			_, refused, _ = claimStagedRequest(fx.paths, dh, rec, fx.paths.now())
			close(done)
		}()
		select {
		case <-done:
			if refused == nil {
				t.Fatal("expected refusal for FIFO request.json")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("claimStagedRequest blocked on FIFO request.json")
		}
	})

	t.Run("fifo_staged_sums_does_not_block", func(t *testing.T) {
		fx, rec, dh, _, _, _, _, _ := setupL3aFixture(t, false)
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		sumsPath := filepath.Join(fx.paths.DataDir, upgraderequest.StagingDir, req.StagingID, "SHA256SUMS")
		if err := os.Remove(sumsPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(sumsPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan struct{})
		var refused *claimRefusal
		go func() {
			_, refused, _ = claimStagedRequest(fx.paths, dh, rec, fx.paths.now())
			close(done)
		}()
		select {
		case <-done:
			if refused == nil {
				t.Fatal("expected refusal for FIFO SHA256SUMS")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("claimStagedRequest blocked on FIFO SHA256SUMS")
		}
	})

	t.Run("oversize_request_and_sums_and_tuf", func(t *testing.T) {
		fx, rec, dh, _, _, _, _, _ := setupL3aFixture(t, false)
		reqDir := filepath.Join(fx.paths.DataDir, upgraderequest.Dir)
		if err := os.MkdirAll(reqDir, 0o700); err != nil {
			t.Fatal(err)
		}
		bigReq := bytes.Repeat([]byte("a"), upgraderequest.MaxBytes+10)
		if err := os.WriteFile(filepath.Join(reqDir, upgraderequest.RequestFile), bigReq, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, refused, err := claimStagedRequest(fx.paths, dh, rec, fx.paths.now()); err != nil || refused == nil {
			t.Fatalf("expected refusal for oversize request.json, got refused=%v err=%v", refused, err)
		}

		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		sumsPath := filepath.Join(fx.paths.DataDir, upgraderequest.StagingDir, req.StagingID, "SHA256SUMS")
		if err := os.WriteFile(sumsPath, bytes.Repeat([]byte("x"), int(upgraderequest.MaxSumsBytes)+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, refused, err := claimStagedRequest(fx.paths, dh, rec, fx.paths.now()); err != nil || refused == nil {
			t.Fatalf("expected refusal for oversize SHA256SUMS, got refused=%v err=%v", refused, err)
		}

		// Too many TUF files (> MaxTUFFiles).
		manyTUF := map[string][]byte{}
		for i := 0; i < upgraderequest.MaxTUFFiles+1; i++ {
			manyTUF[fmt.Sprintf("f-%02d.json", i)] = []byte(`{}`)
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(), extraTUF: manyTUF,
		})
		if _, refused, err := claimStagedRequest(fx.paths, dh, rec, fx.paths.now()); err != nil || refused == nil {
			t.Fatalf("expected refusal for too many TUF files, got refused=%v err=%v", refused, err)
		}
	})

	t.Run("staging_file_swapped_after_claim_cannot_affect_verify", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		origBin := []byte("#!/bin/sh\necho genuine-0.61.0\n")
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
			varlatchBytes: origBin,
		})
		// Mutate the staging binary right after PhaseClaimed is written (during CheckGates).
		arch := runtime.GOARCH
		stagedBin := filepath.Join(fx.paths.DataDir, upgraderequest.StagingDir, req.ID, "varlatch-0.61.0-linux-"+arch)
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			_ = os.WriteFile(stagedBin, []byte("#!/bin/sh\necho EVIL-SWAPPED\n"), 0o755)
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

		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("RunClaimedRequest failed after staging tamper: %v", err)
		}
		if recAfter.Current.Version != "0.61.0" {
			t.Fatalf("current = %s, want 0.61.0", recAfter.Current.Version)
		}
		publishedBin, err := os.ReadFile(filepath.Join(fx.paths.RuntimeDir, "releases", "0.61.0", "varlatch"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(publishedBin, origBin) {
			t.Fatalf("published varlatch was tampered: got %q, want %q", string(publishedBin), string(origBin))
		}
	})

	t.Run("planted_trusted_root_in_staging_is_ignored_and_runtime_trust_takes_precedence", func(t *testing.T) {
		// Signed image fixture with trusted root A.
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, true)
		// Create a rogue Sigstore CA B and plant its trusted_root.json into staging.
		rogueSig := releasetest.New()
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: false, sig: rogueSig,
			now:              fx.paths.now(),
			plantTrustedRoot: rogueSig.TrustedRootJSON(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil {
			t.Fatal("expected refusal when staged release is signed by rogue CA with planted trusted_root.json")
		}
		if curChild.stopped {
			t.Fatal("serving child must not be stopped when signature verification fails")
		}
		if recAfter.Current.Version != "0.60.0" {
			t.Fatalf("current = %s, want 0.60.0", recAfter.Current.Version)
		}

		// Now install a corrupt runtime/trust/trusted_root.json -> MUST fail closed
		// even for a release signed by the built-in root A!
		trustDir := filepath.Join(fx.paths.RuntimeDir, "trust")
		if err := os.MkdirAll(trustDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(trustDir, "trusted_root.json"), []byte("not-valid-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: false, sig: fx.sigstore, now: fx.paths.now(),
		})
		_, recAfter, err = m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "trusted root") {
			t.Fatalf("expected fail-closed runtime trust root error, got: %v", err)
		}

		// Install rogueSig's trusted root legitimately in runtime/trust/trusted_root.json
		// -> runtime trust root takes precedence over built-in root!
		if err := os.WriteFile(filepath.Join(trustDir, "trusted_root.json"), rogueSig.TrustedRootJSON(), 0o600); err != nil {
			t.Fatal(err)
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: false, sig: rogueSig, now: fx.paths.now(),
		})
		_, recAfter, err = m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("expected runtime/trust/trusted_root.json to verify release: %v", err)
		}
		if recAfter.Current.Version != "0.61.0" {
			t.Fatalf("current = %s, want 0.61.0", recAfter.Current.Version)
		}
	})
}

// --- 2. Watch (inotify + rescan), duplicate, expiry, and cancel ---

func TestL3aWatchDuplicateExpiryAndCancel(t *testing.T) {
	t.Run("inotify_and_rescan_watcher", func(t *testing.T) {
		root := shortTempDir(t)
		dataDir := filepath.Join(root, "data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Start watcher with a long rescan so we prove inotify fires immediately.
		evCh, stopW, err := startRequestWatcher(dataDir, 10*time.Second, nil)
		if err != nil {
			t.Fatalf("startRequestWatcher: %v", err)
		}
		defer stopW()

		// Drain initial startup trigger.
		select {
		case <-evCh:
		case <-time.After(time.Second):
			t.Fatal("expected initial watcher trigger")
		}

		// Write upgrade-request/request.json -> inotify must fire well under 2s.
		reqID := nextL3aReqID()
		req := upgraderequest.NewContainerUpgradeRequest(reqID, "0.61.0", reqID, l3aTestIdentity, time.Now().UTC())
		if err := upgraderequest.WriteContainerRequest(dataDir, req); err != nil {
			t.Fatal(err)
		}
		select {
		case <-evCh:
		case <-time.After(2 * time.Second):
			t.Fatal("inotify watcher did not fire on request.json write")
		}

		// Rescan timer also fires periodically without filesystem events.
		evCh2, stopW2, err := startRequestWatcher(dataDir, 40*time.Millisecond, nil)
		if err != nil {
			t.Fatalf("startRequestWatcher 2: %v", err)
		}
		defer stopW2()
		<-evCh2 // initial
		select {
		case <-evCh2:
		case <-time.After(time.Second):
			t.Fatal("rescan ticker did not fire")
		}
	})

	t.Run("duplicate_id_and_duplicate_sha_ignored", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		req, reqSHA := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		newChild, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("first RunClaimedRequest: %v", err)
		}

		// Re-running with the exact same request.json still on disk -> errRequestAlreadySeen.
		_, _, err = m.RunClaimedRequest(context.Background(), newChild)
		if !errors.Is(err, errRequestAlreadySeen) {
			t.Fatalf("duplicate request error = %v, want errRequestAlreadySeen", err)
		}

		// Re-read record from disk (simulating restart): still seen by ID and SHA-256!
		diskRec, recErr := readRecord(fx.paths.RuntimeDir, "0.1.0")
		if recErr != nil {
			t.Fatal(recErr)
		}
		if !hasSeenRequest(diskRec, req.ID, "") || !hasSeenRequest(diskRec, "", reqSHA) {
			t.Fatalf("expected request id %s and sha %s in SeenRequests: %+v", req.ID, reqSHA, diskRec.SeenRequests)
		}
	})

	t.Run("expired_and_future_skew_refused", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		now := fx.paths.now()
		oldReq := now.Add(-15 * time.Minute)
		oldExp := now.Add(-5 * time.Minute)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true,
			now: now, requestedAt: &oldReq, expiresAt: &oldExp,
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expected expired refusal, got: %v", err)
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != "refused" {
			t.Fatalf("expected refused LastOperation, got: %+v", recAfter.LastOperation)
		}
		// Same expired request must now be ignored as seen rather than looping.
		_, _, err = m.RunClaimedRequest(context.Background(), curChild)
		if !errors.Is(err, errRequestAlreadySeen) {
			t.Fatalf("second attempt on expired request = %v, want errRequestAlreadySeen", err)
		}

		// Future clock skew (> 2m ahead).
		futReq := now.Add(5 * time.Minute)
		futExp := now.Add(15 * time.Minute)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true,
			now: now, requestedAt: &futReq, expiresAt: &futExp,
		})
		_, _, err = m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expected future-skew expiry refusal, got: %v", err)
		}
	})

	t.Run("cancel_before_claim_by_removing_request", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		if err := os.Remove(filepath.Join(fx.paths.DataDir, upgraderequest.Dir, upgraderequest.RequestFile)); err != nil {
			t.Fatal(err)
		}
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if !errors.Is(err, errNoPendingRequest) {
			t.Fatalf("after removing request.json: err = %v, want errNoPendingRequest", err)
		}
	})

	t.Run("cancel_after_claim_before_stopping", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		// Write cancel.json during PreFlightBackup (after PhaseVerified, before PhaseStopping).
		eng.preflightFn = func(*RecordedRelease) error {
			cm := upgraderequest.NewCancelMarker(req.ID, l3aTestIdentity, fx.paths.now())
			return upgraderequest.WriteCancelMarker(fx.paths.DataDir, cm)
		}
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if !errors.Is(err, errRequestCancelled) {
			t.Fatalf("cancel before stopping: err = %v, want errRequestCancelled", err)
		}
		if curChild.stopped {
			t.Fatal("serving child must stay running when cancelled before stopping")
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != "cancelled" || recAfter.LastOperation.RequestID != req.ID {
			t.Fatalf("unexpected LastOperation after cancel: %+v", recAfter.LastOperation)
		}
	})

	t.Run("cancel_ignored_once_stopping_starts", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		// Write cancel.json during offline snapshot (after stopping).
		snap.fn = func(_ context.Context, _ *RecordedRelease, _ string, _ *Operation, onCopied func() error) (SnapshotResult, error) {
			cm := upgraderequest.NewCancelMarker(req.ID, l3aTestIdentity, fx.paths.now())
			if err := upgraderequest.WriteCancelMarker(fx.paths.DataDir, cm); err != nil {
				return SnapshotResult{}, err
			}
			if onCopied != nil {
				if err := onCopied(); err != nil {
					return SnapshotResult{}, err
				}
			}
			return SnapshotResult{ArchiveID: "arc-nocancel", SHA256: sha256Hex([]byte("snap"))}, nil
		}
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("cancel after stopping must be ignored, got err: %v", err)
		}
		if recAfter.Current.Version != "0.61.0" {
			t.Fatalf("current = %s, want 0.61.0", recAfter.Current.Version)
		}
	})
}

// --- 3. Verify & classify refusals ---

func TestL3aVerifyAndClassifyRefusals(t *testing.T) {
	t.Run("not_newer", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.60.0", prevVersion: "0.59.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "not newer") {
			t.Fatalf("expected not-newer refusal, got: %v", err)
		}
	})

	t.Run("prerelease_refused_unless_opted_in", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0-rc.1", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "prerelease") {
			t.Fatalf("expected prerelease refusal, got: %v", err)
		}

		// Opt in via VARLATCH_RELEASES_PRERELEASE=1 -> succeeds.
		fx.paths.Env = func(k string) string {
			if k == envReleasesPrerelease {
				return "1"
			}
			return ""
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0-rc.1", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m2 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err = m2.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("expected prerelease with opt-in to succeed, got: %v", err)
		}
		if recAfter.Current.Version != "0.61.0-rc.1" {
			t.Fatalf("current = %s, want 0.61.0-rc.1", recAfter.Current.Version)
		}
	})

	t.Run("below_floor", func(t *testing.T) {
		fx, rec, dh, eng, snap, starter, _, hs := setupL3aFixture(t, false)
		rec.Floor = "0.62.0"
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		err := m.validateUpgradePreStop(context.Background(), rec, &verifiedSeed{version: "0.61.0"})
		if err == nil || !strings.Contains(err.Error(), "below floor") {
			t.Fatalf("expected below-floor refusal, got: %v", err)
		}
	})

	t.Run("minimum_launcher", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true,
			minimumLauncher: "0.65.0", now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		// Manifest format 2 has no minimumLauncher key, so the manifest is
		// refused as unknown until format 3 (slice L5) defines it.
		if err == nil || !strings.Contains(err.Error(), `unknown key "minimumLauncher"`) {
			t.Fatalf("expected unknown-key refusal for minimumLauncher, got: %v", err)
		}
	})

	t.Run("previously_undone", func(t *testing.T) {
		fx, rec, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		rec.Undone = []string{"0.61.0"}
		if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.60.0", nil); err != nil {
			t.Fatal(err)
		}
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "previously undone") {
			t.Fatalf("expected undone refusal, got: %v", err)
		}
	})

	t.Run("target_schema_mismatch_removes_unpublished_dir", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", schema: 18, compatFrom: 18, rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			if rel.Version == "0.61.0" {
				st.Binary.SchemaVersion = 99 // mismatch!
			} else {
				st.Binary.SchemaVersion = 18
			}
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
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "signed release.json declares 18") {
			t.Fatalf("expected target schema mismatch refusal, got: %v", err)
		}
		if _, statErr := os.Lstat(filepath.Join(fx.paths.RuntimeDir, "releases", "0.61.0")); !os.IsNotExist(statErr) {
			t.Fatalf("expected unpublished releases/0.61.0 to be removed on schema mismatch, statErr=%v", statErr)
		}
	})

	t.Run("irreversible_not_rollback_safe_and_security_floor_and_migration_window", func(t *testing.T) {
		// 1. Not rollback-safe.
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: false, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "rollback-safe") {
			t.Fatalf("expected not-rollback-safe refusal, got: %v", err)
		}

		// 2. securityFloor: not a format 2 key, refused as unknown until
		// format 3 (slice L5).
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, securityFloor: "0.61.0", unsigned: true, now: fx.paths.now(),
		})
		_, _, err = m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), `unknown key "securityFloor"`) {
			t.Fatalf("expected unknown-key refusal for securityFloor, got: %v", err)
		}

		// 3. Ends an open migration rollback window.
		eng.windowEnded = true
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, endsRollbackWindow: true, unsigned: true, now: fx.paths.now(),
		})
		_, _, err = m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "rollback window") {
			t.Fatalf("expected migration rollback window refusal, got: %v", err)
		}
	})

	t.Run("unsigned_staged_release_refused_on_signed_image", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, true)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil {
			t.Fatal("expected unsigned staged release to be refused on a signed image")
		}
	})
}

// --- 4. Fast-path rollback from a staged request ---

func TestL3aFastPathRollbackRequest(t *testing.T) {
	t.Run("safe_rollback_succeeds_without_db_restore", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		childV2, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("upgrade to 0.61.0: %v", err)
		}
		snapsBefore := snap.called
		dataOpsBefore := len(eng.opNames())

		_ = os.Remove(filepath.Join(fx.paths.DataDir, upgraderequest.Dir, upgraderequest.RequestFile))
		rbReq := upgraderequest.NewContainerRollbackRequest(nextL3aReqID(), "0.60.0", l3aTestIdentity, fx.paths.now())
		if err := upgraderequest.WriteContainerRequest(fx.paths.DataDir, rbReq); err != nil {
			t.Fatal(err)
		}
		_, recAfter, err := m.RunClaimedRequest(context.Background(), childV2)
		if err != nil {
			t.Fatalf("fast-path rollback failed: %v", err)
		}
		if recAfter.Current.Version != "0.60.0" {
			t.Fatalf("current after rollback = %s, want 0.60.0", recAfter.Current.Version)
		}
		if recAfter.Previous != nil {
			t.Fatalf("previous after rollback should be nil, got %+v", recAfter.Previous)
		}
		if snap.called != snapsBefore {
			t.Fatalf("fast-path rollback should not take a snapshot (called %d -> %d)", snapsBefore, snap.called)
		}
		for _, opName := range eng.opNames()[dataOpsBefore:] {
			if opName != "prune" {
				t.Fatalf("fast-path rollback must not touch DB via data ops: got %v", eng.opNames()[dataOpsBefore:])
			}
		}
	})

	t.Run("unsafe_rollback_refuses_and_points_to_snapshot", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		childV2, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("upgrade to 0.61.0: %v", err)
		}

		// Simulate previous release unable to open upgraded DB.
		eng.schemaStFn = func(rel *RecordedRelease) (schemaStatusReport, error) {
			var st schemaStatusReport
			st.Binary.SchemaVersion = 18
			st.Database = &struct {
				SchemaVersion    int64  `json:"schemaVersion"`
				CompatibleFrom   int64  `json:"compatibleFrom"`
				CreatedByRelease string `json:"createdByRelease"`
				UpdatedByRelease string `json:"updatedByRelease"`
			}{SchemaVersion: 19, CompatibleFrom: 19}
			st.Opens = (rel.Version == "0.61.0")
			st.KeyRotationStatus = "idle"
			return st, nil
		}
		_ = os.Remove(filepath.Join(fx.paths.DataDir, upgraderequest.Dir, upgraderequest.RequestFile))
		rbReq := upgraderequest.NewContainerRollbackRequest(nextL3aReqID(), "0.60.0", l3aTestIdentity, fx.paths.now())
		if err := upgraderequest.WriteContainerRequest(fx.paths.DataDir, rbReq); err != nil {
			t.Fatal(err)
		}
		_, recAfter, err := m.RunClaimedRequest(context.Background(), childV2)
		if err == nil {
			t.Fatal("expected rollback refusal when previous cannot open DB")
		}
		if !strings.Contains(err.Error(), "arc-test-001") || !strings.Contains(err.Error(), "snapshot.vltbak") {
			t.Fatalf("refusal should point operator to snapshot archive and path, got: %v", err)
		}
		if recAfter.Current.Version != "0.61.0" {
			t.Fatalf("current must remain 0.61.0, got %s", recAfter.Current.Version)
		}
		if childV2.(*fakeChild).stopped {
			t.Fatal("serving child must not be stopped when rollback is refused")
		}
	})
}

// --- 5. Pre-flight backup failure (zero downtime) & Audit payload over channel ---

func TestL3aPreFlightBackupAndAuditPayload(t *testing.T) {
	t.Run("preflight_failure_zero_downtime", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		eng.preflightFn = func(*RecordedRelease) error {
			return errors.New("S3 bucket unreachable")
		}
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "S3 bucket unreachable") {
			t.Fatalf("expected pre-flight failure, got: %v", err)
		}
		if curChild.stopped {
			t.Fatal("serving child must stay running when pre-flight backup fails")
		}
		if snap.called != 0 {
			t.Fatalf("offline snapshot must not run after pre-flight failure, got %d calls", snap.called)
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != "refused" {
			t.Fatalf("expected refused LastOperation, got: %+v", recAfter.LastOperation)
		}
	})

	t.Run("open_receives_upgrade_audit_from_record", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		req, _ := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		newChild, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err != nil {
			t.Fatalf("RunClaimedRequest: %v", err)
		}
		if eng.preflightCalls != 1 {
			t.Fatalf("preflightCalls = %d, want 1", eng.preflightCalls)
		}
		fc := newChild.(*fakeChild)
		if fc.openAudit == nil {
			t.Fatal("expected non-nil UpgradeAudit passed on Open after commit")
		}
		if fc.openAudit.OperationID != recAfter.LastOperation.ID ||
			fc.openAudit.RequestID != req.ID ||
			fc.openAudit.From != "0.60.0" ||
			fc.openAudit.To != "0.61.0" ||
			fc.openAudit.SnapshotArchiveID != "arc-test-001" ||
			fc.openAudit.VarlatchdSHA256 != recAfter.Current.Binaries.Varlatchd ||
			fc.openAudit.ReleaseJSONSHA256 != recAfter.Current.Binaries.ReleaseJSON ||
			fc.openAudit.SumsSHA256 != recAfter.Current.SumsSHA256 {
			t.Fatalf("unexpected UpgradeAudit: %+v", fc.openAudit)
		}
	})
}

// --- 6. Custody attestations & Destinations-file rule ---

func TestL3aDestinationsRuleAndCustodyAttestation(t *testing.T) {
	t.Run("custody_attestations", func(t *testing.T) {
		if err := checkCustodyAttestations(custodyStatusReport{}); err == nil ||
			!strings.Contains(err.Error(), "root-kek") || !strings.Contains(err.Error(), "backup-key") {
			t.Fatalf("expected both keys missing, got: %v", err)
		}
		if err := checkCustodyAttestations(custodyStatusReport{
			Attestations: map[string]json.RawMessage{"root-kek": json.RawMessage(`{"method":"copy"}`)},
		}); err == nil || !strings.Contains(err.Error(), "backup-key") {
			t.Fatalf("expected backup-key missing, got: %v", err)
		}
		if err := checkCustodyAttestations(custodyStatusReport{
			Attestations: map[string]json.RawMessage{"backup-key": json.RawMessage(`{"method":"copy"}`)},
		}); err == nil || !strings.Contains(err.Error(), "root-kek") {
			t.Fatalf("expected root-kek missing, got: %v", err)
		}
		if err := checkCustodyAttestations(custodyStatusReport{
			Attestations: map[string]json.RawMessage{
				"root-kek":   json.RawMessage(`{"method":"copy"}`),
				"backup-key": json.RawMessage(`{"method":"copy"}`),
			},
		}); err != nil {
			t.Fatalf("expected both attestations accepted, got: %v", err)
		}
	})

	t.Run("destinations_file_locations_and_hosted_refusal", func(t *testing.T) {
		makeEnv := func(t *testing.T) (Paths, string) {
			t.Helper()
			root := shortTempDir(t)
			p := Paths{
				DataDir:    filepath.Join(root, "data"),
				RuntimeDir: filepath.Join(root, "runtime"),
				ConfDir:    filepath.Join(root, "conf"),
				KeysDir:    filepath.Join(root, "keys"),
			}
			for _, d := range []string{p.DataDir, p.RuntimeDir, p.ConfDir, p.KeysDir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			confPath := filepath.Join(p.ConfDir, "varlatchd.conf")
			return p, confPath
		}

		// 1. No backup_destinations_file configured.
		p, confPath := makeEnv(t)
		if err := os.WriteFile(confPath, []byte("data_dir = "+p.DataDir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil || !strings.Contains(err.Error(), "no backup destination") {
			t.Fatalf("expected unset destination refusal, got: %v", err)
		}

		// 2. Destinations file inside data volume -> refused.
		p, confPath = makeEnv(t)
		badDest := filepath.Join(p.DataDir, "dests.json")
		if err := os.WriteFile(badDest, []byte(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","writeCredentialsFile":"/etc/varlatch/c"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+badDest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil {
			t.Fatal("expected refusal for destinations file inside data volume")
		}

		// 3. Symlink inside confDir pointing into data volume -> refused.
		p, confPath = makeEnv(t)
		dataDest := filepath.Join(p.DataDir, "dests.json")
		if err := os.WriteFile(dataDest, []byte(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","writeCredentialsFile":"/etc/varlatch/c"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		symDest := filepath.Join(p.ConfDir, "dests.json")
		if err := os.Symlink(dataDest, symDest); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+symDest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil {
			t.Fatal("expected refusal for symlinked destinations file resolving into data volume")
		}

		// 4. Credentials file inside data volume -> refused.
		p, confPath = makeEnv(t)
		dataCred := filepath.Join(p.DataDir, "creds.json")
		if err := os.WriteFile(dataCred, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		confDest := filepath.Join(p.ConfDir, "dests.json")
		destJSON := fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","writeCredentialsFile":%q}}`, dataCred)
		if err := os.WriteFile(confDest, []byte(destJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+confDest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil {
			t.Fatal("expected refusal for credentials file inside data volume")
		}

		// 5. Symlinked credentials file inside confDir pointing into data volume -> refused.
		p, confPath = makeEnv(t)
		dataCred = filepath.Join(p.DataDir, "creds.json")
		if err := os.WriteFile(dataCred, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		symCred := filepath.Join(p.ConfDir, "creds.json")
		if err := os.Symlink(dataCred, symCred); err != nil {
			t.Fatal(err)
		}
		confDest = filepath.Join(p.ConfDir, "dests.json")
		destJSON = fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","writeCredentialsFile":%q}}`, symCred)
		if err := os.WriteFile(confDest, []byte(destJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+confDest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil {
			t.Fatal("expected refusal for symlinked credentials file pointing into data volume")
		}

		// 6. Hosted-only destination refused.
		for _, spec := range []string{
			`{"offsite":{"type":"hosted"}}`,
			`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","hosted":true}}`,
			`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","uploadOnly":true}}`,
		} {
			p, confPath = makeEnv(t)
			confDest = filepath.Join(p.ConfDir, "dests.json")
			if err := os.WriteFile(confDest, []byte(spec), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+confDest+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := validateManagedBackupDestinations(p, confPath); err == nil || !(strings.Contains(err.Error(), "hosted-only") || strings.Contains(err.Error(), "upload-only")) || !strings.Contains(err.Error(), "--without-offsite-backup") {
				t.Fatalf("spec %s: expected hosted-only or upload-only refusal naming the waiver, got: %v", spec, err)
			}
		}

		// 6b. The hosted destination a pairing in the container wrote: known,
		// and refused without the waiver like any hosted-only one.
		p, confPath = makeEnv(t)
		oldRuntime := clouddir.RuntimeDir
		clouddir.RuntimeDir = p.RuntimeDir
		t.Cleanup(func() { clouddir.RuntimeDir = oldRuntime })
		t.Setenv("VARLATCH_IMAGE", "varlatchd")
		cloud := filepath.Join(p.RuntimeDir, clouddir.Name)
		if err := os.MkdirAll(cloud, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{
			confPath:                                        "releases = managed\n",
			filepath.Join(p.RuntimeDir, RecordFile):         "{}",
			filepath.Join(cloud, clouddir.ConfFile):         "backup_destinations_file = " + filepath.Join(cloud, clouddir.DestinationsFile) + "\nbackup_destination = hosted\n",
			filepath.Join(cloud, clouddir.DestinationsFile): `{"hosted":{"kind":"hosted","endpoint":"https://backup.example.com","installationId":"inst_a","installationRef":"hbi_a","deliveryCredentialFile":"c.json"}}`,
		} {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, off, err := classifyManagedOffsite(p, confPath); err != nil || off != managedbackup.HostedOnly {
			t.Fatalf("a paired container: %q %v", off, err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil || !strings.Contains(err.Error(), "deliver copies there but not read them") {
			t.Fatalf("a paired container's refusal: %v", err)
		}
		// Settings that cannot be read are never "no destination": an error,
		// which no waiver passes.
		if err := os.Chmod(filepath.Join(cloud, clouddir.ConfFile), 0); err != nil {
			t.Fatal(err)
		}
		if _, off, err := classifyManagedOffsite(p, confPath); os.Geteuid() != 0 && err == nil {
			t.Fatalf("unreadable Cloud settings: %q", off)
		}
		t.Setenv("VARLATCH_IMAGE", "")

		// 7. Valid destinations file on confDir + credentials on keysDir -> accepted!
		p, confPath = makeEnv(t)
		keyCred := filepath.Join(p.KeysDir, "s3.creds")
		if err := os.WriteFile(keyCred, []byte(`{}`), 0o400); err != nil {
			t.Fatal(err)
		}
		confDest = filepath.Join(p.ConfDir, "dests.json")
		destJSON = fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"vl","writeCredentialsFile":%q}}`, keyCred)
		if err := os.WriteFile(confDest, []byte(destJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+confDest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err != nil {
			t.Fatalf("expected valid destinations config to pass, got: %v", err)
		}

		// 8. The documented layout (docs/self-hosting/docker-and-coolify.md):
		// /keys mounted read-only, only the conf FILE under /etc/varlatch, and
		// the destinations file and its credentials both on /keys -> accepted.
		p, confPath = makeEnv(t)
		keyCred = filepath.Join(p.KeysDir, "s3-write.json")
		if err := os.WriteFile(keyCred, []byte(`{}`), 0o400); err != nil {
			t.Fatal(err)
		}
		keysDest := filepath.Join(p.KeysDir, "backup-destinations.json")
		if err := os.WriteFile(keysDest, []byte(fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"vl","writeCredentialsFile":%q}}`, keyCred)), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+keysDest+"\nbackup_destination = offsite\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err != nil {
			t.Fatalf("documented layout (destinations file on /keys) must pass, got: %v", err)
		}

		// 9. Destinations file on the runtime volume -> refused, naming both
		// allowed places.
		p, confPath = makeEnv(t)
		rtDest := filepath.Join(p.RuntimeDir, "backup-destinations.json")
		if err := os.WriteFile(rtDest, []byte(`{"offsite":{"type":"hosted"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, []byte("backup_destinations_file = "+rtDest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := validateManagedBackupDestinations(p, confPath); err == nil || !strings.Contains(err.Error(), "runtime volume") || !strings.Contains(err.Error(), p.KeysDir) || !strings.Contains(err.Error(), p.ConfDir) {
			t.Fatalf("expected runtime-volume refusal naming both places, got: %v", err)
		}
	})
}

// --- 7. Trusted offline snapshot: byte-equal read-back & restore --check ---

var (
	snapStubOnce  sync.Once
	snapStubBytes []byte
	snapStubErr   error
)

func buildSnapshotStubBinary(t *testing.T) []byte {
	t.Helper()
	snapStubOnce.Do(func() {
		dir, err := os.MkdirTemp("", "vl-snap-stub-")
		if err != nil {
			snapStubErr = err
			return
		}
		defer os.RemoveAll(dir)
		src := `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

func main() {
	if len(os.Args) < 4 || os.Args[1] != "admin" {
		os.Exit(2)
	}
	switch {
	case os.Args[2] == "custody" && os.Args[3] == "status":
		fmt.Println("{\"rootKekVersion\":1,\"attestations\":{\"root-kek\":{\"method\":\"copy\"},\"backup-key\":{\"method\":\"copy\"}}}")
	case os.Args[2] == "backup" && os.Args[3] == "run":
		if os.Getenv("SNAP_EXPECT_LOCAL_ONLY") == "1" &&
			(!slices.Contains(os.Args, "--local-only") || slices.Contains(os.Args, "--verify-remote")) {
			fmt.Fprintln(os.Stderr, "expected a local-only backup run")
			os.Exit(2)
		}
		if code, _ := strconv.Atoi(os.Getenv("SNAP_BACKUP_EXIT")); code != 0 {
			fmt.Fprintln(os.Stderr, os.Getenv("SNAP_BACKUP_STDERR"))
			os.Exit(code)
		}
		dataDir := os.Getenv("SNAP_DATA_DIR")
		bdir := filepath.Join(dataDir, "backups")
		if err := os.MkdirAll(bdir, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		arcPath := filepath.Join(bdir, "arc-001.vltbak")
		if err := os.WriteFile(arcPath, []byte("VLTBAK-TRUSTED-SNAPSHOT-PAYLOAD\n"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("{\"path\":%q,\"archiveId\":\"arc-001\",\"sha256\":%q,\"remoteSha256\":%q,\"createdAt\":\"2026-06-01T12:00:00Z\"}\n",
			arcPath, os.Getenv("SNAP_LOCAL_SHA"), os.Getenv("SNAP_REMOTE_SHA"))
	case os.Args[2] == "backup" && os.Args[3] == "restore":
		fmt.Printf("{\"archiveId\":%q,\"installation\":%q}\n",
			os.Getenv("SNAP_CHECK_ARC"), os.Getenv("SNAP_CHECK_INST"))
	default:
		os.Exit(2)
	}
}
`
		srcPath := filepath.Join(dir, "main.go")
		binPath := filepath.Join(dir, "stub")
		if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
			snapStubErr = err
			return
		}
		cmd := exec.Command("go", "build", "-o", binPath, srcPath)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			snapStubErr = fmt.Errorf("building snapshot stub: %w\n%s", err, string(out))
			return
		}
		snapStubBytes, snapStubErr = os.ReadFile(binPath)
	})
	if snapStubErr != nil {
		t.Fatal(snapStubErr)
	}
	return snapStubBytes
}

func TestL3aTrustedSnapshotByteEqualAndRestoreCheck(t *testing.T) {
	stubBin := buildSnapshotStubBinary(t)
	setupSnapEnv := func(t *testing.T, remoteSHA, checkArchiveID, checkInst string, backupExit int, backupStderr string) (*trustedBackupSnapshotter, *RecordedRelease, string, *Operation) {
		t.Helper()
		fx := makeSeedFixture(t, "0.60.0", false, stubBin, nil)
		credPath := filepath.Join(fx.paths.ConfDir, "s3.creds")
		if err := os.WriteFile(credPath, []byte("{}\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		destPath := filepath.Join(fx.paths.ConfDir, "destinations.json")
		destJSON := fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"vl","writeCredentialsFile":%q}}`, credPath)
		if err := os.WriteFile(destPath, []byte(destJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.paths.ConfPath, []byte("data_dir = "+fx.paths.DataDir+"\nbackup_destinations_file = "+destPath+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		seed, err := verifySeed(fx.paths, "varlatchd")
		if err != nil {
			t.Fatal(err)
		}
		defer seed.Close()
		rel, err := publishSeedToRuntime(fx.paths, seed)
		if err != nil {
			t.Fatal(err)
		}
		dh, err := openDataDir(fx.paths.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dh.Close() })
		t.Setenv("SNAP_DATA_DIR", fx.paths.DataDir)
		t.Setenv("SNAP_LOCAL_SHA", sha256Hex([]byte("VLTBAK-TRUSTED-SNAPSHOT-PAYLOAD\n")))
		t.Setenv("SNAP_REMOTE_SHA", remoteSHA)
		t.Setenv("SNAP_CHECK_ARC", checkArchiveID)
		t.Setenv("SNAP_CHECK_INST", checkInst)
		t.Setenv("SNAP_BACKUP_EXIT", fmt.Sprintf("%d", backupExit))
		t.Setenv("SNAP_BACKUP_STDERR", backupStderr)
		eng := &realOpEngine{paths: fx.paths, confPath: fx.paths.ConfPath, dataDir: dh}
		op := &Operation{ID: "op-snap-001", InstallationID: "inst-abc"}
		return &trustedBackupSnapshotter{engine: eng}, rel, "0.60.0", op
	}

	archiveBytes := []byte("VLTBAK-TRUSTED-SNAPSHOT-PAYLOAD\n")
	archiveSHA := sha256Hex(archiveBytes)
	wrongSHA := sha256Hex([]byte("CORRUPTED-REMOTE-ARCHIVE\n"))

	t.Run("byte_equal_and_restore_check_pass", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, archiveSHA, "arc-001", "inst-abc", 0, "")
		copiedCalled := false
		res, err := snap.TakeSnapshot(context.Background(), rel, floor, op, func() error {
			copiedCalled = true
			return nil
		})
		if err != nil {
			t.Fatalf("TakeSnapshot failed: %v", err)
		}
		if !copiedCalled {
			t.Fatal("expected onCopied hook to be called")
		}
		if res.ArchiveID != "arc-001" || res.SHA256 != archiveSHA {
			t.Fatalf("unexpected snapshot result: %+v", res)
		}
		kept, err := os.ReadFile(filepath.Join(snap.engine.paths.RuntimeDir, "snapshots", op.ID, "snapshot.vltbak"))
		if err != nil || !bytes.Equal(kept, archiveBytes) {
			t.Fatalf("protected snapshot bytes mismatch: err=%v got=%q", err, string(kept))
		}
		fingerprint, err := snap.engine.OffsiteFingerprint()
		if err != nil || res.Destination != fingerprint || res.DeliveredAt != snap.engine.paths.now().UTC().Format(time.RFC3339) {
			t.Fatalf("delivery = %q to %q, want now to %q (%v)", res.DeliveredAt, res.Destination, fingerprint, err)
		}
	})

	t.Run("destination_changed_meanwhile_is_not_recorded", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, archiveSHA, "arc-001", "inst-abc", 0, "")
		res, err := snap.TakeSnapshot(context.Background(), rel, floor, op, func() error {
			f, err := os.OpenFile(filepath.Join(snap.engine.paths.ConfDir, "destinations.json"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = f.WriteString("\n")
			return err
		})
		if err != nil || res.ArchiveID != "arc-001" || res.DeliveredAt != "" || res.Destination != "" {
			t.Fatalf("snapshot = %+v, %v; want one without a recorded delivery", res, err)
		}
	})

	t.Run("early_checks_without_the_backup", func(t *testing.T) {
		snap, rel, floor, _ := setupSnapEnv(t, archiveSHA, "arc-001", "inst-abc", 1, "bucket unreachable")
		eng := snap.engine
		if err := eng.PreFlightBackup(context.Background(), rel, floor, false, false); err == nil || !strings.Contains(err.Error(), "bucket unreachable") {
			t.Fatalf("full pre-flight: err = %v, want the backup's failure", err)
		}
		if err := eng.PreFlightBackup(context.Background(), rel, floor, false, true); err != nil {
			t.Fatalf("checks only: %v", err)
		}
		if err := os.Remove(filepath.Join(eng.paths.ConfDir, "destinations.json")); err != nil {
			t.Fatal(err)
		}
		if err := eng.PreFlightBackup(context.Background(), rel, floor, false, true); err == nil {
			t.Fatal("checks only accepted a missing destinations file")
		}
	})

	t.Run("byte_equal_mismatch_refused", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, wrongSHA, "arc-001", "inst-abc", 0, "")
		_, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil)
		if err == nil || !strings.Contains(err.Error(), "byte-equal read-back mismatch") {
			t.Fatalf("expected byte-equal mismatch error, got: %v", err)
		}
	})

	t.Run("waiver_keeps_and_checks_local_snapshot", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, "", "arc-001", "inst-abc", 0, "")
		if err := os.WriteFile(snap.engine.confPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SNAP_EXPECT_LOCAL_ONLY", "1")
		op.Offsite = launcherchan.OffsiteWaived
		res, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil)
		if err != nil || res.Note != waivedSnapshotNote || res.SHA256 != archiveSHA || res.DeliveredAt != "" {
			t.Fatalf("waived snapshot: %+v, %v", res, err)
		}
		kept, err := os.ReadFile(filepath.Join(snap.engine.paths.RuntimeDir, "snapshots", op.ID, "snapshot.vltbak"))
		if err != nil || !bytes.Equal(kept, archiveBytes) {
			t.Fatalf("protected snapshot bytes mismatch: err=%v got=%q", err, kept)
		}
		t.Setenv("SNAP_CHECK_INST", "inst-OTHER")
		if _, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil); err == nil || !strings.Contains(err.Error(), "inst-OTHER") {
			t.Fatalf("expected restore check to refuse wrong installation, got: %v", err)
		}
	})

	t.Run("missing_remote_sha_refused", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, "", "arc-001", "inst-abc", 0, "")
		_, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil)
		if err == nil || !strings.Contains(err.Error(), "downloaded archive SHA-256") {
			t.Fatalf("expected missing remoteSha256 refusal, got: %v", err)
		}
	})

	t.Run("upload_only_403_refused_with_guided_hint", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, "", "", "", 1, "AccessDenied: key may not read")
		_, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil)
		if err == nil || !strings.Contains(err.Error(), "guided upgrade path") {
			t.Fatalf("expected guided-path upload-only refusal, got: %v", err)
		}
	})

	t.Run("wrong_installation_refused", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, archiveSHA, "arc-001", "inst-OTHER", 0, "")
		_, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil)
		if err == nil || !strings.Contains(err.Error(), "inst-OTHER") {
			t.Fatalf("expected wrong-installation refusal, got: %v", err)
		}
	})

	t.Run("wrong_archive_id_refused", func(t *testing.T) {
		snap, rel, floor, op := setupSnapEnv(t, archiveSHA, "arc-WRONG", "inst-abc", 0, "")
		_, err := snap.TakeSnapshot(context.Background(), rel, floor, op, nil)
		if err == nil || !strings.Contains(err.Error(), "arc-WRONG") {
			t.Fatalf("expected wrong-archiveId refusal, got: %v", err)
		}
	})
}

// --- 8. Space check boundaries before PhaseVerified ---

func TestL3aSpaceCheckBoundariesBeforeVerified(t *testing.T) {
	dbBytes := int64(10 << 20)      // 10 MiB
	releaseBytes := int64(40 << 20) // 40 MiB
	needData := uint64(2*dbBytes) + dataSpaceMarginBytes
	needRT := uint64(releaseBytes) + uint64(dbBytes) + runtimeMinFreeBytes

	cases := []struct {
		name      string
		availData uint64
		availRT   uint64
		wantErr   string
	}{
		{"data_below_by_1", needData - 1, needRT + 1024, "data volume"},
		{"data_exact", needData, needRT, ""},
		{"data_above_by_1", needData + 1, needRT, ""},
		{"runtime_below_by_1", needData + 1024, needRT - 1, "runtime volume"},
		{"runtime_exact", needData, needRT, ""},
		{"runtime_above_by_1", needData, needRT + 1, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Paths{
				DataDir:    "/fake/data",
				RuntimeDir: "/fake/runtime",
				FreeSpace: func(path string) (uint64, error) {
					if path == "/fake/data" {
						return tc.availData, nil
					}
					return tc.availRT, nil
				},
			}
			eng := &realOpEngine{paths: p}
			err := eng.CheckSpace(dbBytes, releaseBytes)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("CheckSpace unexpected error: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("CheckSpace err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	// Verify refusal inside RunClaimedRequest happens BEFORE PhaseVerified and BEFORE stopping.
	t.Run("space_refusal_stops_before_verified_with_zero_downtime", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		var sawReleaseBytes int64
		eng.spaceFn = func(dbB, relB int64) error {
			sawReleaseBytes = relB
			return errors.New("insufficient free space on runtime volume")
		}
		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil || !strings.Contains(err.Error(), "insufficient free space") {
			t.Fatalf("expected space refusal, got: %v", err)
		}
		if sawReleaseBytes <= 0 {
			t.Fatalf("expected CheckSpace to receive positive releaseBytes, got %d", sawReleaseBytes)
		}
		if curChild.stopped {
			t.Fatal("serving child must not be stopped on space refusal")
		}
		if _, statErr := os.Lstat(filepath.Join(fx.paths.RuntimeDir, "releases", "0.61.0")); !os.IsNotExist(statErr) {
			t.Fatal("release must not be published when pre-verified space check fails")
		}
		if recAfter.LastOperation == nil || recAfter.LastOperation.Outcome != "refused" {
			t.Fatalf("expected refused LastOperation, got: %+v", recAfter.LastOperation)
		}
	})
}

// --- 9. Retention & Status Surface ---

func TestL3aRetentionAndStatusSurface(t *testing.T) {
	t.Run("retention_keeps_last_op_previous_snapshot_and_under_30d", func(t *testing.T) {
		root := shortTempDir(t)
		rt := filepath.Join(root, "runtime")
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		oldTime := now.Add(-45 * 24 * time.Hour)
		freshTime := now.Add(-5 * 24 * time.Hour)

		mkAgedDir := func(sub string, mt time.Time) string {
			p := filepath.Join(rt, sub)
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, mt, mt); err != nil {
				t.Fatal(err)
			}
			return p
		}
		oldSnap := mkAgedDir("snapshots/op-old", oldTime)
		freshSnap := mkAgedDir("snapshots/op-fresh", freshTime)
		lastOpSnap := mkAgedDir("snapshots/op-last", oldTime)
		prevSnap := mkAgedDir("snapshots/op-prev", oldTime)
		oldClaim := mkAgedDir("claims/req-old", oldTime)
		freshClaim := mkAgedDir("claims/req-fresh", freshTime)
		lastOpClaim := mkAgedDir("claims/req-last", oldTime)
		partialClaim := mkAgedDir("claims/req-x.partial", freshTime)
		partialRel := mkAgedDir("releases/0.62.0.partial", freshTime)

		rec := &Record{
			Current:          &RecordedRelease{Version: "0.61.0"},
			Previous:         &RecordedRelease{Version: "0.60.0"},
			PreviousSnapshot: &PairSnapshot{OperationID: "op-prev", ArchiveID: "arc-prev"},
			LastOperation:    &CompletedOperation{ID: "op-last", RequestID: "req-last"},
		}
		pruneRuntimeRetention(rt, rec, "0.60.0", now)

		mustExist := []string{freshSnap, lastOpSnap, prevSnap, freshClaim, lastOpClaim}
		for _, p := range mustExist {
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("expected %s to be kept, err=%v", p, err)
			}
		}
		mustGone := []string{oldSnap, oldClaim, partialClaim, partialRel}
		for _, p := range mustGone {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Errorf("expected %s to be pruned, err=%v", p, err)
			}
		}
	})

	t.Run("status_shows_claimed_request_phase_and_refusal_reason", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		req, reqSHA := stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
			version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
		})
		eng.windowEnded = true

		// Capture active operation status during Pre-stop (after PhaseClaimed).
		var mu sync.Mutex
		var activeSnap HealthReport
		eng.schemaStFn = func(*RecordedRelease) (schemaStatusReport, error) {
			mu.Lock()
			activeSnap = hs.current()
			mu.Unlock()
			var st schemaStatusReport
			st.Binary.SchemaVersion = 18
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

		m := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		if err == nil {
			t.Fatal("expected refusal for open migration rollback window")
		}

		// Check in-flight snapshot captured during claim/verify.
		if activeSnap.Operation == nil || activeSnap.Operation.RequestID != req.ID || activeSnap.Operation.RequestSHA256 != reqSHA || activeSnap.Operation.Phase != string(PhaseClaimed) {
			t.Fatalf("unexpected in-flight Operation status: %+v", activeSnap.Operation)
		}

		// Check final launcher-status.json and launcher status text.
		finalSnap := hs.current()
		if finalSnap.LastOperation == nil || finalSnap.LastOperation.Outcome != "refused" ||
			finalSnap.LastOperation.RequestID != req.ID || !strings.Contains(finalSnap.LastOperation.Reason, "rollback window") {
			t.Fatalf("unexpected final LastOperation status: %+v", finalSnap.LastOperation)
		}
		rawStatus, err := os.ReadFile(filepath.Join(fx.paths.DataDir, launcherchan.StatusFile))
		if err != nil {
			t.Fatalf("reading launcher-status.json: %v", err)
		}
		var diskStatus HealthReport
		if err := json.Unmarshal(rawStatus, &diskStatus); err != nil {
			t.Fatal(err)
		}
		if diskStatus.LastOperation == nil || diskStatus.LastOperation.RequestID != req.ID || diskStatus.LastOperation.Reason == "" {
			t.Fatalf("launcher-status.json missing requestId/reason: %+v", diskStatus.LastOperation)
		}
		var text bytes.Buffer
		writeStatusText(&text, finalSnap, "live")
		if !strings.Contains(text.String(), req.ID) || !strings.Contains(text.String(), "rollback window") {
			t.Fatalf("launcher status text missing requestId or refusal reason:\n%s", text.String())
		}
	})
}

// --- 10. Crash recovery at all new L3a durable steps ---

func TestL3aCrashRecoveryAtNewDurableSteps(t *testing.T) {
	crashPoints := []struct {
		point   string
		preStop bool
	}{
		{"claimed", true},
		{"published", true},
		{"verified", true},
		{"snapshot-copied", false},
		{"backed-up", false},
	}
	for _, tc := range crashPoints {
		t.Run(tc.point, func(t *testing.T) {
			fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
			stageContainerUpgrade(t, fx.paths.DataDir, stageReleaseOpts{
				version: "0.61.0", rollbackSafe: true, unsigned: true, now: fx.paths.now(),
			})
			fx.paths.CrashHook = func(p string) bool { return p == tc.point }

			m1 := newOpMachine(fx.paths, fx.paths.ConfPath, "0.60.0", dh, eng, snap, starter, hs, nil)
			_, _, err := m1.RunClaimedRequest(context.Background(), curChild)
			if !errors.Is(err, errSimulatedCrash) {
				t.Fatalf("crash at %s: err = %v, want errSimulatedCrash", tc.point, err)
			}

			// Restart without crash hook -> RecoverAtStart must clear the
			// operation and leave the installation on 0.60.0 (returning nil
			// child for pre-stopping crashes so serveManaged starts normal
			// Current, or a running child for post-stopping undo).
			p2 := fx.paths
			p2.CrashHook = nil
			m2 := newOpMachine(p2, p2.ConfPath, "0.60.0", dh, newFakeEngine(), &fakeSnapshotter{}, &fakeStarter{}, hs, nil)
			recoveredChild, recAfter, err := m2.RecoverAtStart(context.Background())
			if err != nil {
				t.Fatalf("RecoverAtStart after crash at %s: %v", tc.point, err)
			}
			if !tc.preStop && recoveredChild == nil {
				t.Fatalf("expected running child after post-stop recovery from %s", tc.point)
			}
			if recAfter.Operation != nil {
				t.Fatalf("expected Operation cleared after recovery from %s, got %+v", tc.point, recAfter.Operation)
			}
			if recAfter.Current.Version != "0.60.0" {
				t.Fatalf("current after recovery from %s = %s, want 0.60.0", tc.point, recAfter.Current.Version)
			}
		})
	}
}
