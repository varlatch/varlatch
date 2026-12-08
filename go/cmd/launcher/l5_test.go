// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

type stageV3Opts struct {
	version         string
	prevVersion     string
	schema          int64
	compatFrom      int64
	rollbackSafe    bool
	securityFloor   string
	minimumLauncher string
	unsigned        bool
	sig             *releasetest.Sigstore
	now             time.Time
	tufFiles        map[string][]byte
}

func stageFormat3ContainerUpgrade(t *testing.T, dataDir string, opts stageV3Opts) (upgraderequest.ContainerRequest, string) {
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
		opts.now = time.Now().UTC()
	}
	reqID := nextL3aReqID()
	req := upgraderequest.NewContainerUpgradeRequest(reqID, opts.version, reqID, l3aTestIdentity, opts.now)

	stageDir := filepath.Join(dataDir, upgraderequest.StagingDir, req.StagingID)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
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
	if opts.securityFloor != "" {
		sf := opts.securityFloor
		decl.SecurityFloor = &sf
	}
	if opts.minimumLauncher != "" {
		ml := opts.minimumLauncher
		decl.MinimumLauncher = &ml
	}
	manifest, err := release.NewManifestV3(opts.version, decl)
	if err != nil {
		t.Fatalf("NewManifestV3: %v", err)
	}
	manifestBytes, err := manifest.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	arch := runtime.GOARCH
	files := map[string][]byte{
		"release.json": manifestBytes,
		"varlatchd-" + opts.version + "-linux-" + arch: []byte("#!/bin/sh\necho varlatchd-" + opts.version + "\n"),
		"varlatch-" + opts.version + "-linux-" + arch:  []byte("#!/bin/sh\necho varlatch-" + opts.version + "\n"),
	}
	sumsBytes := releasetest.Sums(files)
	for name, data := range files {
		mode := os.FileMode(0o644)
		if name != "release.json" {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(stageDir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(stageDir, "SHA256SUMS"), sumsBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if opts.unsigned {
		if err := os.WriteFile(filepath.Join(stageDir, "UNSIGNED"), []byte("dev\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		if opts.sig == nil {
			t.Fatal("signed format-3 staging requires sigstore fixture")
		}
		bundle := opts.sig.Sign(sumsBytes, release.Identity(opts.version), release.Issuer)
		if err := os.WriteFile(filepath.Join(stageDir, "SHA256SUMS.sigstore.json"), bundle, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if len(opts.tufFiles) > 0 {
		tufDir := filepath.Join(stageDir, upgraderequest.StagedTUFDir)
		if err := os.MkdirAll(tufDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range opts.tufFiles {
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

func confirmSecondApprovalInBG(t *testing.T, dataDir string, hs *healthServer, now time.Time) func() {
	t.Helper()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-stop:
				return
			default:
			}
			rep := hs.current()
			if rep.Operation != nil && rep.Operation.Phase == string(PhaseAwaitingApproval) {
				cm := upgraderequest.NewConfirmMarker(
					rep.Operation.RequestID,
					rep.Operation.ID,
					rep.Operation.From,
					rep.Operation.To,
					rep.Operation.FromDigest,
					rep.Operation.ToDigest,
					l3aTestIdentity,
					now,
				)
				_ = upgraderequest.WriteConfirmMarker(dataDir, cm)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func TestL5SecurityFloorIrreversibleAndMonotonic(t *testing.T) {
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	now := fx.paths.now()

	// 1. Format-3 release with securityFloor 0.61.0 > current 0.60.0 is
	// irreversible even when rollbackSafe=true; refused without ACCEPT.
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:       "0.61.0",
		prevVersion:   "0.60.0",
		schema:        18,
		compatFrom:    18,
		rollbackSafe:  true,
		securityFloor: "0.61.0",
		unsigned:      true,
		now:           now,
	})
	m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err := m.RunClaimedRequest(context.Background(), curChild)
	if err == nil {
		t.Fatal("expected refusal for securityFloor > from without VARLATCH_RELEASES_ACCEPT")
	}
	if !strings.Contains(err.Error(), "security floor") || !strings.Contains(err.Error(), envReleasesAccept) {
		t.Fatalf("unexpected refusal error: %v", err)
	}
	if rec.Current.Version != "0.60.0" || rec.Floor != BuiltinMinimumFloor {
		t.Fatalf("refusal mutated current=%s floor=%s", rec.Current.Version, rec.Floor)
	}

	// 2. With VARLATCH_RELEASES_ACCEPT=0.61.0 + second approval, upgrade commits
	// and raises record.Floor to 0.61.0 atomically.
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:       "0.61.0",
		prevVersion:   "0.60.0",
		schema:        18,
		compatFrom:    18,
		rollbackSafe:  true,
		securityFloor: "0.61.0",
		unsigned:      true,
		now:           now,
	})
	fx.paths.Env = func(k string) string {
		if k == envReleasesAccept {
			return "0.61.0"
		}
		return ""
	}
	m2 := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	m2.confirmPollInterval = 5 * time.Millisecond
	stopBG := confirmSecondApprovalInBG(t, fx.paths.DataDir, hs, now)
	newChild, rec, err := m2.RunClaimedRequest(context.Background(), curChild)
	stopBG()
	if err != nil {
		t.Fatalf("accepted securityFloor upgrade failed: %v", err)
	}
	if rec.Current.Version != "0.61.0" || rec.Floor != "0.61.0" {
		t.Fatalf("got current=%s floor=%s, want 0.61.0 / 0.61.0", rec.Current.Version, rec.Floor)
	}
	if rec.LastOperation == nil || rec.LastOperation.FloorBefore != BuiltinMinimumFloor || rec.LastOperation.FloorAfter != "0.61.0" {
		t.Fatalf("unexpected floor audit fields in LastOperation: %+v", rec.LastOperation)
	}

	// 3. Fast-path rollback to 0.60.0 MUST be refused because 0.60.0 < floor 0.61.0.
	_, recAfterRB, rbErr := m2.RunRollback(context.Background(), newChild, StartRollbackRequest{ExpectedVersion: "0.60.0"})
	if rbErr == nil || !strings.Contains(rbErr.Error(), "below floor") {
		t.Fatalf("expected rollback below floor refusal, got err=%v", rbErr)
	}
	if recAfterRB.Current.Version != "0.61.0" || recAfterRB.Floor != "0.61.0" {
		t.Fatalf("rollback refusal mutated record: current=%s floor=%s", recAfterRB.Current.Version, recAfterRB.Floor)
	}

	// 4. Subsequent release 0.62.0 with lower securityFloor 0.60.5 NEVER lowers
	// record.Floor (stays 0.61.0) and runs as a bounded upgrade (no ACCEPT needed).
	fx.paths.Env = func(string) string { return "" }
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:       "0.62.0",
		prevVersion:   "0.61.0",
		schema:        18,
		compatFrom:    18,
		rollbackSafe:  true,
		securityFloor: "0.60.5",
		unsigned:      true,
		now:           now,
	})
	m3 := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err = m3.RunClaimedRequest(context.Background(), newChild)
	if err != nil {
		t.Fatalf("bounded upgrade with lower securityFloor failed: %v", err)
	}
	if rec.Current.Version != "0.62.0" || rec.Floor != "0.61.0" {
		t.Fatalf("floor lowered or wrong: current=%s floor=%s, want 0.62.0 / 0.61.0", rec.Current.Version, rec.Floor)
	}
}

func TestL5SecurityFloorCrashAtomicity(t *testing.T) {
	// Crash right before commit (held-ready) leaves floor untouched;
	// crash right after commit (committed) keeps raised floor and finishes forward.
	t.Run("crash_before_commit_keeps_old_floor", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		now := fx.paths.now()
		fx.paths.Env = func(k string) string {
			if k == envReleasesAccept {
				return "0.61.0"
			}
			return ""
		}
		stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
			version: "0.61.0", prevVersion: "0.60.0", schema: 18, compatFrom: 18,
			rollbackSafe: true, securityFloor: "0.61.0", unsigned: true, now: now,
		})
		fx.paths.CrashHook = func(pt string) bool { return pt == "held-ready" }
		m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		stopBG := confirmSecondApprovalInBG(t, fx.paths.DataDir, hs, now)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		stopBG()
		if !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected simulated crash at held-ready, got %v", err)
		}
		diskRec, recErr := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if recErr != nil {
			t.Fatalf("readRecord: %v", recErr)
		}
		if diskRec.Floor != BuiltinMinimumFloor {
			t.Fatalf("floor changed before commit: got %s, want %s", diskRec.Floor, BuiltinMinimumFloor)
		}
		// Recovery at start undoes cleanly and leaves floor at old value.
		fx.paths.CrashHook = nil
		mRec := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, rerr := mRec.RecoverAtStart(context.Background())
		if rerr != nil {
			t.Fatalf("RecoverAtStart after held-ready crash: %v", rerr)
		}
		if recAfter.Current.Version != "0.60.0" || recAfter.Floor != BuiltinMinimumFloor {
			t.Fatalf("after undo recovery: current=%s floor=%s, want 0.60.0 / %s", recAfter.Current.Version, recAfter.Floor, BuiltinMinimumFloor)
		}
	})

	t.Run("crash_after_commit_preserves_raised_floor", func(t *testing.T) {
		fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
		now := fx.paths.now()
		fx.paths.Env = func(k string) string {
			if k == envReleasesAccept {
				return "0.61.0"
			}
			return ""
		}
		stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
			version: "0.61.0", prevVersion: "0.60.0", schema: 18, compatFrom: 18,
			rollbackSafe: true, securityFloor: "0.61.0", unsigned: true, now: now,
		})
		fx.paths.CrashHook = func(pt string) bool { return pt == "committed" }
		m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
		m.confirmPollInterval = 5 * time.Millisecond
		stopBG := confirmSecondApprovalInBG(t, fx.paths.DataDir, hs, now)
		_, _, err := m.RunClaimedRequest(context.Background(), curChild)
		stopBG()
		if !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected simulated crash at committed, got %v", err)
		}
		diskRec, recErr := readRecord(fx.paths.RuntimeDir, fx.paths.LauncherVersion)
		if recErr != nil {
			t.Fatalf("readRecord: %v", recErr)
		}
		if diskRec.Current.Version != "0.61.0" || diskRec.Floor != "0.61.0" {
			t.Fatalf("expected committed current=0.61.0 floor=0.61.0, got %s / %s", diskRec.Current.Version, diskRec.Floor)
		}
		// Recovery at start finishes forward with raised floor intact.
		fx.paths.CrashHook = nil
		mRec := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
		_, recAfter, rerr := mRec.RecoverAtStart(context.Background())
		if rerr != nil {
			t.Fatalf("RecoverAtStart after committed crash: %v", rerr)
		}
		if recAfter.Current.Version != "0.61.0" || recAfter.Floor != "0.61.0" {
			t.Fatalf("after forward recovery: current=%s floor=%s, want 0.61.0 / 0.61.0", recAfter.Current.Version, recAfter.Floor)
		}
	})
}

func TestL5MinimumLauncherRefusal(t *testing.T) {
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	now := fx.paths.now()
	fx.paths.LauncherVersion = "0.60.0"

	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:         "0.61.0",
		prevVersion:     "0.60.0",
		schema:          18,
		compatFrom:      18,
		rollbackSafe:    true,
		minimumLauncher: "0.61.0",
		unsigned:        true,
		now:             now,
	})
	m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err := m.RunClaimedRequest(context.Background(), curChild)
	if err == nil {
		t.Fatal("expected refusal when minimumLauncher > running launcher")
	}
	if !strings.Contains(err.Error(), "update the image") || !strings.Contains(err.Error(), "0.61.0") {
		t.Fatalf("expected 'update the image' and version in refusal, got: %v", err)
	}
	if rec.Current.Version != "0.60.0" {
		t.Fatalf("expected current to remain 0.60.0, got %s", rec.Current.Version)
	}

	// Upgrading launcher version to 0.61.0 allows the exact same release.
	fx.paths.LauncherVersion = "0.61.0"
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:         "0.61.0",
		prevVersion:     "0.60.0",
		schema:          18,
		compatFrom:      18,
		rollbackSafe:    true,
		minimumLauncher: "0.61.0",
		unsigned:        true,
		now:             now,
	})
	m2 := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err = m2.RunClaimedRequest(context.Background(), curChild)
	if err != nil {
		t.Fatalf("expected upgrade to succeed when launcher >= minimumLauncher: %v", err)
	}
	if rec.Current.Version != "0.61.0" {
		t.Fatalf("got current=%s, want 0.61.0", rec.Current.Version)
	}
}

func TestL5SeedAdoptionSecurityFloorAndMinimumLauncher(t *testing.T) {
	t.Run("seed_security_floor_raises_initial_floor", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.62.0", false, nil, nil)
		fx.paths.LauncherVersion = "0.62.0"
		fx.paths.MinFloor = BuiltinMinimumFloor
		// Rewrite seed release.json as format 3 with securityFloor 0.61.0 and re-sign SEED-SHA256SUMS.
		sf := "0.61.0"
		m, err := release.NewManifestV3("0.62.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			EndsRollbackWindow: true,
			SecurityFloor:      &sf,
		})
		if err != nil {
			t.Fatal(err)
		}
		mb, _ := m.Bytes()
		_ = os.Chmod(filepath.Join(fx.paths.SeedDir, release.ManifestAsset), 0o644)
		if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, release.ManifestAsset), mb, 0o444); err != nil {
			t.Fatal(err)
		}
		arch := runtime.GOARCH
		vd, _ := os.ReadFile(filepath.Join(fx.paths.SeedDir, "varlatchd"))
		vl, _ := os.ReadFile(filepath.Join(fx.paths.SeedDir, "varlatch"))
		seedSums := releasetest.SeedSums("0.62.0", map[string][]byte{
			release.ManifestAsset:            mb,
			"varlatchd-0.62.0-linux-" + arch: vd,
			"varlatch-0.62.0-linux-" + arch:  vl,
		})
		_ = os.Chmod(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"), 0o644)
		if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"), seedSums, 0o444); err != nil {
			t.Fatal(err)
		}
		dh, err := openDataDir(fx.paths.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer dh.Close()

		rec, refusal := performAdoption(fx.paths, "", "new", dh, newLogger(&bytes.Buffer{}))
		if refusal != nil {
			t.Fatalf("unexpected adoption refusal: %+v", refusal)
		}
		if rec.Floor != "0.61.0" {
			t.Fatalf("got adopted floor=%s, want 0.61.0", rec.Floor)
		}
	})

	t.Run("seed_minimum_launcher_refused", func(t *testing.T) {
		fx := makeSeedFixture(t, "0.62.0", false, nil, nil)
		fx.paths.LauncherVersion = "0.60.0"
		ml := "0.62.0"
		m, err := release.NewManifestV3("0.62.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			EndsRollbackWindow: true,
			MinimumLauncher:    &ml,
		})
		if err != nil {
			t.Fatal(err)
		}
		mb, _ := m.Bytes()
		_ = os.Chmod(filepath.Join(fx.paths.SeedDir, release.ManifestAsset), 0o644)
		if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, release.ManifestAsset), mb, 0o444); err != nil {
			t.Fatal(err)
		}
		arch := runtime.GOARCH
		vd, _ := os.ReadFile(filepath.Join(fx.paths.SeedDir, "varlatchd"))
		vl, _ := os.ReadFile(filepath.Join(fx.paths.SeedDir, "varlatch"))
		seedSums := releasetest.SeedSums("0.62.0", map[string][]byte{
			release.ManifestAsset:            mb,
			"varlatchd-0.62.0-linux-" + arch: vd,
			"varlatch-0.62.0-linux-" + arch:  vl,
		})
		_ = os.Chmod(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"), 0o644)
		if err := os.WriteFile(filepath.Join(fx.paths.SeedDir, "SEED-SHA256SUMS"), seedSums, 0o444); err != nil {
			t.Fatal(err)
		}
		dh, err := openDataDir(fx.paths.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		defer dh.Close()

		_, refusal := performAdoption(fx.paths, "", "new", dh, newLogger(&bytes.Buffer{}))
		if refusal == nil || refusal.Code != "adoption-minimum-launcher" {
			t.Fatalf("expected adoption-minimum-launcher refusal, got %+v", refusal)
		}
	})
}

func TestL5TUFTrustUpdatesNoFallbackAndOfflineStart(t *testing.T) {
	now := time.Now().UTC()
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, true)
	fx.paths.Now = func() time.Time { return now }

	// Built-in root is fx.sigstore; create a SECOND Sigstore CA (`sig2`) that will ONLY
	// become trusted after a valid offline TUF root update (v1 -> v2).
	sig2 := releasetest.New()
	repo := releasetest.NewTUF(fx.sigstore.TrustedRootJSON(), now)
	fx.paths.TUFRoot = repo.RootV1()
	fx.paths.TUFRepoURL = "https://tuf.releasetest.invalid"

	// Before any TUF update, inspectTrustStatus reports built-in root.
	st0 := inspectTrustStatus(fx.paths, true)
	if st0.Source != "built-in-root" || !strings.Contains(st0.Detail, "built-in root") {
		t.Fatalf("initial trust status = %+v, want built-in-root", st0)
	}

	// Rotate TUF root v1 -> v2 and publish sig2's trusted_root.json.
	repo.RotateRoot(now)
	repo.PublishTrustedRoot(sig2.TrustedRootJSON(), now)
	v2Files := repo.Files()

	// 1. Crash right before trust rename leaves trust/ completely untouched!
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.61.0", prevVersion: "0.60.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: sig2, now: now, tufFiles: v2Files,
	})
	fx.paths.CrashHook = func(pt string) bool { return pt == "trust-before-rename" }
	mCrash := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	_, _, cerr := mCrash.RunClaimedRequest(context.Background(), curChild)
	if !errors.Is(cerr, errSimulatedCrash) {
		t.Fatalf("expected crash at trust-before-rename, got %v", cerr)
	}
	if _, _, empty, lerr := loadStoredTrust(fx.paths.RuntimeDir); lerr != nil || !empty {
		t.Fatalf("trust/ must stay empty after trust-before-rename crash; empty=%v err=%v", empty, lerr)
	}
	// Recover cleanly from the interrupted PhaseClaimed op.
	fx.paths.CrashHook = nil
	mRec := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	recoveredChild, _, rerr := mRec.RecoverAtStart(context.Background())
	if rerr != nil {
		t.Fatalf("RecoverAtStart after trust-before-rename crash: %v", rerr)
	}

	// 2. Good offline TUF update (v1 -> v2) admits release 0.61.0 signed by sig2.
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.61.0", prevVersion: "0.60.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: sig2, now: now, tufFiles: v2Files,
	})
	m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	child61, rec, err := m.RunClaimedRequest(context.Background(), recoveredChild)
	if err != nil {
		t.Fatalf("good offline TUF update + release admission failed: %v", err)
	}
	if rec.Current.Version != "0.61.0" {
		t.Fatalf("expected current=0.61.0, got %s", rec.Current.Version)
	}
	if rec.LastTrustUpdate == nil || rec.LastTrustUpdate.Outcome != "accepted" || rec.LastTrustUpdate.OldVersion != 1 || rec.LastTrustUpdate.NewVersion != 2 {
		t.Fatalf("unexpected LastTrustUpdate: %+v", rec.LastTrustUpdate)
	}
	st2 := inspectTrustStatus(fx.paths, true)
	if st2.Source != "tuf" || st2.Version != 2 || st2.ExpiresAt == "" {
		t.Fatalf("post-update trust status = %+v, want tuf v2 with expiry", st2)
	}
	var statusText bytes.Buffer
	writeStatusText(&statusText, hs.current(), "live")
	if !strings.Contains(statusText.String(), "TUF root v2") {
		t.Fatalf("expected 'TUF root v2' in status text:\n%s", statusText.String())
	}
	savedStateBytes, err := os.ReadFile(filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile))
	if err != nil {
		t.Fatalf("reading trust/state.json: %v", err)
	}

	// 3. Untrusted root rotation (not signed by v2 key) is refused and leaves trust/ untouched.
	badRepo := releasetest.NewTUF(sig2.TrustedRootJSON(), now)
	badRepo.RotateRoot(now)
	badRepo.RotateRootUntrusted(now) // v3 not signed by v2!
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.62.0", prevVersion: "0.61.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: sig2, now: now, tufFiles: badRepo.Files(),
	})
	_, rec, err = m.RunClaimedRequest(context.Background(), child61)
	if err == nil || !strings.Contains(err.Error(), "TUF trust update refused") {
		t.Fatalf("expected TUF trust update refusal for untrusted rotation, got err=%v", err)
	}
	if rec.LastTrustUpdate == nil || rec.LastTrustUpdate.Outcome != "refused" || rec.LastTrustUpdate.OldVersion != 2 {
		t.Fatalf("expected refused LastTrustUpdate with oldVersion=2, got %+v", rec.LastTrustUpdate)
	}
	afterBad, _ := os.ReadFile(filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile))
	if !bytes.Equal(savedStateBytes, afterBad) {
		t.Fatal("failed untrusted TUF update modified trust/state.json")
	}

	// 4. Expired TUF timestamp metadata is refused and leaves trust/ untouched.
	expRepo := releasetest.NewTUF(sig2.TrustedRootJSON(), now)
	expRepo.RotateRoot(now)
	// Build a valid v3 from the real repo with an expired timestamp!
	repo.SetMetadataExpiries(now.Add(30*24*time.Hour), now.Add(30*24*time.Hour), now.Add(-time.Hour))
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.62.0", prevVersion: "0.61.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: sig2, now: now, tufFiles: repo.Files(),
	})
	_, _, err = m.RunClaimedRequest(context.Background(), child61)
	if err == nil || !strings.Contains(err.Error(), "TUF trust update refused") {
		t.Fatalf("expected refusal for expired TUF timestamp, got err=%v", err)
	}
	afterExp, _ := os.ReadFile(filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile))
	if !bytes.Equal(savedStateBytes, afterExp) {
		t.Fatal("expired TUF update modified trust/state.json")
	}
	_ = expRepo

	// 5. Version rollback (re-staging older timestamp v1 when state is at higher version) is refused.
	v1OnlyRepo := releasetest.NewTUF(fx.sigstore.TrustedRootJSON(), now)
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.62.0", prevVersion: "0.61.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: fx.sigstore, now: now, tufFiles: v1OnlyRepo.Files(),
	})
	_, _, err = m.RunClaimedRequest(context.Background(), child61)
	if err == nil || !strings.Contains(err.Error(), "TUF trust update refused") {
		t.Fatalf("expected refusal for TUF version rollback, got err=%v", err)
	}
	afterRB, _ := os.ReadFile(filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile))
	if !bytes.Equal(savedStateBytes, afterRB) {
		t.Fatal("rollback TUF update modified trust/state.json")
	}

	// 6. No fallback to built-in root once trust/ has accepted anything:
	//    6a) Advance clock 100 days past trust expiry -> admitting a new release
	//        (even one signed by built-in fx.sigstore or sig2) MUST be refused!
	futureNow := now.Add(100 * 24 * time.Hour)
	fx.paths.Now = func() time.Time { return futureNow }
	mFuture := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.62.0", prevVersion: "0.61.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: fx.sigstore, now: futureNow,
	})
	_, _, err = mFuture.RunClaimedRequest(context.Background(), child61)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired trust refusal (no fallback to built-in root), got err=%v", err)
	}

	//    6b) Starting the ALREADY-ADMITTED release 0.61.0 still succeeds offline
	//        even while trust/state.json is expired (uses stored releases/0.61.0/trusted_root.json).
	ver, verr := verifyRecordedRelease(fx.paths, rec, "varlatchd")
	if verr != nil {
		t.Fatalf("already-admitted release failed to start while trust/ was expired: %v", verr)
	}
	ver.Close()

	//    6c) Corrupt trust/state.json -> MUST fail closed, never fall back to built-in root!
	fx.paths.Now = func() time.Time { return now }
	if err := os.Chmod(filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile), []byte("{corrupt"), 0o444); err != nil {
		t.Fatal(err)
	}
	mCorrupt := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version: "0.62.0", prevVersion: "0.61.0", schema: 18, compatFrom: 18,
		rollbackSafe: true, sig: fx.sigstore, now: now,
	})
	_, _, err = mCorrupt.RunClaimedRequest(context.Background(), child61)
	if err == nil || !strings.Contains(err.Error(), "refusing to fall back to built-in root") {
		t.Fatalf("expected fail-closed refusal on corrupt trust/state.json, got err=%v", err)
	}
	var unused json.RawMessage
	_ = unused
}

func TestL5MinimumLauncherEnforcedOnStartAndShim(t *testing.T) {
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	if err := os.WriteFile(fx.paths.ConfPath, []byte("releases = managed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := fx.paths.now()
	fx.paths.LauncherVersion = "0.70.0"

	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:         "0.70.0",
		prevVersion:     "0.60.0",
		schema:          18,
		compatFrom:      18,
		rollbackSafe:    true,
		minimumLauncher: "0.70.0",
		unsigned:        true,
		now:             now,
	})
	m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	_, rec, err := m.RunClaimedRequest(context.Background(), curChild)
	if err != nil {
		t.Fatalf("expected upgrade to 0.70.0 with launcher 0.70.0 to succeed: %v", err)
	}
	if rec.Current.Version != "0.70.0" {
		t.Fatalf("got current=%s, want 0.70.0", rec.Current.Version)
	}

	// Simulate an image rollback to launcher 0.61.0 while keeping the runtime
	// volume (rewrite rec.Launcher to 0.61.0 so readRecord itself succeeds and
	// verifyRecordedReleaseByMeta is specifically what enforces minimumLauncher).
	rec.Launcher = "0.61.0"
	if err := writeRecordDurably(fx.paths.RuntimeDir, rec, "0.61.0", nil); err != nil {
		t.Fatalf("writing record with launcher 0.61.0: %v", err)
	}
	fx.paths.LauncherVersion = "0.61.0"

	// 1. Direct recorded-release verification refuses with "update the image" + digest hint.
	if ver, verr := verifyRecordedRelease(fx.paths, rec, "varlatchd"); verr == nil {
		ver.Close()
		t.Fatal("expected verifyRecordedRelease to refuse recorded release with minimumLauncher 0.70.0 on launcher 0.61.0")
	} else if !errors.Is(verr, errMinimumLauncher) || !strings.Contains(verr.Error(), "update the image") || !strings.Contains(verr.Error(), "varlatchd-image.txt") {
		t.Fatalf("unexpected verifyRecordedRelease error: %v", verr)
	}

	// 2. Startup evaluation refuses and exposes the reason on refusal + recordSummary (status/doctor/health).
	dec := evaluateStart(fx.paths, fx.paths.ConfPath, dh, newLogger(io.Discard))
	defer dec.closeFiles()
	if dec.refusal == nil {
		t.Fatal("expected evaluateStart to refuse when recorded release minimumLauncher > running launcher")
	}
	if dec.refusal.Code != "minimum-launcher" {
		t.Fatalf("got refusal code %q, want minimum-launcher", dec.refusal.Code)
	}
	if !strings.Contains(dec.refusal.Reason, "update the image") || !strings.Contains(dec.refusal.Reason, "0.70.0") {
		t.Fatalf("unexpected refusal reason: %s", dec.refusal.Reason)
	}
	if !strings.Contains(dec.refusal.Remedy, "varlatchd-image.txt") {
		t.Fatalf("expected digest hint in refusal remedy, got: %s", dec.refusal.Remedy)
	}
	if dec.recordSummary == nil || dec.recordSummary.Usable || !strings.Contains(dec.recordSummary.Reason, "0.70.0") {
		t.Fatalf("expected recordSummary to mark unusable with minimumLauncher reason, got %+v", dec.recordSummary)
	}

	// 3. Shim path refuses both varlatchd and varlatch.
	for _, bin := range []string{"varlatchd", "varlatch"} {
		if target, serr := resolveShimTarget(fx.paths, fx.paths.ConfPath, bin); serr == nil {
			target.Close()
			t.Fatalf("expected shim %s to refuse when minimumLauncher > running launcher", bin)
		} else if !errors.Is(serr, errMinimumLauncher) || !strings.Contains(serr.Error(), "update the image") {
			t.Fatalf("unexpected shim %s error: %v", bin, serr)
		}
	}

	// 4. Restoring launcher 0.70.0 allows both start verification and shims to succeed again.
	fx.paths.LauncherVersion = "0.70.0"
	ver, verr := verifyRecordedRelease(fx.paths, rec, "varlatchd")
	if verr != nil {
		t.Fatalf("expected verifyRecordedRelease to succeed on launcher 0.70.0: %v", verr)
	}
	ver.Close()
	target, serr := resolveShimTarget(fx.paths, fx.paths.ConfPath, "varlatch")
	if serr != nil {
		t.Fatalf("expected shim to succeed on launcher 0.70.0: %v", serr)
	}
	target.Close()
}

func TestL5DevOpAdmissionHonorsTrustStateJSON(t *testing.T) {
	// Unsigned image (dev-op enabled) with a runtime-built TUF repo v1 matching
	// the baked root, rotated to v2 via a claimed upgrade so trust/state.json is populated.
	now := time.Now().UTC()
	fx, _, dh, eng, snap, starter, curChild, hs := setupL3aFixture(t, false)
	fx.paths.Now = func() time.Time { return now }
	sig1 := releasetest.New()
	if err := os.WriteFile(fx.paths.TrustedRoot, sig1.TrustedRootJSON(), 0o444); err != nil {
		t.Fatal(err)
	}
	repo := releasetest.NewTUF(sig1.TrustedRootJSON(), now)
	fx.paths.TUFRoot = repo.RootV1()
	fx.paths.TUFRepoURL = "https://tuf.releasetest.invalid"

	// Rotate TUF v1 -> v2 pointing to sig2 and admit 0.61.0 via claimed request.
	sig2 := releasetest.New()
	repo.RotateRoot(now)
	repo.PublishTrustedRoot(sig2.TrustedRootJSON(), now)

	stageFormat3ContainerUpgrade(t, fx.paths.DataDir, stageV3Opts{
		version:      "0.61.0",
		prevVersion:  "0.60.0",
		schema:       18,
		compatFrom:   18,
		rollbackSafe: true,
		sig:          sig2,
		now:          now,
		tufFiles:     repo.Files(),
	})
	m := newOpMachine(fx.paths, "", "0.60.0", dh, eng, snap, starter, hs, nil)
	child61, rec, err := m.RunClaimedRequest(context.Background(), curChild)
	if err != nil {
		t.Fatalf("claimed upgrade with TUF v1->v2 failed: %v", err)
	}
	if rec.Current.Version != "0.61.0" {
		t.Fatalf("got current=%s, want 0.61.0", rec.Current.Version)
	}

	// Helper to stage a dev-op directory directly inside RuntimeDir signed by sig,
	// optionally planting a trusted_root.json file inside it.
	stageDevOp := func(name string, sig *releasetest.Sigstore, plantRoot []byte) string {
		t.Helper()
		dir := filepath.Join(fx.paths.RuntimeDir, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		arch := runtime.GOARCH
		m62, err := release.NewManifestV3("0.62.0", release.Declaration{
			SchemaVersion:      18,
			CompatibleFrom:     18,
			RollbackSafe:       true,
			Previous:           &release.Previous{Version: "0.61.0", SchemaVersion: 18},
			EndsRollbackWindow: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		mb, _ := m62.Bytes()
		vd := []byte("devop-varlatchd-0.62.0")
		vl := []byte("devop-varlatch-0.62.0")
		sums := releasetest.Sums(map[string][]byte{
			release.ManifestAsset:            mb,
			"varlatchd-0.62.0-linux-" + arch: vd,
			"varlatch-0.62.0-linux-" + arch:  vl,
		})
		bundle := sig.Sign(sums, release.Identity("0.62.0"), release.Issuer)
		writeF := func(leaf string, data []byte, mode os.FileMode) {
			if err := os.WriteFile(filepath.Join(dir, leaf), data, mode); err != nil {
				t.Fatal(err)
			}
		}
		writeF(release.ManifestAsset, mb, 0o444)
		writeF("SHA256SUMS", sums, 0o444)
		writeF("SHA256SUMS.sigstore.json", bundle, 0o444)
		writeF("varlatchd", vd, 0o555)
		writeF("varlatch", vl, 0o555)
		if len(plantRoot) > 0 {
			writeF("trusted_root.json", plantRoot, 0o444)
		}
		return dir
	}

	// 1. After trust/state.json rotation to sig2, dev-op with baked v1 root + planted trusted_root.json is REFUSED.
	dirPlanted := stageDevOp("devop-planted", sig1, sig1.TrustedRootJSON())
	if ver, verr := verifyStagedReleaseDir(fx.paths, dirPlanted, ""); verr == nil {
		ver.Close()
		t.Fatal("expected dev-op verifyStagedReleaseDir to refuse planted trusted_root.json after state.json rotation")
	} else if !strings.Contains(verr.Error(), "planted trusted_root.json") {
		t.Fatalf("expected planted trusted_root.json refusal, got: %v", verr)
	}
	_, _, err = m.RunUpgrade(context.Background(), child61, StartUpgradeRequest{
		ReleaseDir: dirPlanted,
		Claimed:    false,
	})
	if err == nil {
		t.Fatal("expected dev-op RunUpgrade with planted trusted_root.json to be refused")
	}

	// 2. After trust/state.json rotation to sig2, dev-op signed by baked v1 root ONLY (no planted root) is REFUSED.
	dirBakedOnly := stageDevOp("devop-baked-only", sig1, nil)
	if ver, verr := verifyStagedReleaseDir(fx.paths, dirBakedOnly, ""); verr == nil {
		ver.Close()
		t.Fatal("expected dev-op verifyStagedReleaseDir to refuse baked v1 root after state.json rotation")
	}
	_, _, err = m.RunUpgrade(context.Background(), child61, StartUpgradeRequest{
		ReleaseDir: dirBakedOnly,
		Claimed:    false,
	})
	if err == nil {
		t.Fatal("expected dev-op RunUpgrade with baked v1 root only to be refused")
	}

	// 3. Dev-op signed by rotated v2 root (sig2) with no planted root succeeds against trust/state.json.
	dirRotated := stageDevOp("devop-rotated-v2", sig2, nil)
	ver, verr := verifyStagedReleaseDir(fx.paths, dirRotated, "")
	if verr != nil {
		t.Fatalf("expected dev-op signed by rotated v2 root to verify against trust/state.json: %v", verr)
	}
	ver.Close()

	// 4. Corrupt trust/state.json fails closed even on dev-op with a planted trusted_root.json.
	statePath := filepath.Join(fx.paths.RuntimeDir, trustDirName, trustStateFile)
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte("{corrupt"), 0o444); err != nil {
		t.Fatal(err)
	}
	if ver, verr := verifyStagedReleaseDir(fx.paths, dirPlanted, ""); verr == nil {
		ver.Close()
		t.Fatal("expected dev-op to fail closed when trust/state.json is corrupt")
	} else if !strings.Contains(verr.Error(), "refusing to fall back to built-in root") {
		t.Fatalf("expected fail-closed refusal on corrupt trust/state.json, got: %v", verr)
	}
}
