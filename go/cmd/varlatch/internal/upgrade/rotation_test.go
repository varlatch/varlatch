// SPDX-License-Identifier: Apache-2.0

//go:build linux

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	journal "github.com/varlatch/varlatch/go/lib/upgradejournal"
)

type stubService struct{ conf string }

func (s stubService) Stop(context.Context) error             { return nil }
func (s stubService) Start(context.Context) error            { return nil }
func (s stubService) Config(context.Context) (string, error) { return s.conf, nil }

func writeFakeBinary(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func TestInspectKeyRotationGuards(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	confDir := filepath.Join(root, "etc")
	dataDir := filepath.Join(root, "data")
	_ = os.MkdirAll(confDir, 0o755)
	_ = os.MkdirAll(dataDir, 0o700)
	confPath := filepath.Join(confDir, "varlatchd.conf")
	_ = os.WriteFile(confPath, []byte("data_dir = "+dataDir+"\n"), 0o600)
	writeFakeBinary(t, filepath.Join(binDir, "varlatchd"), "#!/bin/sh\necho 'varlatchd 0.53.0'\n")
	writeFakeBinary(t, filepath.Join(binDir, "varlatch"), "#!/bin/sh\necho 'varlatch 0.53.0'\n")

	ctx := context.Background()

	cases := []struct {
		name    string
		payload map[string]any
		wantErr string
	}{
		{
			name: "open rotation refused",
			payload: map[string]any{
				"binary":             map[string]any{"schemaVersion": 10},
				"database":           map[string]any{"schemaVersion": 10},
				"opens":              true,
				"dataDir":            dataDir,
				"keyRotationOpen":    true,
				"keyRotationStatus":  "open",
				"keyRotationSummary": "run rotate finish",
			},
			wantErr: "Root KEK rotation is open",
		},
		{
			name: "unknown rotation status fails closed",
			payload: map[string]any{
				"binary":            map[string]any{"schemaVersion": 10},
				"database":          map[string]any{"schemaVersion": 10},
				"opens":             true,
				"dataDir":           dataDir,
				"keyRotationStatus": "unknown",
				"keyRotationError":  "database is locked",
			},
			wantErr: "database is locked",
		},
		{
			name: "idle rotation passes",
			payload: map[string]any{
				"binary":            map[string]any{"schemaVersion": 10},
				"database":          map[string]any{"schemaVersion": 10},
				"opens":             true,
				"dataDir":           dataDir,
				"keyRotationStatus": "idle",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			u := &Upgrader{
				BinDir:     binDir,
				ConfigPath: confPath,
				Service:    stubService{conf: confPath},
				run:        func(string, ...string) ([]byte, error) { return raw, nil },
			}
			inst, err := u.Inspect(ctx)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Inspect() err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Inspect() unexpected err = %v", err)
			}
			if inst.Version != "0.53.0" || inst.Schema != 10 {
				t.Fatalf("Inspect() = %+v", inst)
			}
		})
	}
}

func TestPlanRollbackKeyRotationGuardsAndWarning(t *testing.T) {
	ctx := context.Background()
	var statusErr error
	encrypted := false
	fromVer := "0.52.0"

	runCase := func(t *testing.T, prevSchema int64, ident map[string]any) (RollbackPlan, error) {
		t.Helper()
		root := t.TempDir()
		binDir := filepath.Join(root, "bin")
		confDir := filepath.Join(root, "etc")
		dataDir := filepath.Join(root, "data")
		relDir := filepath.Join(root, "lib", "varlatch", "releases")
		_ = os.MkdirAll(confDir, 0o755)
		_ = os.MkdirAll(dataDir, 0o700)
		confPath := filepath.Join(confDir, "varlatchd.conf")
		_ = os.WriteFile(confPath, []byte("data_dir = "+dataDir+"\n"), 0o600)

		toVer := "0.53.0"
		toDaemonSum := writeFakeBinary(t, filepath.Join(binDir, "varlatchd"), "#!/bin/sh\necho 'varlatchd 0.53.0'\n")
		toCLISum := writeFakeBinary(t, filepath.Join(binDir, "varlatch"), "#!/bin/sh\necho 'varlatch 0.53.0'\n")
		writeFakeBinary(t, filepath.Join(relDir, toVer, "varlatchd"), "#!/bin/sh\necho 'varlatchd 0.53.0'\n")
		writeFakeBinary(t, filepath.Join(relDir, toVer, "varlatch"), "#!/bin/sh\necho 'varlatch 0.53.0'\n")
		fromDaemonSum := writeFakeBinary(t, filepath.Join(relDir, fromVer, "varlatchd"), "#!/bin/sh\necho 'varlatchd 0.52.0'\n")
		fromCLISum := writeFakeBinary(t, filepath.Join(relDir, fromVer, "varlatch"), "#!/bin/sh\necho 'varlatch 0.52.0'\n")

		j := &journal.Journal{
			Format:               2,
			ID:                   "0123456789abcdef",
			Kind:                 journal.Upgrade,
			From:                 fromVer,
			To:                   toVer,
			FromSchema:           prevSchema,
			ToSchema:             release.RootKEKRotationSchemaVersion,
			RollbackSafe:         true,
			DeclaredRollbackSafe: true,
			State:                journal.Done,
			Step:                 journal.Checked,
			StartedAt:            time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
			UpdatedAt:            time.Now().UTC().Format(time.RFC3339),
			BinDir:               binDir,
			Releases:             relDir,
			DataDir:              dataDir,
			Installation:         "inst_rb_00000000000000000001",
			Binaries: &journal.Binaries{
				From: journal.BinarySums{Varlatch: fromCLISum, Varlatchd: fromDaemonSum},
				To:   journal.BinarySums{Varlatch: toCLISum, Varlatchd: toDaemonSum},
			},
		}
		enc, err := j.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(confDir, journal.File), enc, 0o644); err != nil {
			t.Fatal(err)
		}

		statusPayload, _ := json.Marshal(map[string]any{
			"binary":   map[string]any{"schemaVersion": prevSchema},
			"opens":    true,
			"dataDir":  dataDir,
			"database": map[string]any{"schemaVersion": release.RootKEKRotationSchemaVersion},
		})
		identPayload, _ := json.Marshal(ident)

		u := &Upgrader{
			BinDir:     binDir,
			ConfigPath: confPath,
			Service:    stubService{conf: confPath},
			encrypted:  func() bool { return encrypted },
			free:       func(string) (uint64, uint64, error) { return 10 << 30, 100 << 30, nil },
			run: func(_ string, args ...string) ([]byte, error) {
				if len(args) >= 3 && args[1] == "schema" && args[2] == "status" {
					return statusPayload, statusErr
				}
				if len(args) >= 3 && args[1] == "schema" && args[2] == "identity" {
					return identPayload, nil
				}
				t.Fatalf("unexpected admin call: %v", args)
				return nil, nil
			},
		}
		return u.PlanRollback(ctx)
	}

	baseIdent := func() map[string]any {
		return map[string]any{
			"installation":   "inst_rb_00000000000000000001",
			"history":        42,
			"release":        "0.53.0",
			"rootKekVersion": 1,
		}
	}

	t.Run("open rotation refused", func(t *testing.T) {
		id := baseIdent()
		id["keyRotationOpen"] = true
		id["keyRotationStatus"] = "open"
		id["keyRotationSummary"] = "finish rotation"
		if _, err := runCase(t, release.RootKEKRotationSchemaVersion-1, id); err == nil || !strings.Contains(err.Error(), "Root KEK rotation is open") {
			t.Fatalf("PlanRollback err = %v, want open rotation refusal", err)
		}
	})

	t.Run("unknown rotation status fails closed", func(t *testing.T) {
		id := baseIdent()
		id["keyRotationStatus"] = "unknown"
		id["keyRotationError"] = "cannot read canary"
		if _, err := runCase(t, release.RootKEKRotationSchemaVersion-1, id); err == nil || !strings.Contains(err.Error(), "cannot read canary") {
			t.Fatalf("PlanRollback err = %v, want unknown rotation refusal", err)
		}
	})

	t.Run("rotated installation rolling back below schema 10 sets RotatedWarning", func(t *testing.T) {
		id := baseIdent()
		id["rootKekVersion"] = 2
		id["keyRotationStatus"] = "idle"
		plan, err := runCase(t, release.RootKEKRotationSchemaVersion-1, id)
		if err != nil {
			t.Fatalf("PlanRollback unexpected err: %v", err)
		}
		if !plan.Safe || !strings.Contains(plan.RotatedWarning, "version 2") || !strings.Contains(plan.RotatedWarning, "admin kek relabel") {
			t.Fatalf("expected RotatedWarning for rotated v2 -> schema %d, got %+v", release.RootKEKRotationSchemaVersion-1, plan)
		}
	})

	t.Run("a release that cannot open encrypted keys", func(t *testing.T) {
		statusErr = errors.New("no Root KEK")
		defer func() { statusErr, encrypted = nil, false }()
		const remedy = "go back to plain key files first"
		if _, err := runCase(t, release.RootKEKRotationSchemaVersion, baseIdent()); err == nil || strings.Contains(err.Error(), remedy) {
			t.Errorf("plain keys: %v", err)
		}
		encrypted = true
		if _, err := runCase(t, release.RootKEKRotationSchemaVersion, baseIdent()); err == nil || !strings.Contains(err.Error(), remedy) || !strings.Contains(err.Error(), "no Root KEK") {
			t.Errorf("encrypted keys: %v", err)
		}
		// Nor are the steps by hand given for one that has only those.
		fromVer = "0.50.0-rc.2"
		defer func() { fromVer = "0.52.0" }()
		var byHand *ByHand
		if _, err := runCase(t, release.RootKEKRotationSchemaVersion, baseIdent()); err == nil || errors.As(err, &byHand) || !strings.Contains(err.Error(), remedy) {
			t.Errorf("encrypted keys, by hand: %v", err)
		}
	})

	t.Run("unrotated v1 installation sets no RotatedWarning", func(t *testing.T) {
		id := baseIdent()
		id["rootKekVersion"] = 1
		id["keyRotationStatus"] = "idle"
		plan, err := runCase(t, release.RootKEKRotationSchemaVersion-1, id)
		if err != nil {
			t.Fatalf("PlanRollback unexpected err: %v", err)
		}
		if plan.RotatedWarning != "" {
			t.Fatalf("unexpected RotatedWarning for v1: %q", plan.RotatedWarning)
		}
	})

	t.Run("rotated v2 rolling back to schema >= 10 sets no RotatedWarning", func(t *testing.T) {
		id := baseIdent()
		id["rootKekVersion"] = 2
		id["keyRotationStatus"] = "idle"
		plan, err := runCase(t, release.RootKEKRotationSchemaVersion, id)
		if err != nil {
			t.Fatalf("PlanRollback unexpected err: %v", err)
		}
		if plan.RotatedWarning != "" {
			t.Fatalf("unexpected RotatedWarning for schema >= %d: %q", release.RootKEKRotationSchemaVersion, plan.RotatedWarning)
		}
	})
}
