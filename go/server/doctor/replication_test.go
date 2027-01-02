// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/replication"
)

func TestReplicationCredentialCheck(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("credential ownership checks require Unix, GOOS=" + runtime.GOOS)
	}
	previousUID := replication.TrustedUID
	replication.TrustedUID = os.Getuid
	t.Cleanup(func() { replication.TrustedUID = previousUID })

	h := newHostedDoctor(t, false)
	configDir := filepath.Dir(h.conf)
	if err := replication.SaveConfig(configDir, replication.Config{Enabled: true, Capture: true, Destination: h.entry.Name}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, replication.CredentialFileName)
	token := "vlrc_" + strings.Repeat("x", 43)
	const querySecret = "https://objects.example/replica?signature=storage-secret"
	cred := replication.ReplicaCredentialFile{
		ReplicationCredential: token, Endpoint: h.entry.Origin(), InstallationRef: h.entry.InstallationRef,
		BackupGeneration: 3, EnrolledAt: "2026-12-09T12:00:00Z",
	}
	write := func(generation int64, mode os.FileMode) {
		t.Helper()
		cred.BackupGeneration = generation
		raw, err := json.Marshal(cred)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	check := func(status, detail string) {
		t.Helper()
		report := h.run(t)
		got := checkOf(t, report, "replication.credential")
		if got.Status != status || got.Class != Advisory || !strings.Contains(got.Detail, detail) {
			t.Fatalf("credential check = %+v, want %s containing %q", got, status, detail)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), token) || strings.Contains(string(raw), "storage-secret") {
			t.Fatal("doctor report included a credential or presigned URL")
		}
	}
	h.in.Live = nil
	check(Fail, "missing")
	if err := os.WriteFile(path, []byte(token+querySecret), 0o640); err != nil {
		t.Fatal(err)
	}
	check(Fail, "valid root-owned credential file")
	write(3, 0o644)
	check(Fail, "unsafe permissions")
	write(2, 0o640)
	check(Fail, "different destination or backup generation")
	write(3, 0o640)
	check(Pass, "(mode 0640) matches backup generation 3")

	h.in.Live = &Live{Replication: &replication.Status{
		Enabled: true, Capture: "on", Shipping: "paused", Reason: replication.ReasonCredentialRevoked,
	}}
	check(Fail, "cloud revoked")
	h.in.Live.Replication.Reason = replication.ReasonCredentialInvalid
	check(Fail, "was rejected")
	h.in.Live.Replication.Reason = ""
	h.in.Live.Replication.CredentialAdvisory = "using an in-memory credential"
	check(Fail, "needs to be saved")
}

func TestReplicationCheck(t *testing.T) {
	t.Run("disabled_default_off", func(t *testing.T) {
		f := newFixture(t, "")
		r := f.run(t)
		got := checkOf(t, r, "replication")
		if got.Status != Pass || got.Class != Advisory || !strings.Contains(got.Detail, "disabled") {
			t.Fatalf("disabled check = %+v", got)
		}
		if r.Facts.Replication != nil {
			t.Fatalf("expected Facts.Replication nil when disabled, got %+v", r.Facts.Replication)
		}
	})

	t.Run("enabled_offline", func(t *testing.T) {
		f := newFixture(t, "")
		if err := replication.SaveConfig(filepath.Dir(f.in.ConfigPath), replication.Config{Enabled: true, Capture: true}); err != nil {
			t.Fatal(err)
		}
		f.in.Live = nil
		r := f.run(t)
		got := checkOf(t, r, "replication")
		if got.Status != Unknown || got.Class != Advisory {
			t.Fatalf("offline check = %+v, want Unknown", got)
		}
	})

	t.Run("live_active_with_histogram_and_json", func(t *testing.T) {
		f := newFixture(t, "")
		st := replication.Status{
			Enabled:         true,
			Capture:         "on",
			Shipping:        "paused",
			ChainID:         "0123456789abcdef0123456789abcdef",
			SpoolObjects:    2,
			SpoolBytes:      8192,
			CaptureDuration: storage.DurationHistogram{Count: 5, MaxNs: 120_000},
			BatchDuration:   storage.DurationHistogram{Count: 5, MaxNs: 350_000},
		}
		f.in.Live.Replication = &st
		r := f.run(t)
		got := checkOf(t, r, "replication")
		if got.Status != Pass || got.Class != Advisory || !strings.Contains(got.Detail, "capture=on") || !strings.Contains(got.Detail, "captureCount=5 maxCaptureUs=120") {
			t.Fatalf("live check = %+v", got)
		}
		if r.Facts.Replication == nil || r.Facts.Replication.CaptureDuration.Count != 5 {
			t.Fatalf("Facts.Replication = %+v", r.Facts.Replication)
		}
		raw, err := json.Marshal(r)
		if err != nil || !strings.Contains(string(raw), `"captureDuration"`) {
			t.Fatalf("JSON report missing captureDuration: %s (err=%v)", raw, err)
		}
	})

	t.Run("live_wal_hook_unavailable_and_broken", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			st   replication.Status
			want string
		}{
			{
				name: "self_check_failed",
				st: replication.Status{
					Enabled: true, Capture: "on", Shipping: "active",
					SelfCheck: &replication.SelfCheckStatus{Status: "failed"},
				},
				want: "self-check=failed",
			},
			{
				name: "replica_lag",
				st: replication.Status{
					Enabled: true, Capture: "on", Shipping: "active", LagSec: 601,
				},
				want: "lagSec=601",
			},
			{
				name: "base_comparison_mismatch",
				st: replication.Status{
					Enabled: true, Capture: "on", Shipping: "active", Degraded: []string{"base_mismatch"},
				},
				want: "base_mismatch",
			},
			{
				name: "wal_hook_unavailable",
				st: replication.Status{
					Enabled: true, Capture: "off", Shipping: "stopped",
					Reason: replication.ReasonWALHookUnavailable, ReasonText: "WAL hook registration failed",
				},
				want: replication.ReasonWALHookUnavailable,
			},
			{
				name: "chain_broken",
				st: replication.Status{
					Enabled: true, Capture: "on", Shipping: "paused", Broken: true,
					Reason: replication.ReasonChainBroken, ReasonText: "spool evicted",
				},
				want: replication.ReasonChainBroken,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFixture(t, "")
				st := tc.st
				f.in.Live.Replication = &st
				r := f.run(t)
				got := checkOf(t, r, "replication")
				if got.Status != Fail || got.Class != Advisory || !strings.Contains(got.Detail, tc.want) {
					t.Fatalf("%s check = %+v, want Fail containing %q", tc.name, got, tc.want)
				}
			})
		}
	})
}
