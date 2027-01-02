// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/replica/test/fakecloud"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/outbound"
)

const (
	testSentinelVLRC = "vlrc_SENTINEL_REPLICA_CRED_1234567890abcdef12345"
	testSentinelVLBD = "vlbd_SENTINEL_DELIVERY_CRED_1234567890abcdef1234"
)

func testCredFile(endpoint, ref string, gen int64) ReplicaCredentialFile {
	return ReplicaCredentialFile{
		ReplicationCredential: testSentinelVLRC,
		Endpoint:              endpoint,
		InstallationRef:       ref,
		BackupGeneration:      gen,
		EnrolledAt:            "2026-12-08T12:00:00Z",
	}
}

func withTrustedTestUID(t *testing.T) {
	t.Helper()
	old := TrustedUID
	TrustedUID = os.Geteuid
	t.Cleanup(func() { TrustedUID = old })
}

func writeHostedDestAndDelivery(t *testing.T, dir string, dests map[string]backup.HostedDestination, gens map[string]int64, tokens map[string]string) string {
	t.Helper()
	f := &backup.Destinations{}
	for name, h := range dests {
		credName := "hosted-" + name + ".json"
		h.Name = name
		h.DeliveryCredentialFile = credName
		f.Set(h)
		tok := tokens[name]
		if tok == "" {
			tok = testSentinelVLBD
		}
		dc := hosted.CredentialFile{
			DeliveryCredential: tok,
			Endpoint:           h.Origin(),
			InstallationRef:    h.InstallationRef,
			Generation:         gens[name],
			Pairing:            "pair_test_1",
		}
		raw, err := json.Marshal(dc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, credName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	destFile := filepath.Join(dir, "backup-destinations.json")
	if err := os.WriteFile(destFile, f.Marshal(), 0o600); err != nil {
		t.Fatal(err)
	}
	return destFile
}

func openCredTestDB(t *testing.T, dataDir string) *storage.DB {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.Options{Path: filepath.Join(dataDir, "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func fakeCloudTLS(t *testing.T, fc *fakecloud.Server) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(fc)
	fc.SetBaseURL(srv.URL)
	t.Cleanup(srv.Close)
	return srv, srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
}

func TestCredentialFileStrictParseAndBinding(t *testing.T) {
	good := testCredFile("https://backup.example.test", "hbi_test01", 2)
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCredentialFile(raw)
	if err != nil || got != good {
		t.Fatalf("ParseCredentialFile(valid) = (%+v, %v), want %+v", got, err, good)
	}
	if err := got.BoundTo("https://BACKUP.EXAMPLE.TEST:443", "hbi_test01", 2); err != nil {
		t.Fatalf("BoundTo normalized origin failed: %v", err)
	}
	if err := got.BoundTo("https://other.example.test", "hbi_test01", 2); !errors.Is(err, ErrCredentialMismatch) {
		t.Fatalf("BoundTo wrong endpoint = %v, want ErrCredentialMismatch", err)
	}
	if err := got.BoundTo("https://backup.example.test", "hbi_other", 2); !errors.Is(err, ErrCredentialMismatch) {
		t.Fatalf("BoundTo wrong ref = %v, want ErrCredentialMismatch", err)
	}
	if err := got.BoundTo("https://backup.example.test", "hbi_test01", 3); !errors.Is(err, ErrCredentialMismatch) {
		t.Fatalf("BoundTo wrong generation = %v, want ErrCredentialMismatch", err)
	}

	badCases := map[string][]byte{
		"unknown_key":    []byte(`{"replicationCredential":"` + testSentinelVLRC + `","endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"2026-12-08T12:00:00Z","extra":1}`),
		"wrong_case_key": []byte(`{"REPLICATIONCREDENTIAL":"` + testSentinelVLRC + `","endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"2026-12-08T12:00:00Z"}`),
		"duplicate_key":  []byte(`{"replicationCredential":"` + testSentinelVLRC + `","replicationCredential":"` + testSentinelVLRC + `","endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"2026-12-08T12:00:00Z"}`),
		"null_value":     []byte(`{"replicationCredential":null,"endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"2026-12-08T12:00:00Z"}`),
		"trailing_data":  append(append([]byte{}, raw...), []byte(" {}")...),
		"missing_field":  []byte(`{"replicationCredential":"` + testSentinelVLRC + `","endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":1}`),
		"bad_prefix":     []byte(`{"replicationCredential":"` + testSentinelVLBD + `","endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"2026-12-08T12:00:00Z"}`),
		"zero_gen":       []byte(`{"replicationCredential":"` + testSentinelVLRC + `","endpoint":"https://b.test","installationRef":"hbi_1","backupGeneration":0,"enrolledAt":"2026-12-08T12:00:00Z"}`),
		"http_endpoint":  []byte(`{"replicationCredential":"` + testSentinelVLRC + `","endpoint":"http://b.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"2026-12-08T12:00:00Z"}`),
		"bad_utf8":       []byte{0xff, 0xfe},
		"oversized":      bytes.Repeat([]byte("a"), maxCredFileBytes+1),
	}
	for name, b := range badCases {
		if _, err := ParseCredentialFile(b); !errors.Is(err, ErrCredentialFile) {
			t.Errorf("ParseCredentialFile(%s) = %v, want ErrCredentialFile", name, err)
		} else if strings.Contains(err.Error(), testSentinelVLRC) {
			t.Errorf("ParseCredentialFile(%s) leaked credential in error: %v", name, err)
		}
	}
}

func TestCredentialFilePathTrustAndMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions and symlinks")
	}
	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc")
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cf := testCredFile("https://backup.example.test", "hbi_test01", 1)

	// Reject InstallCredentialFile inside dataDir.
	if _, err := InstallCredentialFile(dataDir, dataDir, cf, 0o640, -1, -1); !errors.Is(err, ErrCredentialInDataDir) {
		t.Fatalf("InstallCredentialFile(in dataDir) = %v, want ErrCredentialInDataDir", err)
	}
	if _, err := InstallCredentialFile(filepath.Join(dataDir, "sub"), dataDir, cf, 0o640, -1, -1); !errors.Is(err, ErrCredentialInDataDir) {
		t.Fatalf("InstallCredentialFile(under dataDir) = %v, want ErrCredentialInDataDir", err)
	}

	// Atomic install in trusted configDir.
	path, err := InstallCredentialFile(cfgDir, dataDir, cf, 0o640, -1, -1)
	if err != nil {
		t.Fatalf("InstallCredentialFile: %v", err)
	}
	// With default TrustedUID (0) as non-root, ReadCredentialFile rejects non-root ownership.
	if os.Geteuid() != 0 {
		if _, _, err := ReadCredentialFile(path, dataDir, os.Getgid()); err == nil {
			t.Fatal("ReadCredentialFile accepted non-root file when TrustedUID=0")
		}
	}

	withTrustedTestUID(t)
	got, modeProb, err := ReadCredentialFile(path, dataDir, os.Getgid())
	if err != nil || modeProb != "" || got != cf {
		t.Fatalf("ReadCredentialFile(valid) = (%+v, %q, %v)", got, modeProb, err)
	}
	// Wrong serviceGID triggers CredentialModeProblem.
	if _, prob, err := ReadCredentialFile(path, dataDir, os.Getgid()+999); err != nil || prob == "" {
		t.Fatalf("ReadCredentialFile(wrong gid) = (%q, %v), want mode problem", prob, err)
	}
	// World-readable 0644 triggers CredentialModeProblem.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, prob, err := ReadCredentialFile(path, dataDir, os.Getgid()); err != nil || !strings.Contains(prob, "open to others") {
		t.Fatalf("ReadCredentialFile(0644) = (%q, %v), want open to others", prob, err)
	}
	// Group-writable 0660 is rejected by readRootFile with ErrCredentialMode.
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredentialFile(path, dataDir, os.Getgid()); !errors.Is(err, ErrCredentialMode) {
		t.Fatalf("ReadCredentialFile(0660) = %v, want ErrCredentialMode", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}

	// Reject path inside dataDir on ReadCredentialFile.
	inData := filepath.Join(dataDir, CredentialFileName)
	raw, _ := json.Marshal(cf)
	if err := os.WriteFile(inData, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredentialFile(inData, dataDir, os.Getgid()); !errors.Is(err, ErrCredentialInDataDir) {
		t.Fatalf("ReadCredentialFile(in dataDir) = %v, want ErrCredentialInDataDir", err)
	}

	// Reject symlink leaf and symlink parent directory.
	linkLeaf := filepath.Join(cfgDir, "link-cred.json")
	if err := os.Symlink(path, linkLeaf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredentialFile(linkLeaf, dataDir, os.Getgid()); err == nil {
		t.Fatal("ReadCredentialFile accepted symlink leaf")
	}
	linkDir := filepath.Join(base, "etc-link")
	if err := os.Symlink(cfgDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredentialFile(filepath.Join(linkDir, CredentialFileName), dataDir, os.Getgid()); err == nil {
		t.Fatal("ReadCredentialFile accepted symlink parent dir")
	}

	// Reject group-writable parent directory.
	if err := os.Chmod(cfgDir, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredentialFile(path, dataDir, os.Getgid()); err == nil {
		t.Fatal("ReadCredentialFile accepted group-writable parent directory")
	}
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// RemoveCredentialFile leaves non-matching credential untouched and removes matching one.
	removed, err := RemoveCredentialFile(cfgDir, func(c ReplicaCredentialFile) bool { return c.InstallationRef == "hbi_other" })
	if err != nil || removed {
		t.Fatalf("RemoveCredentialFile(non-matching) = (%v, %v), want false", removed, err)
	}
	// One that cannot be read is an error, not one to leave in silence.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveCredentialFile(cfgDir, nil); err == nil || removed {
		t.Fatalf("RemoveCredentialFile(unreadable) = (%v, %v), want an error", removed, err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	removed, err = RemoveCredentialFile(cfgDir, func(c ReplicaCredentialFile) bool {
		return c.BoundToOriginRef("https://backup.example.test", "hbi_test01")
	})
	if err != nil || !removed {
		t.Fatalf("RemoveCredentialFile(matching) = (%v, %v), want true", removed, err)
	}
}

func TestConfigDestinationAndSelectHostedDestination(t *testing.T) {
	dir := t.TempDir()
	// Config round-trip with destination field.
	if err := SaveConfig(dir, Config{Enabled: true, Capture: true, Destination: "hosted-eu"}); err != nil {
		t.Fatal(err)
	}
	cfg, exists, err := LoadConfig(dir)
	if err != nil || !exists || !cfg.Enabled || !cfg.Capture || cfg.Destination != "hosted-eu" {
		t.Fatalf("LoadConfig = (%+v, %v, %v)", cfg, exists, err)
	}
	// Invalid destination name in replication.json is rejected.
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(`{"formatVersion":1,"enabled":true,"destination":"BAD NAME"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadConfig(dir); !errors.Is(err, ErrCorruptConfig) {
		t.Fatalf("LoadConfig(bad dest) = %v, want ErrCorruptConfig", err)
	}

	// Two hosted destinations without --destination -> ErrAmbiguousDestination.
	destFile := writeHostedDestAndDelivery(t, dir, map[string]backup.HostedDestination{
		"hosted-a": {Endpoint: "https://a.example.test", InstallationID: "inst_1", InstallationRef: "hbi_a"},
		"hosted-b": {Endpoint: "https://b.example.test", InstallationID: "inst_1", InstallationRef: "hbi_b"},
	}, map[string]int64{"hosted-a": 1, "hosted-b": 1}, nil)
	if _, err := SelectHostedDestination(destFile, ""); !errors.Is(err, ErrAmbiguousDestination) {
		t.Fatalf("SelectHostedDestination(two, empty) = %v, want ErrAmbiguousDestination", err)
	}
	got, err := SelectHostedDestination(destFile, "hosted-b")
	if err != nil || got.Name != "hosted-b" || got.InstallationRef != "hbi_b" {
		t.Fatalf("SelectHostedDestination(hosted-b) = (%+v, %v)", got, err)
	}
}

func TestEnrolAndInMemoryFallbackBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix root-owned path checks")
	}
	withTrustedTestUID(t)
	fc := fakecloud.New(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	var enrolCalls atomic.Int32
	fc.BeforeHandle = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/replica/enrol" {
			enrolCalls.Add(1)
		}
		return false
	}
	srv, pool := fakeCloudTLS(t, fc)
	ctrl := outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: pool, Timeout: 5 * time.Second})

	base := t.TempDir()
	cfgDir, dataDir := filepath.Join(base, "etc"), filepath.Join(base, "data")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	destFile := writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
	}, map[string]int64{"hosted": 1}, map[string]string{"hosted": fc.DeliveryCred()})

	// Initial persisted enrolment via fakecloud.
	res, err := Enrol(context.Background(), EnrolOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile,
		InstallationID: fc.InstallationID(), Control: ctrl, Persist: true, Mode: 0o640, UID: -1, GID: -1,
	})
	if err != nil || res.BackupGeneration != 1 || res.Destination != "hosted" || res.CredentialPath == "" {
		t.Fatalf("Enrol gen1 = (%+v, %v)", res, err)
	}
	if _, prob, err := ReadCredentialFile(res.CredentialPath, dataDir, os.Getgid()); err != nil || prob != "" {
		t.Fatalf("ReadCredentialFile after enrol = (%q, %v)", prob, err)
	}

	// Simulate backup re-pair to gen 2 while replica-credential.json on disk stays at gen 1.
	fc.RotateGeneration()
	destFile = writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
	}, map[string]int64{"hosted": 2}, map[string]string{"hosted": fc.DeliveryCred()})

	newSvc := func() *Service {
		t.Helper()
		s, err := NewService(ServiceOptions{
			ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile,
			InstallationID: fc.InstallationID(), ServiceGID: os.Getgid(),
			ControlClient: func(string) (replica.HTTPDoer, error) { return ctrl, nil },
			Config:        &Config{FormatVersion: 1, Enabled: true, Capture: false, Destination: "hosted"},
			DB:            openCredTestDB(t, dataDir), Collector: NewPageCollector(CollectorOptions{}),
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Start 1: revoked on-disk gen 1 -> enrols ONCE in memory for gen 2, raises advisory, writes nothing to dataDir.
	enrolCalls.Store(0)
	svc1 := newSvc()
	c2, ok, err := svc1.HandleCredentialRevoked(context.Background())
	if err != nil || !ok || c2.BackupGeneration != 2 || enrolCalls.Load() != 1 {
		t.Fatalf("fallback #1 = (%+v, %v, %v), calls=%d", c2, ok, err, enrolCalls.Load())
	}
	if got, active := svc1.ActiveCredential(); !active || got.ReplicationCredential != c2.ReplicationCredential {
		t.Fatalf("ActiveCredential after fallback = (%+v, %v)", got, active)
	}
	if svc1.cred.advisory == "" {
		t.Fatal("expected non-empty advisory after in-memory fallback")
	}
	// Subsequent revoked call on same gen 2 does NOT re-enrol in a loop.
	if _, ok2, err2 := svc1.HandleCredentialRevoked(context.Background()); ok2 || err2 != nil || enrolCalls.Load() != 1 {
		t.Fatalf("fallback repeat same gen = (%v, %v), calls=%d, want false,nil,1", ok2, err2, enrolCalls.Load())
	}
	// Verify zero vlrc_ or vlbd_ written anywhere under dataDir.
	assertNoSecretsUnderDir(t, dataDir, c2.ReplicationCredential, fc.DeliveryCred())

	// Restart (new Service instance) with revoked gen 1 still on disk: enrols ONCE on restart, not on every tick.
	enrolCalls.Store(0)
	svc2 := newSvc()
	if c2r, ok, err := svc2.HandleCredentialRevoked(context.Background()); err != nil || !ok || c2r.BackupGeneration != 2 || enrolCalls.Load() != 1 {
		t.Fatalf("restart fallback tick 1 = (%+v, %v, %v), calls=%d", c2r, ok, err, enrolCalls.Load())
	}
	for tick := 2; tick <= 4; tick++ {
		if _, ok, _ := svc2.HandleCredentialRevoked(context.Background()); ok {
			t.Fatalf("restart fallback tick %d unexpectedly re-enrolled", tick)
		}
	}
	if enrolCalls.Load() != 1 {
		t.Fatalf("restart enrolled %d times, want exactly 1", enrolCalls.Load())
	}
	// New Delivery Credential generation (gen 3) allows one more in-memory re-enrol.
	fc.RotateGeneration()
	writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
	}, map[string]int64{"hosted": 3}, map[string]string{"hosted": fc.DeliveryCred()})
	if c3, ok, err := svc2.HandleCredentialRevoked(context.Background()); err != nil || !ok || c3.BackupGeneration != 3 || enrolCalls.Load() != 2 {
		t.Fatalf("gen 3 fallback = (%+v, %v, %v), calls=%d", c3, ok, err, enrolCalls.Load())
	}
	assertNoSecretsUnderDir(t, dataDir, res.Credential.ReplicationCredential, c2.ReplicationCredential, fc.DeliveryCred())
}

func TestSecretNonLeakageAllStages(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix root-owned path checks")
	}
	withTrustedTestUID(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	base := t.TempDir()
	cfgDir, dataDir := filepath.Join(base, "etc"), filepath.Join(base, "data")
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(dataDir, 0o700)

	var allErrs []string
	checkSink := func(stage string, err error) {
		t.Helper()
		if err != nil {
			allErrs = append(allErrs, stage+": "+err.Error())
		}
	}

	// 1. Parse error containing sentinel vlrc_.
	badJSON := []byte(`{"replicationCredential":"` + testSentinelVLRC + `","endpoint":"https://x.test","installationRef":"hbi_1","backupGeneration":1,"enrolledAt":"bad","unknown":"` + testSentinelVLBD + `"}`)
	_, err := ParseCredentialFile(badJSON)
	checkSink("parse", err)

	// 2. Mode error on file containing sentinel vlrc_.
	credPath := filepath.Join(cfgDir, CredentialFileName)
	rawGood, _ := json.Marshal(testCredFile("https://x.test", "hbi_1", 1))
	_ = os.WriteFile(credPath, rawGood, 0o660)
	_, _, err = ReadCredentialFile(credPath, dataDir, os.Getgid())
	checkSink("mode", err)

	// 3-5. HTTP 401, 403, 500 with server echoing sentinels in error message.
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{
		{"401", 401, "CREDENTIAL_REVOKED"},
		{"403", 403, "NOT_ENTITLED"},
		{"500", 500, "INTERNAL"},
	} {
		fc := fakecloud.New(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		fc.BeforeHandle = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"error":{"code":"` + tc.code + `","message":"leaked ` + testSentinelVLRC + ` ` + testSentinelVLBD + `","requestId":"req_1"}}`))
			return true
		}
		srv, pool := fakeCloudTLS(t, fc)
		destFile := writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
			"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
		}, map[string]int64{"hosted": 1}, map[string]string{"hosted": testSentinelVLBD})
		ctrl := outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: pool, Timeout: 5 * time.Second})
		_, err := Enrol(context.Background(), EnrolOptions{
			ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile, InstallationID: fc.InstallationID(), Control: ctrl,
		})
		if err == nil {
			t.Fatalf("stage %s unexpectedly succeeded", tc.name)
		}
		checkSink(tc.name, err)
	}

	// 6. TLS failure (untrusted cert: nil RootCAs against self-signed httptest TLS).
	fcTLS := fakecloud.New(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	srvTLS, _ := fakeCloudTLS(t, fcTLS)
	destFile := writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: srvTLS.URL, InstallationID: fcTLS.InstallationID(), InstallationRef: fcTLS.InstallationRef()},
	}, map[string]int64{"hosted": 1}, map[string]string{"hosted": testSentinelVLBD})
	ctrlUntrusted := outbound.ReplicaControlClient(outbound.ReplicaOptions{Timeout: 5 * time.Second})
	_, err = Enrol(context.Background(), EnrolOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile, InstallationID: fcTLS.InstallationID(), Control: ctrlUntrusted,
	})
	if err == nil {
		t.Fatal("stage TLS unexpectedly succeeded")
	}
	checkSink("tls", err)

	// 7. Timeout failure (expired context).
	ctxTimeout, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err = Enrol(ctxTimeout, EnrolOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile, InstallationID: fcTLS.InstallationID(), Control: ctrlUntrusted,
	})
	if err == nil {
		t.Fatal("stage timeout unexpectedly succeeded")
	}
	checkSink("timeout", err)

	// Also exercise Service inspect + HandleCredentialRevoked logging and Status() JSON.
	svc, err := NewService(ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile,
		InstallationID: fcTLS.InstallationID(), ServiceGID: os.Getgid(), Logger: logger,
		ControlClient: func(string) (replica.HTTPDoer, error) { return ctrlUntrusted, nil },
		Config:        &Config{FormatVersion: 1, Enabled: true, Capture: true, Destination: "hosted"},
		DB:            openCredTestDB(t, dataDir), Collector: NewPageCollector(CollectorOptions{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, rerr := svc.HandleCredentialRevoked(context.Background())
	checkSink("handle_revoked", rerr)
	stJSON, _ := json.Marshal(svc.Status())

	combined := strings.Join(allErrs, "\n") + "\n" + logBuf.String() + "\n" + string(stJSON)
	for _, secret := range []string{testSentinelVLRC, testSentinelVLBD} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into error/log/status sink:\n%s", secret[:8], combined)
		}
	}
	assertNoSecretsUnderDir(t, dataDir, testSentinelVLRC, testSentinelVLBD)
}

// TestSetCaptureOnRearmsBeforeStep checks that after
// disable -> enable via ReloadConfig, SetCapture(true) immediately enables DB
// capture and re-arms the collector on the active generation before Step runs.
func TestSetCaptureOnRearmsBeforeStep(t *testing.T) {
	ctx := context.Background()
	cfgDir, dataDir := t.TempDir(), t.TempDir()
	col := NewPageCollector(CollectorOptions{})
	db, err := storage.Open(ctx, storage.Options{
		Path: filepath.Join(dataDir, "varlatch.db"),
		Capture: &storage.CaptureOptions{
			Enabled:     true,
			Consumer:    col,
			OnResultGen: col.HandleResult,
		},
	})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, e := tx.ExecContext(ctx, `CREATE TABLE rearm_probe (id INTEGER PRIMARY KEY, val TEXT)`)
		return e
	}); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if err := SaveConfig(cfgDir, Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DB: db, Collector: col,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Disable via ReloadConfig: DB capture and collector must both turn off.
	if err := SaveConfig(cfgDir, Config{Enabled: false, Capture: false}); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadConfig(ctx); err != nil {
		t.Fatalf("ReloadConfig(disable): %v", err)
	}
	if db.CaptureEnabled() {
		t.Fatal("DB capture still enabled after disable")
	}

	// Re-enable via ReloadConfig WITHOUT calling Step yet: DB capture must be
	// re-enabled and collector re-armed immediately so a commit is collected.
	if err := SaveConfig(cfgDir, Config{Enabled: true, Capture: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadConfig(ctx); err != nil {
		t.Fatalf("ReloadConfig(enable): %v", err)
	}
	if !db.CaptureEnabled() {
		t.Fatal("DB capture not re-enabled before Step")
	}
	if err := db.Write(ctx, func(tx *storage.Tx) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO rearm_probe(id, val) VALUES (1, 'after-reenable')`)
		return e
	}); err != nil {
		t.Fatalf("write after re-enable: %v", err)
	}
	batch := col.DrainTick()
	if len(batch.Pages) == 0 {
		t.Fatal("collector dropped post-re-enable commit before Step (collector not re-armed)")
	}
}

// TestEnrolRefusesMismatchedCloudBinding checks that Enrol refuses an answer
// whose installationRef or generation differs from the paired delivery
// credential, and persists the answered generation on match.
func TestEnrolRefusesMismatchedCloudBinding(t *testing.T) {
	withTrustedTestUID(t)
	cases := []struct {
		name string
		ref  string
		gen  int64
	}{
		{"wrong_ref", "hbi_other_slot", 1},
		{"wrong_generation", "", 99},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := fakecloud.New(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			wantRef := tc.ref
			if wantRef == "" {
				wantRef = fc.InstallationRef()
			}
			fc.BeforeHandle = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/v1/replica/enrol" {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(replica.EnrolResponse{
					ReplicationCredential: testSentinelVLRC,
					InstallationRef:       wantRef,
					Generation:            tc.gen,
				})
				return true
			}
			srv, pool := fakeCloudTLS(t, fc)
			cfgDir, dataDir := t.TempDir(), t.TempDir()
			destFile := writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
				"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
			}, map[string]int64{"hosted": 1}, map[string]string{"hosted": fc.DeliveryCred()})
			ctrl := outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: pool, Timeout: 5 * time.Second})
			_, err := Enrol(context.Background(), EnrolOptions{
				ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile,
				InstallationID: fc.InstallationID(), Control: ctrl, Persist: true, Mode: 0o640, UID: os.Geteuid(), GID: os.Getgid(),
			})
			if err == nil || !strings.Contains(err.Error(), "binding does not match") {
				t.Fatalf("Enrol(%s) = %v, want binding mismatch error", tc.name, err)
			}
			if _, statErr := os.Stat(filepath.Join(cfgDir, CredentialFileName)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("mismatched enrol persisted credential file: %v", statErr)
			}
		})
	}
}

// TestInMemoryCredentialSurvivesStaleFileModeProblem checks that after an
// in-memory fallback enrol succeeds for generation 2, making the stale gen-1
// file world-readable (0644) keeps the gen-2 in-memory credential active and
// reports the on-disk mode problem beside the in-memory advisory.
func TestInMemoryCredentialSurvivesStaleFileModeProblem(t *testing.T) {
	withTrustedTestUID(t)
	fc := fakecloud.New(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	srv, pool := fakeCloudTLS(t, fc)
	cfgDir, dataDir := t.TempDir(), t.TempDir()

	// Install valid gen 1 credential on disk.
	destFile := writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
	}, map[string]int64{"hosted": 1}, map[string]string{"hosted": fc.DeliveryCred()})
	ctrl := outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: pool, Timeout: 5 * time.Second})
	if _, err := Enrol(context.Background(), EnrolOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile,
		InstallationID: fc.InstallationID(), Control: ctrl, Persist: true, Mode: 0o640, UID: os.Geteuid(), GID: os.Getgid(),
	}); err != nil {
		t.Fatalf("Enrol gen 1: %v", err)
	}
	if err := SaveConfig(cfgDir, Config{Enabled: true, Capture: true, Destination: "hosted"}); err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(ServiceOptions{
		ConfigDir: cfgDir, DataDir: dataDir, DestinationsFile: destFile,
		InstallationID: fc.InstallationID(), ServiceGID: os.Getgid(),
		ControlClient: func(string) (replica.HTTPDoer, error) { return ctrl, nil },
		DB:            openCredTestDB(t, dataDir), Collector: NewPageCollector(CollectorOptions{}),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Rotate to generation 2 on cloud & delivery cred, then trigger in-memory fallback.
	fc.RotateGeneration()
	writeHostedDestAndDelivery(t, cfgDir, map[string]backup.HostedDestination{
		"hosted": {Endpoint: srv.URL, InstallationID: fc.InstallationID(), InstallationRef: fc.InstallationRef()},
	}, map[string]int64{"hosted": 2}, map[string]string{"hosted": fc.DeliveryCred()})
	res, retried, err := svc.HandleCredentialRevoked(context.Background())
	if err != nil || !retried || res.BackupGeneration != 2 {
		t.Fatalf("HandleCredentialRevoked = (%+v, %v, %v)", res, retried, err)
	}

	// Chmod stale gen-1 file to 0644 (world-readable) and reload config.
	if err := os.Chmod(filepath.Join(cfgDir, CredentialFileName), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadConfig(context.Background()); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	active, ok := svc.ActiveCredential()
	if !ok || active.BackupGeneration != 2 {
		t.Fatalf("ActiveCredential after 0644 stale file = (%+v, %v), want gen 2 active", active, ok)
	}
	st := svc.Status()
	if st.Reason == ReasonCredentialMode {
		t.Fatalf("service paused on stale file mode while in-memory cred is bound: %+v", st)
	}
	if !strings.Contains(st.CredentialAdvisory, "in-memory") || !strings.Contains(st.CredentialAdvisory, "open to others") {
		t.Fatalf("CredentialAdvisory = %q, want both in-memory advisory and mode problem", st.CredentialAdvisory)
	}
}

func assertNoSecretsUnderDir(t *testing.T, dir string, secrets ...string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		for _, s := range secrets {
			if s != "" && bytes.Contains(raw, []byte(s)) {
				t.Fatalf("secret prefix %q found in dataDir file %s", s[:8], p)
			}
		}
		return nil
	})
}
