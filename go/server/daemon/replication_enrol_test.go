// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/replica/test/fakecloud"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/replication"
)

type combinedHostedCloud struct {
	mu           sync.Mutex
	generation   int64
	pairedInstID string
	enrolFail503 bool
	onEnrolAfter func(callNum int)
	enrolCalls   atomic.Int32
	refuseRecord atomic.Bool
	recordCalls  atomic.Int32
	fc           *fakecloud.Server
	srv          *httptest.Server
}

func newCombinedHostedCloud(t *testing.T) *combinedHostedCloud {
	t.Helper()
	c := &combinedHostedCloud{
		fc: fakecloud.New(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)),
	}
	c.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/pairings/redeem" {
			c.mu.Lock()
			defer c.mu.Unlock()
			var body hosted.RedeemRequest
			if json.NewDecoder(req.Body).Decode(&body) != nil || !strings.HasPrefix(body.InstallationID, "inst_") {
				w.WriteHeader(400)
				io.WriteString(w, `{"error":{"code":"VALIDATION_FAILED","message":"bad","requestId":"r"}}`)
				return
			}
			c.generation++
			if c.generation > 1 {
				c.fc.RotateGeneration()
			}
			c.pairedInstID = body.InstallationID
			fmt.Fprintf(w, `{"deliveryCredential":"%s","installationRef":"%s","attempt":%d,"generation":%d,"repaired":false,"portalUrl":"%s/portal"}`,
				c.fc.DeliveryCred(), c.fc.InstallationRef(), body.Attempt, c.generation, c.srv.URL)
			return
		}
		switch req.URL.Path {
		case "/v1/replica/enrol", "/v1/replica/objects", "/v1/replica/objects/record":
			c.mu.Lock()
			wantInst := c.pairedInstID
			c.mu.Unlock()
			var body map[string]json.RawMessage
			var inst string
			if json.NewDecoder(req.Body).Decode(&body) != nil || json.Unmarshal(body["installationId"], &inst) != nil || inst != wantInst || inst == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body["installationId"], _ = json.Marshal(c.fc.InstallationID())
			rewritten, _ := json.Marshal(body)
			req.Body = io.NopCloser(bytes.NewReader(rewritten))
			req.ContentLength = int64(len(rewritten))
		}
		if req.URL.Path == "/v1/replica/objects/record" {
			c.recordCalls.Add(1)
			if c.refuseRecord.Swap(false) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				io.WriteString(w, `{"error":{"code":"INTERNAL","message":"transient","requestId":"r_record"}}`)
				return
			}
		}
		if req.URL.Path == "/v1/replica/enrol" {
			c.mu.Lock()
			fail := c.enrolFail503
			c.mu.Unlock()
			if fail {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(503)
				io.WriteString(w, `{"error":{"code":"MAINTENANCE","message":"transient","requestId":"r_503"}}`)
				return
			}
			callNum := int(c.enrolCalls.Add(1))
			rec := httptest.NewRecorder()
			c.fc.ServeHTTP(rec, req)
			c.mu.Lock()
			after := c.onEnrolAfter
			c.mu.Unlock()
			if after != nil {
				after(callNum)
			}
			for k, vs := range rec.Header() {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		c.fc.ServeHTTP(w, req)
	}))
	c.fc.SetBaseURL(c.srv.URL)
	t.Cleanup(c.srv.Close)
	pool := c.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	oldHosted := hostedControl
	hostedControl = func(endpoint string) (*hosted.Control, error) {
		return hosted.NewControl(endpoint, hosted.Options{RootCAs: pool})
	}
	oldReplica := replicaControlClient
	replicaControlClient = func(string) (replica.HTTPDoer, error) {
		return outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: pool, Timeout: 5 * time.Second}), nil
	}
	oldStorage := replicaStorageClient
	replicaStorageClient = func(host, _ string) (replica.HTTPDoer, error) {
		return outbound.ReplicaStorageClient(outbound.ReplicaOptions{RootCAs: pool, AllowedHost: host, StorageAllow: "127.0.0.1/32:*"})
	}
	oldUID := replication.TrustedUID
	replication.TrustedUID = os.Geteuid
	t.Cleanup(func() {
		hostedControl = oldHosted
		replicaControlClient = oldReplica
		replicaStorageClient = oldStorage
		replication.TrustedUID = oldUID
	})
	return c
}

func assertReadyz200(t *testing.T, addr string) {
	t.Helper()
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET /readyz = %d (%s), want 200", resp.StatusCode, string(body))
	}
}

func TestDaemonStartsWithMissingOrBadReplicaCredential(t *testing.T) {
	sentinelVLRC := "vlrc_DAEMON_TEST_SECRET_1234567890abcdef12345678"
	cases := []struct {
		name       string
		wantReason string
		prepare    func(t *testing.T, cfgDir, endpoint string)
	}{
		{
			name:       "missing",
			wantReason: replication.ReasonCredentialMissing,
			prepare:    func(t *testing.T, cfgDir, endpoint string) {},
		},
		{
			name:       "corrupt",
			wantReason: replication.ReasonCredentialInvalid,
			prepare: func(t *testing.T, cfgDir, endpoint string) {
				p := filepath.Join(cfgDir, replication.CredentialFileName)
				if err := os.WriteFile(p, []byte(`{"replicationCredential":"`+sentinelVLRC+`","bad":true}`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:       "wrong_binding",
			wantReason: replication.ReasonCredentialMismatch,
			prepare: func(t *testing.T, cfgDir, endpoint string) {
				cf := replication.ReplicaCredentialFile{
					ReplicationCredential: sentinelVLRC,
					Endpoint:              endpoint,
					InstallationRef:       "hbi_wrongref",
					BackupGeneration:      1,
					EnrolledAt:            "2026-12-08T12:00:00Z",
				}
				if _, err := replication.InstallCredentialFile(cfgDir, "", cf, 0o640, -1, -1); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:       "bad_mode",
			wantReason: replication.ReasonCredentialMode,
			prepare: func(t *testing.T, cfgDir, endpoint string) {
				cf := replication.ReplicaCredentialFile{
					ReplicationCredential: sentinelVLRC,
					Endpoint:              endpoint,
					InstallationRef:       "hbi_daemontest",
					BackupGeneration:      1,
					EnrolledAt:            "2026-12-08T12:00:00Z",
				}
				p, err := replication.InstallCredentialFile(cfgDir, "", cf, 0o640, -1, -1)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldUID := replication.TrustedUID
			replication.TrustedUID = os.Geteuid
			t.Cleanup(func() { replication.TrustedUID = oldUID })

			dir := t.TempDir()
			in := newInstall(t, bekConf(t, dir))
			cfgDir := filepath.Dir(in.conf)

			// Write a paired hosted destination & Delivery Credential so wrong_binding is checked.
			endpoint := "https://backup.example.test"
			f := &backup.Destinations{}
			f.Set(backup.HostedDestination{
				Name: "hosted", Endpoint: endpoint, InstallationID: "inst_1",
				InstallationRef: "hbi_daemontest", DeliveryCredentialFile: "hosted-delivery.json",
			})
			destFile := filepath.Join(cfgDir, defaultDestinationsFile)
			if err := os.WriteFile(destFile, f.Marshal(), 0o600); err != nil {
				t.Fatal(err)
			}
			dcRaw, _ := json.Marshal(hosted.CredentialFile{
				DeliveryCredential: "vlbd_" + strings.Repeat("d", 43), Endpoint: endpoint,
				InstallationRef: "hbi_daemontest", Generation: 1, Pairing: "pair_1",
			})
			if err := os.WriteFile(filepath.Join(cfgDir, "hosted-delivery.json"), dcRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := replication.SaveConfig(cfgDir, replication.Config{Enabled: true, Capture: true, Destination: "hosted"}); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, cfgDir, endpoint)

			run := start(t, in)
			assertReadyz200(t, run.addr)

			// Backups still work even with missing/bad replica credential.
			if r := backupRun(t, in.conf); r.UploadError != "" {
				t.Fatalf("backup run failed: %+v", r)
			}

			st := readRepStatusJSON(t, in.conf)
			if !st.Running || !st.Enabled || st.Shipping != "paused" || st.Reason != tc.wantReason {
				t.Fatalf("status(%s) = %+v, want running=true enabled=true shipping=paused reason=%q", tc.name, st, tc.wantReason)
			}
			code, textOut, errOut := runAdmin(t, "replication", "status", "--config", in.conf)
			if code != ExitOK || !strings.Contains(textOut, tc.wantReason) {
				t.Fatalf("status text = (%d, %q, %q), want %q", code, textOut, errOut, tc.wantReason)
			}
			if strings.Contains(textOut+errOut, sentinelVLRC) {
				t.Fatal("sentinel vlrc_ leaked into status output")
			}
		})
	}
}

func TestRestoreFromDownloadToken(t *testing.T) {
	cloud := newCombinedHostedCloud(t)
	withCode(t)
	extra := bekConf(t, t.TempDir())
	in := newInstall(t, extra)
	start(t, in).stop(t)
	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair = (%d, %q, %q)", code, out, errOut)
	}
	running := start(t, in)
	oldRoot := adminAsRoot
	adminAsRoot = func() bool { return true }
	t.Cleanup(func() { adminAsRoot = oldRoot })
	if code, out, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
		t.Fatalf("enable = (%d, %q, %q)", code, out, errOut)
	}
	pollUntil(t, 20*time.Second, "recorded cloud base", func() bool {
		return readRepStatusJSON(t, in.conf).LastRecordedAt != ""
	})
	running.stop(t)
	target := newInstall(t, extra)
	target.kekFile = in.kekFile
	target.write(t, extra)
	token := filepath.Join(t.TempDir(), "download-token")
	if err := os.WriteFile(token, []byte(cloud.fc.DownloadToken()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runAdmin(t, "backup", "restore", "--download-token-file", token, "--endpoint", cloud.srv.URL, "--from", "replica", "--config", target.conf)
	if code != ExitOK || !strings.Contains(out, "from replica") {
		t.Fatalf("hosted replica restore = (%d, %q, %q)", code, out, errOut)
	}
	if strings.Contains(out+errOut, cloud.fc.DownloadToken()) || strings.Contains(out+errOut, "get_secret_token") {
		t.Fatal("hosted restore exposed a credential")
	}
	if hold, err := backup.ReadHold(target.data); err != nil || hold == nil {
		t.Fatalf("restore hold = %+v, %v", hold, err)
	}
	assertReadyz200(t, start(t, target).addr)
	t.Run("Archive Read Key restores without the control plane", func(t *testing.T) {
		ctx := t.Context()
		c, err := replica.NewClient(replica.Client{Endpoint: cloud.srv.URL, Control: cloud.srv.Client(), Storage: cloud.srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		inventory, err := c.ListRestoreInventory(ctx, cloud.fc.DownloadToken())
		if err != nil || len(inventory.Chains) != 1 || len(inventory.Chains[0].Objects) != 1 {
			t.Fatalf("cloud inventory = %+v, %v", inventory, err)
		}
		chain := inventory.Chains[0]
		o := chain.Objects[0]
		download, err := c.RequestListedDownload(ctx, cloud.fc.DownloadToken(), chain.ChainID, o)
		if err != nil {
			t.Fatal(err)
		}
		var wire bytes.Buffer
		if err := c.DownloadTo(ctx, download.DownloadURL, &wire, o.PaddedBytes, o.SHA256, o.ContentMD5); err != nil {
			t.Fatal(err)
		}
		slot := cloud.fc.InstallationRef()
		object := slot + "/r/" + chain.ChainID.String() + "/b.vltrep"
		var reads atomic.Int32
		store := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
				t.Error("unsigned Archive Read Key request")
			}
			if r.URL.Path == "/archives" && r.URL.Query().Has("versions") {
				fmt.Fprintf(w, `<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>%s</Key><VersionId>%s</VersionId><Size>%d</Size><LastModified>2026-12-08T12:00:00Z</LastModified></Version></ListVersionsResult>`, object, o.VersionID, o.PaddedBytes)
				return
			}
			if r.URL.Path != "/archives/"+object || r.URL.Query().Get("versionId") != o.VersionID {
				t.Error("unexpected stored-object read")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reads.Add(1)
			w.Header().Set("X-Amz-Version-Id", o.VersionID)
			w.Header().Set("Content-Length", fmt.Sprint(wire.Len()))
			_, _ = w.Write(wire.Bytes())
		}))
		defer store.Close()
		oldProvider := hostedRestoreProvider
		hostedRestoreProvider = func(pin backup.ArchiveStore, key *hosted.ReadKey, slot, id string, opts hosted.ProviderOptions) (*hosted.Provider, error) {
			opts.Storage.RootCAs = store.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			return hosted.NewProvider(pin, key, slot, id, opts)
		}
		defer func() { hostedRestoreProvider = oldProvider }()
		oldControl := replicaControlClient
		replicaControlClient = func(string) (replica.HTTPDoer, error) {
			return nil, errors.New("control plane is under recovery hold")
		}
		defer func() { replicaControlClient = oldControl }()
		secret := rand.Text()
		keyDoc, err := json.Marshal(map[string]any{
			"version": 1, "kind": hosted.ReadKeyKind, "installationId": cloud.pairedInstID,
			"slot": slot, "prefix": slot + "/", "endpoint": store.URL, "region": "us-east-1", "bucket": "archives",
			"accessKeyId": "test-" + rand.Text(), "secretAccessKey": secret,
		})
		if err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(t.TempDir(), "read-key.json")
		if err := os.WriteFile(key, keyDoc, 0o600); err != nil {
			t.Fatal(err)
		}
		dest := newInstall(t, extra)
		dest.kekFile = in.kekFile
		dest.write(t, extra)
		code, out, errOut := runAdmin(t, "backup", "restore", "--read-key-file", key,
			"--archive-store", store.URL+",us-east-1,archives", "--storage-allow", "127.0.0.1/32", "--config", dest.conf)
		if code != ExitOK || !strings.Contains(out, replica.RestoreID(chain.ChainID, 0)) || reads.Load() != 1 {
			t.Fatalf("direct replica restore = (%d, %q, %q), reads = %d", code, out, errOut, reads.Load())
		}
		if strings.Contains(out+errOut, secret) {
			t.Fatal("direct restore exposed a credential")
		}
		if hold, err := backup.ReadHold(dest.data); err != nil || hold == nil || hold.ArchiveID != replica.RestoreID(chain.ChainID, 0) {
			t.Fatalf("restore hold = %+v, %v", hold, err)
		}
		assertReadyz200(t, start(t, dest).addr)
	})
}

func TestProviderReplicaInventoryKeepsOnlyUnambiguousVersions(t *testing.T) {
	chain, err := replica.NewChainID()
	if err != nil {
		t.Fatal(err)
	}
	in := []hosted.ReplicaVersion{
		{ChainID: chain, Seq: 2, VersionID: "v4", Size: 1},
		{ChainID: chain, Seq: 1, VersionID: "v2", Size: 1},
		{ChainID: chain, VersionID: "v1", Size: 1},
		{ChainID: chain, VersionID: "v1", Size: 1},
		{ChainID: chain, Seq: 1, VersionID: "v3", Size: 1},
		{ChainID: chain, Seq: 1, VersionID: "v2", Size: 1},
	}
	got := providerReplicaInventory(in)
	if len(got.Chains) != 1 || got.Chains[0].HighestSeq != 2 {
		t.Fatalf("inventory = %+v", got)
	}
	objects := got.Chains[0].Objects
	if len(objects) != 2 || objects[0].Seq != 0 || objects[0].VersionID != "v1" || objects[1].Seq != 2 {
		t.Fatalf("truncation boundary = %+v", objects)
	}
}

func TestAdminReplicationEnableDisableRepairAndUnpair(t *testing.T) {
	cloud := newCombinedHostedCloud(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)
	cfgDir := filepath.Dir(in.conf)

	// Pair hosted destination before starting daemon so varlatchd builds the
	// disabled replication service at startup and _reload activates it live.
	code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf)
	if code != ExitOK {
		t.Fatalf("initial pair failed (%d): out=%q err=%q", code, out, errOut)
	}
	start(t, in)

	// Non-root enable/disable must be refused.
	oldRoot := adminAsRoot
	t.Cleanup(func() { adminAsRoot = oldRoot })
	asRoot := func(fn func()) {
		adminAsRoot = func() bool { return true }
		defer func() { adminAsRoot = oldRoot }()
		fn()
	}
	adminAsRoot = func() bool { return false }
	if c, _, e := runAdmin(t, "replication", "enable", "--config", in.conf); c == ExitOK || !strings.Contains(e, "run it as root") {
		t.Fatalf("non-root enable = (%d, %q), want refusal", c, e)
	}
	if c, _, e := runAdmin(t, "replication", "disable", "--config", in.conf); c == ExitOK || !strings.Contains(e, "run it as root") {
		t.Fatalf("non-root disable = (%d, %q), want refusal", c, e)
	}
	adminAsRoot = oldRoot

	// Enable replication as root: enrols via fakecloud, installs 0640 cred file in configDir, writes replication.json.
	asRoot(func() {
		code, out, errOut = runAdmin(t, "replication", "enable", "--config", in.conf)
	})
	if code != ExitOK || !strings.Contains(out, "Replication enabled for destination hosted (generation 1)") {
		t.Fatalf("replication enable = (%d, %q, %q)", code, out, errOut)
	}
	if strings.Contains(out+errOut, "vlrc_") || strings.Contains(out+errOut, "vlbd_") {
		t.Fatalf("enable leaked credential: out=%q err=%q", out, errOut)
	}
	credPath := filepath.Join(cfgDir, replication.CredentialFileName)
	c1, prob, err := replication.ReadCredentialFile(credPath, in.data, os.Getgid())
	if err != nil || prob != "" || c1.BackupGeneration != 1 {
		t.Fatalf("ReadCredentialFile after enable = (%+v, %q, %v)", c1, prob, err)
	}
	if info, err := os.Stat(credPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("credfile mode = %v (%v), want 0640", info, err)
	}

	// Re-pair while replication is enabled: auto-enrols gen 2 and rotates replica-credential.json.
	withCode(t)
	code, out, errOut = runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "Replication credential updated for hosted (generation 2)") {
		t.Fatalf("re-pair auto-enrol = (%d, %q, %q)", code, out, errOut)
	}
	if strings.Contains(out+errOut, "vlrc_") || strings.Contains(out+errOut, "vlbd_") {
		t.Fatalf("re-pair leaked credential: out=%q err=%q", out, errOut)
	}
	c2, prob, err := replication.ReadCredentialFile(credPath, in.data, os.Getgid())
	if err != nil || prob != "" || c2.BackupGeneration != 2 || c2.ReplicationCredential == c1.ReplicationCredential {
		t.Fatalf("credfile after re-pair = (%+v, %q, %v)", c2, prob, err)
	}

	// Re-pair when enrolment fails transiently (503): pair STILL succeeds and warns on stderr!
	cloud.mu.Lock()
	cloud.enrolFail503 = true
	cloud.mu.Unlock()
	withCode(t)
	code, out, errOut = runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf)
	if code != ExitOK || !strings.Contains(errOut, "warning: replication re-enrolment failed") {
		t.Fatalf("re-pair transient enrol failure = (%d, %q, %q), want ExitOK + warning", code, out, errOut)
	}
	cloud.mu.Lock()
	cloud.enrolFail503 = false
	cloud.mu.Unlock()

	// Disable replication as root.
	asRoot(func() {
		code, out, errOut = runAdmin(t, "replication", "disable", "--config", in.conf)
	})
	if code != ExitOK || !strings.Contains(out, "Replication: disabled") {
		t.Fatalf("replication disable = (%d, %q, %q)", code, out, errOut)
	}
	cfgAfterDis, _, err := replication.LoadConfig(cfgDir)
	if err != nil || cfgAfterDis.Enabled || cfgAfterDis.Capture {
		t.Fatalf("replication.json after disable = (%+v, %v)", cfgAfterDis, err)
	}

	// Re-enable then unpair: unpair removes replica-credential.json and disables replication.json.
	asRoot(func() {
		code, _, errOut = runAdmin(t, "replication", "enable", "--config", in.conf)
	})
	if code != ExitOK {
		t.Fatalf("re-enable before unpair failed (%d): %q", code, errOut)
	}
	// An unpair that cannot end replication says so and stays unfinished:
	// the retry ends it.
	repPath := filepath.Join(cfgDir, replication.ConfigFileName)
	good, _ := os.ReadFile(repPath)
	if err := os.WriteFile(repPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runAdmin(t, "backup", "unpair", "--config", in.conf)
	if _, err := os.Stat(filepath.Join(cfgDir, backup.DetachFile)); code == ExitOK || !strings.Contains(errOut, replication.ConfigFileName) || err != nil {
		t.Fatalf("unpair with replication left on = (%d, %q), detach record %v", code, errOut, err)
	}
	if err := os.WriteFile(repPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runAdmin(t, "backup", "unpair", "--config", in.conf)
	if code != ExitOK {
		t.Fatalf("unpair failed (%d): out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(credPath); !os.IsNotExist(err) {
		t.Fatalf("replica-credential.json still exists after unpair: %v", err)
	}
	cfgAfterUnpair, _, err := replication.LoadConfig(cfgDir)
	if err != nil || cfgAfterUnpair.Enabled {
		t.Fatalf("replication.json still enabled after unpair: %+v (%v)", cfgAfterUnpair, err)
	}
}

func withFastReplicationTick(t *testing.T) {
	t.Helper()
	old := replicationTickInterval
	replicationTickInterval = 50 * time.Millisecond
	t.Cleanup(func() { replicationTickInterval = old })
}

// TestDaemonStartsOffThenLiveEnableCollectsCommits checks that a daemon that
// starts with a paired hosted destination and replication off creates zero
// replica files at startup, answers status live (never daemon_not_running),
// activates live on `replication enable`, and collects later DB commits. Also
// verifies `_reload` returns non-zero with a clear message when the live daemon
// started with no hosted destination (so env.replication is nil).
func TestDaemonStartsOffThenLiveEnableCollectsCommits(t *testing.T) {
	withFastReplicationTick(t)

	// Sub-check: daemon started with NO hosted destination rejects _reload non-zero.
	t.Run("no_service_reload_fails_nonzero", func(t *testing.T) {
		dir := t.TempDir()
		in := newInstall(t, bekConf(t, dir))
		start(t, in)
		code, _, errOut := runAdmin(t, "replication", "_reload", "--config", in.conf)
		if code == ExitOK || !strings.Contains(errOut, "no replication service") {
			t.Fatalf("_reload without service = (%d, %q), want non-zero with clear message", code, errOut)
		}
	})

	cloud := newCombinedHostedCloud(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)

	// Pair hosted destination while daemon is stopped; replication.json does not exist.
	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair failed (%d): out=%q err=%q", code, out, errOut)
	}

	// Start daemon with replication OFF: must create zero <dataDir>/replica files
	// and answer status live (running=true, reason != daemon_not_running).
	start(t, in)
	if _, err := os.Stat(filepath.Join(in.data, "replica")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon with replication off created replica dir: %v", err)
	}
	stOff := readRepStatusJSON(t, in.conf)
	if !stOff.Running || stOff.Enabled || stOff.Reason == "daemon_not_running" {
		t.Fatalf("status while disabled = %+v, want running=true enabled=false live", stOff)
	}

	// Refuse the first record after the base PUT, then let the live shipper retry.
	cloud.refuseRecord.Store(true)
	// Enable replication as root against the running daemon.
	oldRoot := adminAsRoot
	t.Cleanup(func() { adminAsRoot = oldRoot })
	adminAsRoot = func() bool { return true }
	code, out, errOut := runAdmin(t, "replication", "enable", "--config", in.conf)
	adminAsRoot = oldRoot
	if code != ExitOK {
		t.Fatalf("replication enable = (%d, %q, %q)", code, out, errOut)
	}

	// Wait for the live daemon to seal an initial base (ChainID populated).
	var stBase repStatusJSON
	pollUntil(t, 15*time.Second, "live initial base after first enable", func() bool {
		stBase = readRepStatusJSON(t, in.conf)
		return stBase.Running && stBase.Enabled && stBase.Capture == "on" && stBase.ChainID != "" && stBase.Reason != "daemon_not_running"
	})
	pollUntil(t, 20*time.Second, "cloud base record after retry", func() bool {
		return !cloud.fc.Snapshot().CurrentChain.IsZero()
	})
	if cloud.recordCalls.Load() < 2 {
		t.Fatal("cloud did not see a retry after the injected record failure")
	}

	// Perform a real SQLite write through the running daemon and verify a segment is collected.
	if c, _, e := runAdmin(t, "bootstrap", "--cli-credential", "--config", in.conf); c != ExitOK {
		t.Fatalf("bootstrap write failed (%d): %q", c, e)
	}
	var stAfter repStatusJSON
	pollUntil(t, 15*time.Second, "commit collected after first live enable", func() bool {
		stAfter = readRepStatusJSON(t, in.conf)
		return stAfter.Running && stAfter.Enabled && stAfter.Capture == "on" && stAfter.LastSeq >= 1
	})
	pollUntil(t, 15*time.Second, "segment recorded by the cloud", func() bool {
		snap := cloud.fc.Snapshot()
		for _, chain := range snap.Chains {
			if chain.ChainID == snap.CurrentChain && chain.HighestSeq != nil && *chain.HighestSeq >= 1 {
				return true
			}
		}
		return false
	})
	if code, out, errOut := runAdmin(t, "replication", "self-check", "--config", in.conf); code != ExitOK || out != "Replication self-check: ok\n" {
		t.Fatalf("replication self-check = (%d, %q, %q)", code, out, errOut)
	}
}

// TestDaemonDisableThenEnableCollectsCommits checks that disabling and then
// re-enabling replication on a live daemon re-arms the WAL hook and collector so
// commits after re-enable are collected.
func TestDaemonDisableThenEnableCollectsCommits(t *testing.T) {
	withFastReplicationTick(t)
	cloud := newCombinedHostedCloud(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)

	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair failed (%d): out=%q err=%q", code, out, errOut)
	}
	oldRoot := adminAsRoot
	t.Cleanup(func() { adminAsRoot = oldRoot })
	asRoot := func(fn func()) {
		adminAsRoot = func() bool { return true }
		defer func() { adminAsRoot = oldRoot }()
		fn()
	}

	// Enable before start so the daemon starts with replication already on.
	asRoot(func() {
		if code, out, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
			t.Fatalf("initial enable = (%d, %q, %q)", code, out, errOut)
		}
	})
	start(t, in)

	var st1 repStatusJSON
	pollUntil(t, 15*time.Second, "initial base before disable", func() bool {
		st1 = readRepStatusJSON(t, in.conf)
		return st1.Running && st1.Enabled && st1.Capture == "on" && st1.ChainID != ""
	})

	// Disable then re-enable live on the running daemon.
	asRoot(func() {
		if code, out, errOut := runAdmin(t, "replication", "disable", "--config", in.conf); code != ExitOK {
			t.Fatalf("disable = (%d, %q, %q)", code, out, errOut)
		}
		if code, out, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
			t.Fatalf("re-enable = (%d, %q, %q)", code, out, errOut)
		}
	})

	var st2 repStatusJSON
	pollUntil(t, 15*time.Second, "fresh base after live disable+enable", func() bool {
		st2 = readRepStatusJSON(t, in.conf)
		return st2.Running && st2.Enabled && st2.Capture == "on" && st2.ChainID != "" && st2.ChainID != st1.ChainID
	})

	// Write a real commit after re-enable and verify it is captured and sealed (LastSeq >= 1).
	if c, _, e := runAdmin(t, "bootstrap", "--cli-credential", "--config", in.conf); c != ExitOK {
		t.Fatalf("bootstrap write failed (%d): %q", c, e)
	}
	pollUntil(t, 15*time.Second, "commit collected after disable+enable", func() bool {
		st := readRepStatusJSON(t, in.conf)
		return st.Running && st.Enabled && st.Capture == "on" && st.ChainID == st2.ChainID && st.LastSeq >= 1
	})
}

// TestOverlappingEnrolsPersistLatestCloudCredential checks that two concurrent
// enrol flows (enable vs enable, and autoEnrol vs enable) are serialized by the
// config-directory lock so the surviving credential file is always the latest
// credential issued by the cloud, never an older revoked credential.
func TestOverlappingEnrolsPersistLatestCloudCredential(t *testing.T) {
	for _, firstIsRePair := range []bool{false, true} {
		name := "enable_vs_enable"
		if firstIsRePair {
			name = "repair_autoenrol_vs_enable"
		}
		t.Run(name, func(t *testing.T) {
			cloud := newCombinedHostedCloud(t)
			withCode(t)
			dir := t.TempDir()
			in := newInstall(t, bekConf(t, dir))
			start(t, in).stop(t)
			cfgDir := filepath.Dir(in.conf)
			if code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code != ExitOK {
				t.Fatalf("initial pair failed (%d): %s", code, errOut)
			}
			oldRoot := adminAsRoot
			adminAsRoot = func() bool { return true }
			t.Cleanup(func() { adminAsRoot = oldRoot })

			cfg, err := config.Load(in.conf)
			if err != nil {
				t.Fatal(err)
			}
			entry, err := replication.SelectHostedDestination(destinationsPath(cfg, in.conf), "")
			if err != nil {
				t.Fatal(err)
			}
			if firstIsRePair {
				if code, _, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
					t.Fatalf("pre-enable failed (%d): %s", code, errOut)
				}
			}

			issued := make(chan struct{})
			release := make(chan struct{})
			releaseFirst := sync.OnceFunc(func() { close(release) })
			var workers sync.WaitGroup
			defer workers.Wait()
			defer releaseFirst()
			firstCall := int(cloud.enrolCalls.Load()) + 1
			cloud.mu.Lock()
			cloud.onEnrolAfter = func(callNum int) {
				if callNum == firstCall {
					close(issued)
					<-release
				}
			}
			cloud.mu.Unlock()

			var firstErr, secondErr string
			workers.Go(func() {
				if firstIsRePair {
					// Pair's own lock has been released by the time its callback runs.
					var stderr bytes.Buffer
					autoEnrolReplicaAfterPair(cfg, in.conf, entry, entry.InstallationID, os.Getgid(), io.Discard, &stderr)
					firstErr = stderr.String()
					return
				}
				if code, _, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
					firstErr = fmt.Sprintf("exit %d: %s", code, errOut)
				}
			})
			select {
			case <-issued:
			case <-time.After(5 * time.Second):
				t.Fatal("first enrol did not reach the cloud")
			}

			fd, err := unix.Open(filepath.Join(cfgDir, backup.PairingLockFile), unix.O_RDWR|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			lockErr := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
			_ = unix.Close(fd)
			lockHeld := errors.Is(lockErr, unix.EWOULDBLOCK)
			if lockErr != nil && !lockHeld {
				t.Fatal(lockErr)
			}

			secondDone := make(chan struct{})
			workers.Go(func() {
				defer close(secondDone)
				if code, _, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
					secondErr = fmt.Sprintf("exit %d: %s", code, errOut)
				}
			})
			if !lockHeld {
				// Without the lock, force the newer credential to reach disk first.
				<-secondDone
			}
			releaseFirst()
			workers.Wait()

			if firstErr != "" || secondErr != "" {
				t.Fatalf("concurrent enrols failed: first %q, second %q", firstErr, secondErr)
			}
			got, prob, err := replication.ReadCredentialFile(filepath.Join(cfgDir, replication.CredentialFileName), in.data, os.Getgid())
			if err != nil || prob != "" {
				t.Fatalf("cannot read installed credential: %q, %v", prob, err)
			}
			if got.ReplicationCredential != cloud.fc.CurrentCred() {
				t.Fatal("installed credential was superseded by the cloud")
			}
			if !lockHeld {
				t.Fatal("first enrol did not hold the pairing lock")
			}
		})
	}
}

// TestReplicationHumanStatusPrintsDegradedAndAdvisory checks that human text
// status prints degraded=... and Advisory: ... when the service is degraded.
func TestReplicationHumanStatusPrintsDegradedAndAdvisory(t *testing.T) {
	cloud := newCombinedHostedCloud(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)
	cfgDir := filepath.Dir(in.conf)

	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair = (%d, %q, %q)", code, out, errOut)
	}
	oldRoot := adminAsRoot
	t.Cleanup(func() { adminAsRoot = oldRoot })
	adminAsRoot = func() bool { return true }
	if code, out, errOut := runAdmin(t, "replication", "enable", "--config", in.conf); code != ExitOK {
		t.Fatalf("enable = (%d, %q, %q)", code, out, errOut)
	}
	adminAsRoot = oldRoot

	// Re-pair with enrol temporarily unavailable, leaving generation 1 on disk.
	cloud.mu.Lock()
	cloud.enrolFail503 = true
	cloud.mu.Unlock()
	withCode(t)
	if code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code != ExitOK || !strings.Contains(errOut, "replication re-enrolment failed") {
		t.Fatalf("re-pair = (%d, %q), want a successful pair with an enrol warning", code, errOut)
	}
	cloud.mu.Lock()
	cloud.enrolFail503 = false
	cloud.mu.Unlock()
	// Start daemon with stale gen 1 on disk -> degraded=["credential"], status text must show degraded=credential.
	start(t, in)
	code, textOut, errOut := runAdmin(t, "replication", "status", "--config", in.conf)
	if code != ExitOK || !strings.Contains(textOut, "degraded=credential") {
		t.Fatalf("human status text = (%d, %q, %q), want degraded=credential", code, textOut, errOut)
	}

	// Also verify Advisory: line is printed on human text status when in-memory fallback is active.
	tmpData := t.TempDir()
	tmpDB, err := storage.Open(t.Context(), storage.Options{Path: filepath.Join(tmpData, "varlatch.db")})
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = tmpDB.Close() })
	svc, err := replication.NewService(replication.ServiceOptions{
		ConfigDir: cfgDir, DataDir: tmpData, DestinationsFile: filepath.Join(cfgDir, defaultDestinationsFile),
		InstallationID: cloud.pairedInstID, ServiceGID: os.Getgid(),
		ControlClient: replicaControlClient, DB: tmpDB, Collector: replication.NewPageCollector(replication.CollectorOptions{}),
		Config: &replication.Config{FormatVersion: 1, Enabled: true, Capture: true, Destination: "hosted"},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, retried, rerr := svc.HandleCredentialRevoked(t.Context()); rerr != nil || !retried {
		t.Fatalf("HandleCredentialRevoked = (%v, %v)", retried, rerr)
	}
	var outBuf, errBuf strings.Builder
	if c := runReplicationOp(&hostEnv{replication: svc}, []string{"status"}, &outBuf, &errBuf); c != ExitOK {
		t.Fatalf("runReplicationOp(status) = %d (%q)", c, errBuf.String())
	}
	if got := outBuf.String(); !strings.Contains(got, "degraded=credential") || !strings.Contains(got, "Advisory: ") {
		t.Fatalf("human status with in-memory fallback = %q, want degraded=credential and Advisory:", got)
	}
}
