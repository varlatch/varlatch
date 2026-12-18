// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/config"
)

// redeemer is a redemption endpoint that pairs every code once.
type redeemer struct {
	mu         sync.Mutex
	generation int64
	srv        *httptest.Server
}

func newRedeemer(t *testing.T) *redeemer {
	r := &redeemer{}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		var body hosted.RedeemRequest
		if req.URL.Path != "/v1/pairings/redeem" || json.NewDecoder(req.Body).Decode(&body) != nil || !strings.HasPrefix(body.InstallationID, "inst_") {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":{"code":"VALIDATION_FAILED","message":"x","requestId":"r"}}`)
			return
		}
		r.generation++
		fmt.Fprintf(w, `{"deliveryCredential":"vlbd_%043d","installationRef":"hbi_daemontest","attempt":%d,"generation":%d,"repaired":false,"portalUrl":"%s/portal"}`,
			r.generation, body.Attempt, r.generation, r.srv.URL)
	}))
	t.Cleanup(r.srv.Close)
	pool := r.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	old := hostedControl
	hostedControl = func(endpoint string) (*hosted.Control, error) {
		return hosted.NewControl(endpoint, hosted.Options{RootCAs: pool})
	}
	t.Cleanup(func() { hostedControl = old })
	return r
}

func withCode(t *testing.T) {
	old := adminStdin
	adminStdin = func() io.Reader { return strings.NewReader("vlbp_" + strings.Repeat("p", 26) + "\n") }
	t.Cleanup(func() { adminStdin = old })
}

func bekConf(t *testing.T, dir string) string {
	bek := filepath.Join(dir, "bek")
	if err := os.WriteFile(bek, []byte(hex.EncodeToString(envelope.GenerateKey())), 0o600); err != nil {
		t.Fatal(err)
	}
	return "backup_key_file = " + bek + "\nbackup_interval = off\n"
}

type runResult struct {
	UploadError string `json:"uploadError"`
}

func backupRun(t *testing.T, conf string) runResult {
	t.Helper()
	var out, errOut string
	// varlatchd looks for unfinished deliveries as it starts, which holds the
	// backup lock for a moment.
	pollUntil(t, 30*time.Second, "no other backup running", func() bool {
		_, out, errOut = runAdmin(t, "backup", "run", "--json", "--config", conf)
		return !strings.Contains(errOut, "Another backup is running")
	})
	var r runResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("backup run: %q %q", out, errOut)
	}
	return r
}

// The hosted-only layout, paired and unpaired while varlatchd runs: pair
// names the entry in varlatchd.conf and the running daemon takes the new
// selection at once (its next run is a delivery to the hosted entry);
// unpair removes the selection, the entry and the credential, and the
// running daemon goes back to local archives only.
func TestPairAndUnpairHostedOnlyWhileRunning(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in)
	if r := backupRun(t, in.conf); r.UploadError != "" {
		t.Fatalf("before pairing: %+v", r)
	}
	code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "is the backup destination (backup_destination)") || !strings.Contains(out, "Portal: "+svc.srv.URL+"/portal") {
		t.Fatalf("pair: %d %q %q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "vlbd_") {
		t.Fatal("the credential was printed")
	}
	conf, _ := os.ReadFile(in.conf)
	file := filepath.Join(in.dir, "backup-destinations.json")
	if !strings.Contains(string(conf), "backup_destinations_file = "+file+"\n") || !strings.Contains(string(conf), "backup_destination = hosted\n") {
		t.Fatalf("varlatchd.conf:\n%s", conf)
	}
	sel, err := backup.ReadSelection(file, "hosted", "")
	if err != nil || sel.Hosted == nil || sel.Hosted.InstallationRef != "hbi_daemontest" {
		t.Fatalf("selection %+v %v", sel, err)
	}
	cred := sel.Hosted.CredentialPath(file)
	if info, err := os.Stat(cred); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("credential file: %v %v", info, err)
	}
	// The running daemon took the selection: its run now delivers to the
	// hosted destination (this test's service answers pairing only, so the
	// delivery stays queued).
	if r := backupRun(t, in.conf); !strings.Contains(r.UploadError, "the hosted destination hosted has not confirmed the delivery") {
		t.Fatalf("after pairing: %+v", r)
	}

	code, out, errOut = runAdmin(t, "backup", "unpair", "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "Unpaired the hosted destination hosted") || !strings.Contains(out, "revoke it in the portal") {
		t.Fatalf("unpair: %d %q %q", code, out, errOut)
	}
	conf, _ = os.ReadFile(in.conf)
	if strings.Contains(string(conf), "backup_destination") {
		t.Fatalf("varlatchd.conf still selects:\n%s", conf)
	}
	if _, err := os.Stat(cred); !os.IsNotExist(err) {
		t.Fatal("the credential file is left")
	}
	if _, err := os.Stat(filepath.Join(in.dir, backup.DetachFile)); !os.IsNotExist(err) {
		t.Fatal("the detach record is left")
	}
	if r := backupRun(t, in.conf); r.UploadError != "" {
		t.Fatalf("after unpairing: %+v", r)
	}
}

// Beside a bucket: varlatchd.conf is not touched, the bucket entry's bytes
// stay, and the hosted entry is additional.
func TestPairBesideABucket(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "destinations.json")
	bucket := `{"region":"region-1","bucket":"example-backups","writeCredentialsFile":"bucket1-write.json"}`
	os.WriteFile(file, []byte(`{"bucket1":`+bucket+`}`), 0o640)
	in := newInstall(t, bekConf(t, dir)+"backup_destinations_file = "+file+"\nbackup_destination = bucket1\n")
	// The installation exists; no varlatchd runs (the Installation ID is
	// read from the database, read only).
	start(t, in).stop(t)
	before, _ := os.ReadFile(in.conf)
	code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--name", "cloud", "--config", in.conf)
	if code != ExitOK || !strings.Contains(out, "as well as to the bucket") {
		t.Fatalf("pair (offline): %d %q %q", code, out, errOut)
	}
	after, _ := os.ReadFile(in.conf)
	if string(after) != string(before) {
		t.Fatal("varlatchd.conf changed")
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), `"bucket1": `+bucket) || !strings.Contains(string(raw), `"cloud": {"kind":"hosted","additional":true`) {
		t.Fatalf("destinations:\n%s", raw)
	}
	// A second hosted destination beside the bucket is refused.
	if code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--name", "other", "--config", in.conf); code != ExitFailure || !strings.Contains(errOut, "already paired beside the bucket") {
		t.Fatalf("a second additional entry: %d %q", code, errOut)
	}
	// test-bucket still tests the bucket, not the hosted entry.
	if _, err := backup.ReadDestination(file, "bucket1"); err != nil {
		t.Fatal(err)
	}
}

// A reload applies the selection only, and names the other settings that
// changed in varlatchd.conf.
func TestPairReloadNamesOtherSettings(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in)
	conf, _ := os.ReadFile(in.conf)
	os.WriteFile(in.conf, append(conf, []byte("backup_keep = 3\n")...), 0o644)
	code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf)
	if code != ExitOK || !strings.Contains(errOut, "restart varlatchd to apply: backup_keep") {
		t.Fatalf("pair: %d %q", code, errOut)
	}
}

// Pairing with the default service pins its archive store; pairing with
// another one pins none unless it is given.
func TestPairPinsTheDefaultArchiveStore(t *testing.T) {
	for _, c := range []struct {
		name string
		args func(svc *redeemer) []string
		want *backup.ArchiveStore
	}{
		{"default", func(*redeemer) []string { return nil }, backup.DefaultArchiveStore(backup.DefaultHostedEndpoint)},
		{"given", func(*redeemer) []string { return []string{"--archive-store", "https://s3.example.com,r1,archives"} },
			&backup.ArchiveStore{Endpoint: "https://s3.example.com", Region: "r1", Bucket: "archives"}},
		{"another service", func(svc *redeemer) []string { return []string{"--endpoint", svc.srv.URL} }, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			svc := newRedeemer(t)
			withCode(t)
			// The default endpoint's calls go to the test's service too.
			toService := hostedControl
			hostedControl = func(string) (*hosted.Control, error) { return toService(svc.srv.URL) }
			in := newInstall(t, bekConf(t, t.TempDir()))
			start(t, in).stop(t)
			code, out, errOut := runAdmin(t, append([]string{"backup", "pair", "--config", in.conf}, c.args(svc)...)...)
			if code != ExitOK || strings.Contains(out, "No archive store is pinned") != (c.want == nil) {
				t.Fatalf("pair: %d %q %q", code, out, errOut)
			}
			sel, err := backup.ReadSelection(filepath.Join(in.dir, "backup-destinations.json"), "hosted", "")
			if err != nil || sel.Hosted == nil {
				t.Fatalf("selection %+v %v", sel, err)
			}
			if got := sel.Hosted.ArchiveStore; (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
				t.Fatalf("archive store %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestPairUsage(t *testing.T) {
	in := newInstall(t, "")
	for _, args := range [][]string{
		{"backup", "pair", "--endpoint", "http://backup.example.com"},
		{"backup", "pair", "--name", "Bad_Name"},
		{"backup", "pair", "--archive-store", "https://s3.example.com,region"},
		{"backup", "pair", "--name"},
		{"backup", "pair", "--name", "a", "--name", "b"},
		{"backup", "unpair", "--endpoint", "https://backup.example.com"},
		{"backup", "_hosted", "detach", "--identity", "short"},
	} {
		if code, _, errOut := runAdmin(t, append(args, "--config", in.conf)...); code != 64 {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

// The live run path honours an unpair's detach record: an unpair stopped
// right after writing it leaves the entry selected in varlatchd.conf, and a
// run makes no hosted delivery attempt.
func TestRunHonoursTheDetachRecord(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in)
	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair: %d %q %q", code, out, errOut)
	}
	if r := backupRun(t, in.conf); !strings.Contains(r.UploadError, "has not confirmed the delivery") {
		t.Fatalf("before the detach record: %+v", r)
	}
	file := filepath.Join(in.dir, "backup-destinations.json")
	sel, err := backup.ReadSelection(file, "hosted", "")
	if err != nil || sel.Hosted == nil {
		t.Fatal(sel, err)
	}
	rec := fmt.Sprintf(`{"name":"hosted","endpoint":%q,"installationRef":%q,"deliveryCredentialFile":%q,"destinationsFile":%q,"hostedOnly":true,"config":%q}`,
		sel.Hosted.Origin(), sel.Hosted.InstallationRef, sel.Hosted.CredentialPath(file), file, in.conf)
	if err := os.WriteFile(filepath.Join(in.dir, backup.DetachFile), []byte(rec), 0o640); err != nil {
		t.Fatal(err)
	}
	if r := backupRun(t, in.conf); !strings.Contains(r.UploadError, "being unpaired; nothing was delivered") {
		t.Fatalf("with the detach record: %+v", r)
	}
	// pair refuses while it is there; unpair finishes it.
	if code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf); code != ExitFailure || !strings.Contains(errOut, "unpair is unfinished") {
		t.Fatalf("pair during the unpair: %d %q", code, errOut)
	}
	if code, out, errOut := runAdmin(t, "backup", "unpair", "--config", in.conf); code != ExitOK {
		t.Fatalf("unpair: %d %q %q", code, out, errOut)
	}
	if r := backupRun(t, in.conf); r.UploadError != "" {
		t.Fatalf("after the unpair: %+v", r)
	}
}

// A FIFO put where the detach record goes never stalls a run (which holds
// the backup run lock): it is refused at once, and the run says why.
func TestRunWithAFIFODetachRecord(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in)
	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair: %d %q %q", code, out, errOut)
	}
	if err := syscall.Mkfifo(filepath.Join(in.dir, backup.DetachFile), 0o600); err != nil {
		t.Skip(err)
	}
	got := make(chan runResult, 1)
	go func() { got <- backupRun(t, in.conf) }()
	select {
	case r := <-got:
		if !strings.Contains(r.UploadError, "cannot be read safely") {
			t.Fatalf("with a FIFO detach record: %+v", r)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the run blocked on a FIFO detach record")
	}
}

// An edit of the destinations file reads and rewrites it through one trusted
// directory: a directory swapped in at the same path between the read and the
// write is not written.
func TestDestinationsEditStaysInTheCheckedDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "etc")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, defaultDestinationsFile)
	e := backup.HostedDestination{Name: "hosted", Endpoint: "https://backup.example.com", InstallationID: "inst_testinstallation",
		InstallationRef: "hbi_slotone", DeliveryCredentialFile: "hosted-hosted.g1.0a0b0c0d.json"}
	f, _ := backup.ParseDestinations([]byte("{}"))
	f.Set(e)
	if err := os.WriteFile(file, f.Marshal(), 0o640); err != nil {
		t.Fatal(err)
	}
	newer := []byte(`{"other":{"region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`)
	defer func(was func()) { destinationsRead = was }(destinationsRead)
	destinationsRead = func() {
		os.Rename(dir, filepath.Join(base, "old"))
		os.Mkdir(dir, 0o700)
		os.WriteFile(file, newer, 0o640)
	}
	h := &hostedHost{cfg: &config.Config{}, file: file, gid: -1}
	rec := backup.DetachRecord{Name: "hosted", Endpoint: e.Origin(), InstallationRef: e.InstallationRef, DestinationsFile: file}
	if err := (unpairHost{h}).Remove(rec); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != string(newer) {
		t.Fatalf("the destinations file swapped in was overwritten: %s", b)
	}
	old, err := backup.ReadDestinations(filepath.Join(base, "old", defaultDestinationsFile))
	if err != nil || old.Has("hosted") {
		t.Fatalf("the file read was not the one rewritten: %v", err)
	}
}
