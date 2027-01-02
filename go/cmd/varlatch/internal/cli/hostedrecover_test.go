// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// Recovery on a bare machine (hostedrecover.go): the listing and a
// download with a Download Token, against a v1 service and its storage,
// with no installation; the bare machine's address check; an Archive Read
// Key refused before any call when it is not for the pinned store.

const recoverID = "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"

type bareService struct {
	ctl, st *httptest.Server
	token   string
	body    []byte
	calls   atomic.Int32
}

func newBareService(t *testing.T) *bareService {
	b := &bareService{token: "vlbt_" + strings.Repeat("b", 43), body: []byte(strings.Repeat("sealed-", 4000))}
	b.st = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.calls.Add(1)
		if r.URL.Query().Get("versionId") != "v1" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("x-amz-version-id", "v1")
		w.Write(b.body)
	}))
	t.Cleanup(b.st.Close)
	sum := sha256.Sum256(b.body)
	digest := hex.EncodeToString(sum[:])
	b.ctl = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+b.token {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":{"code":"INVALID_CREDENTIAL","message":"m","requestId":"r"}}`)
			return
		}
		now := time.Now()
		if r.URL.Path == "/v1/archives" {
			fmt.Fprintf(w, `{"archives":[{"archiveId":%q,"confirmed":{"versionId":"v1","size":%d,"sha256":%q,"deliveredAt":%q,"retainUntil":%q},"reported":{"createdAt":%q,"release":"0.54.0\u001b[2J"}}],"nextCursor":null}`,
				recoverID, len(b.body), digest, hosted.FormatTimestamp(now.Add(-time.Hour)), hosted.FormatTimestamp(now.Add(90*24*time.Hour)), hosted.FormatTimestamp(now.Add(-2*time.Hour)))
			return
		}
		fmt.Fprintf(w, `{"url":%q,"expiresAt":%q,"versionId":"v1","size":%d,"sha256":%q}`, b.st.URL+"/get?versionId=v1&sig=s", hosted.FormatTimestamp(now.Add(time.Minute)), len(b.body), digest)
	}))
	t.Cleanup(b.ctl.Close)
	pool := b.ctl.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(b.st.Certificate())
	oldControl, oldTune := newHostedControl, recoverTune
	newHostedControl = func(endpoint string) (*hosted.Control, error) {
		return hosted.NewControl(endpoint, hosted.Options{RootCAs: pool})
	}
	recoverTune = func(r *hosted.Retrieval) { r.Storage.RootCAs = pool }
	t.Cleanup(func() { newHostedControl, recoverTune = oldControl, oldTune })
	return b
}

func TestBareMachineListAndDownload(t *testing.T) {
	b := newBareService(t)
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte(b.token+"\n"), 0o600)
	code, out, errText := runAdminWith(t, MapEnv{}, "backup", "list", "--download-token-file", tok, "--endpoint", b.ctl.URL, "--json")
	var doc struct {
		Archives []listedArchive `json:"archives"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Archives) != 1 || doc.Archives[0].ArchiveID != recoverID || strings.Contains(out, "\u001b") {
		t.Fatalf("%d %q %q", code, out, errText)
	}
	code, out, _ = runAdminWith(t, MapEnv{}, "backup", "list", "--download-token-file", tok, "--endpoint", b.ctl.URL)
	if code != 0 || !strings.Contains(out, recoverID) || strings.Contains(out, b.token) {
		t.Fatalf("%d %q", code, out)
	}
	// The storage is on 127.0.0.1: a bare machine refuses it unless
	// --storage-allow opens it.
	file := filepath.Join(dir, "a.vltbak")
	code, _, errText = runAdminWith(t, MapEnv{}, "backup", "download", "--archive", recoverID, "--out", file, "--download-token-file", tok, "--endpoint", b.ctl.URL)
	if code != ExitFailure || !strings.Contains(errText, "address not allowed") {
		t.Fatalf("%d %q", code, errText)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("a file was left")
	}
	code, out, errText = runAdminWith(t, MapEnv{}, "backup", "download", "--archive", recoverID, "--out", file, "--download-token-file", tok, "--endpoint", b.ctl.URL, "--storage-allow", "127.0.0.0/8,::1/128")
	got, _ := os.ReadFile(file)
	if code != 0 || string(got) != string(b.body) || !strings.Contains(out, "varlatch setup --restore "+file) || strings.Contains(out+errText, b.token) {
		t.Fatalf("%d %q %q", code, out, errText)
	}
	// Never over an existing file.
	code, _, errText = runAdminWith(t, MapEnv{}, "backup", "download", "--archive", recoverID, "--out", file, "--download-token-file", tok, "--endpoint", b.ctl.URL, "--storage-allow", "127.0.0.0/8")
	if code != ExitFailure || !strings.Contains(errText, "exists") {
		t.Fatalf("%d %q", code, errText)
	}
	// A refused token.
	os.WriteFile(tok, []byte("vlbt_"+strings.Repeat("x", 43)), 0o600)
	code, _, errText = runAdminWith(t, MapEnv{}, "backup", "list", "--download-token-file", tok, "--endpoint", b.ctl.URL)
	if code != ExitFailure || !strings.Contains(errText, "get a new Download Token in the portal") {
		t.Fatalf("%d %q", code, errText)
	}
}

func TestBareMachineReadKeyRefusals(t *testing.T) {
	b := newBareService(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "key.json")
	raw, _ := json.Marshal(map[string]any{"kind": hosted.ReadKeyKind, "version": 1, "installationId": "inst_bare", "slot": "hbi_bare", "endpoint": b.st.URL,
		"region": "r1", "bucket": "archives", "prefix": "hbi_bare/", "accessKeyId": "testkeyid" + strings.Repeat("k", 6), "secretAccessKey": strings.Repeat("s", 40)})
	os.WriteFile(key, raw, 0o600)
	// Another service's archive store is not known: it must be given.
	code, _, errText := runAdminWith(t, MapEnv{}, "backup", "list", "--read-key-file", key, "--endpoint", b.ctl.URL)
	if code != ExitUsage || !strings.Contains(errText, "--archive-store") {
		t.Fatalf("%d %q", code, errText)
	}
	// The default service's is built in, and this key is not for it.
	code, _, errText = runAdminWith(t, MapEnv{}, "backup", "list", "--read-key-file", key)
	if code != ExitFailure || !strings.Contains(errText, "another installation or another archive store") || b.calls.Load() != 0 {
		t.Fatalf("%d %q (%d calls)", code, errText, b.calls.Load())
	}
	code, _, errText = runAdminWith(t, MapEnv{}, "backup", "list", "--read-key-file", key, "--archive-store", "https://s3.example.net,r1,archives")
	if code != ExitFailure || !strings.Contains(errText, "another installation or another archive store") || b.calls.Load() != 0 {
		t.Fatalf("%d %q (%d calls)", code, errText, b.calls.Load())
	}
	for _, args := range [][]string{
		{"backup", "list"},
		{"backup", "list", "--download-token-file", key, "--read-key-file", key},
		{"backup", "download", "--download-token-file", key},
		{"backup", "list", "--download-token-file", key, "--archive-store", "https://s3.example.net,r1,archives"},
		{"backup", "list", "--download-token-file", key, "--storage-allow", "10.0.0.1"},
	} {
		if code, _, _ := runAdminWith(t, MapEnv{}, args...); code != ExitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
}

// The host forms with a read credential are varlatchd's: passed through
// as they are (varlatchd, as root, reads the file).
func TestRemoteCheckFormsFrontVarlatchd(t *testing.T) {
	dir := fakeVarlatchd(t)
	for _, args := range [][]string{
		{"backup", "run", "--json", "--verify-remote", "--download-token-file", "/t"},
		{"backup", "verify-remote", "--archive", recoverID, "--destination", "hosted", "--read-key-file", "/k", "--json"},
	} {
		answer(t, dir, `{"ok":true}`, "", 0)
		if code, _, errText := runAdmin(t, dir, args...); code != 0 || !slices.Equal(called(t, dir), append([]string{"admin"}, args...)) {
			t.Errorf("%v: %d %q %q", args, code, errText, called(t, dir))
		}
	}
}

// "-" reads the read credential from standard input on a bare machine: piped
// in once, bounded as a file is; never a file named "-".
func TestBareMachineCredentialFromStandardInput(t *testing.T) {
	b := newBareService(t)
	admin := func(stdin string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := Main(append([]string{"admin"}, args...), MapEnv{"HOME": t.TempDir(), "VARLATCH_CONFIG_DIR": t.TempDir()},
			IO{Stdin: strings.NewReader(stdin), Stdout: &stdout, Stderr: &stderr})
		return code, stdout.String(), stderr.String()
	}
	code, out, errText := admin(b.token+"\n", "backup", "list", "--download-token-file", "-", "--endpoint", b.ctl.URL)
	if code != 0 || !strings.Contains(out, recoverID) || strings.Contains(out+errText, b.token) {
		t.Fatalf("list: %d %q %q", code, out, errText)
	}
	file := filepath.Join(t.TempDir(), "a.vltbak")
	code, out, errText = admin(b.token, "backup", "download", "--archive", recoverID, "--out", file, "--download-token-file", "-", "--endpoint", b.ctl.URL, "--storage-allow", "127.0.0.0/8,::1/128")
	if got, _ := os.ReadFile(file); code != 0 || string(got) != string(b.body) {
		t.Fatalf("download: %d %q %q", code, out, errText)
	}
	// Bounded as a file is.
	code, _, errText = admin(strings.Repeat("x", hosted.MaxReadCredentialBytes+1), "backup", "list", "--download-token-file", "-", "--endpoint", b.ctl.URL)
	if code != ExitFailure || !strings.Contains(errText, "cannot read standard input") || !strings.Contains(errText, "larger") {
		t.Fatalf("too large: %d %q", code, errText)
	}
	// Nothing piped in: an empty credential, refused as one.
	calls := b.calls.Load()
	if code, _, _ = admin("", "backup", "list", "--download-token-file", "-", "--endpoint", b.ctl.URL); code == 0 || b.calls.Load() != calls {
		t.Fatalf("empty standard input: %d (%d calls)", code, b.calls.Load()-calls)
	}
}
