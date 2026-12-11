// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
)

// Remote checks of a hosted copy through varlatchd (hostedremote.go): the
// command forms, the read credential handed over beside the arguments
// (never one), refused before an archive is made when it cannot be used,
// and run --verify-remote end to end against a small v1 service.

func TestRemoteArgs(t *testing.T) {
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	for _, c := range []struct {
		args   []string
		public bool
		ok     bool
	}{
		{[]string{"run", "--json", "--verify-remote", "--download-token-file", "/f"}, true, true},
		{[]string{"run", "--json", "--verify-remote", "--read-key-file", "/f"}, true, true},
		{[]string{"run", "--verify-remote", "--read-key-file", "/f"}, true, false},
		{[]string{"run", "--json", "--read-key-file", "/f"}, true, false},
		{[]string{"run", "--json", "--verify-remote", "--download-token-file", "/f", "--read-key-file", "/g"}, true, false},
		{[]string{"run", "--json", "--verify-remote", "--read-credential", "token"}, true, false},
		{[]string{"run", "--json", "--verify-remote", "--read-credential", "token"}, false, true},
		{[]string{"run", "--json", "--verify-remote", "--read-credential", "other"}, false, false},
		{[]string{"run", "--json", "--verify-remote", "--download-token-file", "/f"}, false, false},
		{[]string{"verify-remote", "--archive", id, "--download-token-file", "/f"}, true, true},
		{[]string{"verify-remote", "--archive", id, "--destination", "hosted", "--read-key-file", "/f", "--json"}, true, true},
		{[]string{"verify-remote", "--archive", "not-an-id", "--download-token-file", "/f"}, true, false},
		{[]string{"verify-remote", "--download-token-file", "/f"}, true, false},
		{[]string{"verify-remote", "--archive", id}, true, false},
		{[]string{"verify-remote", "--archive", id, "--verify-remote", "--download-token-file", "/f"}, true, false},
		{[]string{"verify-remote", "--archive", id, "--destination", "../x", "--download-token-file", "/f"}, true, false},
		{[]string{"verify-remote", "--archive", id, "--read-credential", "key"}, false, true},
	} {
		if _, ok := parseRemoteArgs(c.args, c.public); ok != c.ok {
			t.Errorf("%v (public %t): %t", c.args, c.public, ok)
		}
	}
}

// tokenFile writes a Download Token's file, made at run time.
func tokenFile(t *testing.T, dir string) (string, string) {
	t.Helper()
	tok := "vlbt_" + strings.Repeat("q", 43)
	path := filepath.Join(dir, "token")
	os.WriteFile(path, []byte(tok+"\n"), 0o600)
	return path, tok
}

func TestReadCredentialRefusedBeforeAnArchive(t *testing.T) {
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("vlbd_"+strings.Repeat("x", 43)), 0o600)
	code, _, errOut := runAdmin(t, "backup", "run", "--json", "--verify-remote", "--download-token-file", bad, "--config", in.conf)
	if code != ExitConfig || !strings.Contains(errOut, "does not hold a Download Token") || strings.Contains(errOut, "vlbd_") {
		t.Fatalf("%d %q", code, errOut)
	}
	tok, secret := tokenFile(t, dir)
	code, _, errOut = runAdmin(t, "backup", "run", "--json", "--verify-remote", "--download-token-file", tok, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "no hosted backup destination is selected") || strings.Contains(errOut, secret) {
		t.Fatalf("%d %q", code, errOut)
	}
	if names, _ := os.ReadDir(filepath.Join(in.data, backups.Dir)); len(names) != 0 {
		t.Fatalf("an archive was made: %v", names)
	}
}

// Through the running daemon: the credential crosses the socket beside
// the arguments (the daemon parses it, so its refusal is the one after the
// credential), never in the daemon's log; the socket's form without it is
// refused.
func TestReadCredentialCrossesTheSocket(t *testing.T) {
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	r := start(t, in)
	tok, secret := tokenFile(t, dir)
	id := "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	code, _, errOut := runAdmin(t, "backup", "verify-remote", "--archive", id, "--download-token-file", tok, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "no hosted backup destination is selected") {
		t.Fatalf("%d %q", code, errOut)
	}
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := route(cfg, filepath.Dir(in.conf), []string{"backup", "verify-remote", "--archive", id, "--read-credential", "token"}, &out, &errb); code != ExitFailure ||
		!strings.Contains(errb.String(), "no read credential came with the command") {
		t.Fatalf("%d %q", code, errb.String())
	}
	// The host command's form sent over the socket as it is: refused, no
	// archive made.
	errb.Reset()
	if code := route(cfg, filepath.Dir(in.conf), []string{"backup", "run", "--json", "--verify-remote", "--download-token-file", tok}, &out, &errb); code != ExitFailure ||
		!strings.Contains(errb.String(), "read by the host command") {
		t.Fatalf("%d %q", code, errb.String())
	}
	if names, _ := os.ReadDir(filepath.Join(in.data, backups.Dir)); len(names) != 0 {
		t.Fatalf("an archive was made: %v", names)
	}
	if strings.Contains(r.stderr.String(), secret) || strings.Contains(r.stderr.String(), "qqqqqqqq") {
		t.Fatal("the daemon logged the credential")
	}
	// Without a hosted credential, verify-remote is a bucket's check
	// (public main's read-key form): with no destination, refused, and
	// nothing made.
	code, _, errOut = runAdmin(t, "backup", "verify-remote", "--archive", id, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "No backup destination is configured") {
		t.Fatalf("no credential: %d %q", code, errOut)
	}
	if names, _ := os.ReadDir(filepath.Join(in.data, backups.Dir)); len(names) != 0 {
		t.Fatalf("an archive was made: %v", names)
	}
	// The socket takes a secret of a read credential's size at most: one
	// byte more is refused before the command runs.
	ask := func(secret []byte) controlResponse {
		t.Helper()
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(in.data, ControlSocket), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := json.NewEncoder(conn).Encode(controlRequest{Args: []string{"backup", "verify-remote", "--archive", id, "--read-credential", "token"}, Secret: secret}); err != nil {
			t.Fatal(err)
		}
		var resp controlResponse
		if err := json.NewDecoder(conn).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	big := bytes.Repeat([]byte("s"), hosted.MaxReadCredentialBytes+1)
	if resp := ask(big); resp.Status != 64 || !strings.Contains(string(resp.Stderr), "larger than a read credential") || strings.Contains(string(resp.Stderr), "no hosted backup destination") {
		t.Fatalf("an oversized secret: %d %q", resp.Status, resp.Stderr)
	}
	if resp := ask(big[:hosted.MaxReadCredentialBytes]); resp.Status != ExitFailure || strings.Contains(string(resp.Stderr), "larger than a read credential") {
		t.Fatalf("a secret at the limit: %d %q", resp.Status, resp.Stderr)
	}
}

// miniService is protocol v1's delivery and read routes, enough for one
// delivery and its retrieval: meta, announce, the presigned PUT and GET,
// complete (delivered at once), report and download.
type miniService struct {
	mu       sync.Mutex
	ctl, st  *httptest.Server
	cred     string
	token    string
	rows     map[string]*miniRow
	versions int
	gets     int
	// onGet, when set, runs before a presigned GET is answered.
	onGet func()
}

func (m *miniService) getCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gets
}

type miniRow struct {
	size    int64
	sha     string
	data    []byte
	version string
}

func newMiniService(t *testing.T) *miniService {
	m := &miniService{cred: "vlbd_" + strings.Repeat("m", 43), token: "vlbt_" + strings.Repeat("q", 43), rows: map[string]*miniRow{}}
	m.st = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		if r.Method == http.MethodGet {
			m.gets++
		}
		hook := m.onGet
		m.mu.Unlock()
		if r.Method == http.MethodGet && hook != nil {
			hook()
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/put/"), "/get/")
		row := m.rows[id]
		if row == nil || r.Header.Get("Authorization") != "" {
			w.WriteHeader(403)
			return
		}
		if r.Method == http.MethodPut {
			row.data, _ = io.ReadAll(r.Body)
			m.versions++
			row.version = fmt.Sprintf("v%d", m.versions)
			w.Header().Set("x-amz-version-id", row.version)
			return
		}
		if r.URL.Query().Get("versionId") != row.version {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("x-amz-version-id", row.version)
		w.Write(row.data)
	}))
	t.Cleanup(m.st.Close)
	m.ctl = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		refuse := func(code string, status int) {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"error":{"code":%q,"message":"x","requestId":"r"}}`, code)
		}
		now := time.Now()
		if r.URL.Path == "/v1/meta" {
			io.WriteString(w, `{"protocol":1,"minArchiveBytes":1024,"urlExpirySeconds":60,"retryWindowSeconds":604800,"uploadHeaders":["content-length","content-md5"]}`)
			return
		}
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		str := func(k string) string { s, _ := req[k].(string); return s }
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case strings.HasSuffix(r.URL.Path, "/download"):
			if bearer != m.token {
				refuse("INVALID_CREDENTIAL", 401)
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/archives/"), "/download")
			row := m.rows[id]
			if row == nil || row.version == "" {
				refuse("ARCHIVE_UNKNOWN", 404)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"url": m.st.URL + "/get/" + id + "?versionId=" + url.QueryEscape(row.version) + "&sig=s", "expiresAt": hosted.FormatTimestamp(now.Add(time.Minute)), "versionId": row.version, "size": row.size, "sha256": row.sha})
		case bearer != m.cred:
			refuse("INVALID_CREDENTIAL", 401)
		case r.URL.Path == "/v1/archives":
			id := str("archiveId")
			row := &miniRow{size: int64(req["size"].(float64)), sha: str("sha256")}
			m.rows[id] = row
			json.NewEncoder(w).Encode(map[string]any{"status": "upload", "url": m.st.URL + "/put/" + id + "?sig=s", "expiresAt": hosted.FormatTimestamp(now.Add(time.Minute)),
				"headers": map[string]string{"content-length": fmt.Sprint(row.size), "content-md5": str("contentMd5")}, "retryWindowEndsAt": hosted.FormatTimestamp(now.Add(7 * 24 * time.Hour))})
		case strings.HasSuffix(r.URL.Path, "/complete"):
			row := m.rows[str("archiveId")]
			if row == nil || row.version == "" {
				refuse("ARCHIVE_UNKNOWN", 404)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "delivered", "versionId": row.version, "retainUntil": hosted.FormatTimestamp(now.Add(90 * 24 * time.Hour)),
				"deliveredAt": hosted.FormatTimestamp(now.Add(-time.Second)), "size": row.size, "sha256": row.sha})
		case strings.HasSuffix(r.URL.Path, "/report"):
			w.WriteHeader(204)
		default:
			refuse("VALIDATION_FAILED", 400)
		}
	}))
	t.Cleanup(m.ctl.Close)
	return m
}

// hostedOnly writes a hosted-only destination for m beside the install.
func (m *miniService) hostedOnly(t *testing.T, in install, inst string) string {
	t.Helper()
	conf := filepath.Join(in.dir, "dest")
	os.Mkdir(conf, 0o700)
	e := backup.HostedDestination{Name: "hosted", Endpoint: m.ctl.URL, InstallationID: inst, InstallationRef: "hbi_daemonremote", DeliveryCredentialFile: "cred.json"}
	f, _ := backup.ParseDestinations([]byte("{}"))
	f.Set(e)
	os.WriteFile(filepath.Join(conf, "d.json"), f.Marshal(), 0o600)
	cred, _ := json.Marshal(hosted.CredentialFile{DeliveryCredential: m.cred, Endpoint: e.Origin(), InstallationRef: e.InstallationRef, Generation: 1, Pairing: "p"})
	os.WriteFile(filepath.Join(conf, "cred.json"), cred, 0o600)
	return filepath.Join(conf, "d.json")
}

// hostedOffline is an offline host environment whose backups go to m, a
// hosted-only destination, the installation made.
func hostedOffline(t *testing.T, m *miniService, extra string) (install, *hostEnv) {
	t.Helper()
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir)+extra)
	cfg, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	env, status := openOffline(cfg, "test", io.Discard)
	if env == nil {
		t.Fatalf("open: %d", status)
	}
	t.Cleanup(func() { env.store.Close() })
	var inst string
	env.store.Reader().QueryRowContext(context.Background(), "SELECT id FROM installation").Scan(&inst)
	if inst == "" {
		// The installation is made on first use: a first run makes it.
		env.backups = newBackups(env)
		var out, errb bytes.Buffer
		runHost(context.Background(), env, []string{"backup", "run", "--json"}, &out, &errb)
		env.store.Reader().QueryRowContext(context.Background(), "SELECT id FROM installation").Scan(&inst)
	}
	cfg.BackupDestinationsFile, cfg.BackupDestination = m.hostedOnly(t, in, inst), "hosted"
	env.configDir = filepath.Dir(cfg.BackupDestinationsFile)
	pool := m.ctl.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(m.st.Certificate())
	tune := env.tune
	env.tune = func(o *backups.Options) {
		if tune != nil {
			tune(o)
		}
		o.ConfigDir = env.configDir
		o.Hosted = backups.HostedOptions{Control: hosted.Options{RootCAs: pool}, Storage: hosted.StorageOptions{RootCAs: pool},
			CheckAddress: func(string, int, netip.Addr) error { return nil }}
	}
	env.backups = newBackups(env)
	return in, env
}

func TestRunVerifyRemoteHostedOffline(t *testing.T) {
	m := newMiniService(t)
	in, env := hostedOffline(t, m, "")
	host := func(secret []byte, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runHost(withSecret(context.Background(), secret), env, args, &out, &errb)
		return code, out.String(), errb.String()
	}
	// Hosted-only without a credential: refused before an archive is made.
	before, _ := os.ReadDir(filepath.Join(in.data, backups.Dir))
	if code, _, errOut := host(nil, "backup", "run", "--json", "--verify-remote"); code != ExitFailure || !strings.Contains(errOut, "--download-token-file") {
		t.Fatalf("%d %q", code, errOut)
	}
	if after, _ := os.ReadDir(filepath.Join(in.data, backups.Dir)); len(after) != len(before) {
		t.Fatal("an archive was made")
	}
	// verify-remote's bucket form (no hosted credential) is refused there
	// too: a hosted copy is never checked with a bucket key.
	if code, _, errOut := host(nil, "backup", "verify-remote", "--json"); code != ExitFailure || !strings.Contains(errOut, "--download-token-file") {
		t.Fatalf("bucket form: %d %q", code, errOut)
	}
	code, out, errOut := host([]byte(m.token), "backup", "run", "--json", "--verify-remote", "--read-credential", "token")
	var res struct {
		ArchiveID string `json:"archiveId"`
		Delivery  *struct {
			Destination        string               `json:"destination"`
			RemoteVerification *backup.Verification `json:"remoteVerification"`
		} `json:"delivery"`
		UploadError  string               `json:"uploadError"`
		HostedRemote *backups.HostedCheck `json:"hostedRemoteVerification"`
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil || res.HostedRemote == nil || !res.HostedRemote.Passed() || res.Delivery == nil ||
		res.Delivery.RemoteVerification == nil || !res.Delivery.RemoteVerification.Integrity || res.UploadError != "" {
		t.Fatalf("%d %s %q", code, out, errOut)
	}
	key := backup.IdentityKey(m.ctl.URL, "hbi_daemonremote")
	p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(in.data, backups.Dir), res.ArchiveID, key))
	if err != nil || p.Operation != nil || p.Remote == nil || p.Remote.VersionID != p.Confirmed.VersionID {
		t.Fatalf("%+v %v", p, err)
	}
	m.mu.Lock()
	data := m.rows[res.ArchiveID].data
	m.mu.Unlock()
	sum := sha256.Sum256(data)
	if p.Remote.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("the check is not of the bytes stored")
	}
	// verify-remote of that archive later.
	code, out, errOut = host([]byte(m.token), "backup", "verify-remote", "--archive", res.ArchiveID, "--read-credential", "token", "--json")
	var hc backups.HostedCheck
	if code != ExitOK || json.Unmarshal([]byte(out), &hc) != nil || !hc.Passed() || hc.VersionID != p.Confirmed.VersionID {
		t.Fatalf("%d %s %q", code, out, errOut)
	}
	// A refused token: get a new one.
	code, _, errOut = host([]byte("vlbt_"+strings.Repeat("w", 43)), "backup", "verify-remote", "--archive", res.ArchiveID, "--read-credential", "token")
	if code != ExitFailure || !strings.Contains(errOut, "get a new Download Token in the portal") {
		t.Fatalf("%d %q", code, errOut)
	}
	// The client hangs up during the download (clientGoneKey, as the control
	// socket sets it). The check stops, records nothing, and leaves the
	// backup lock: the next backup runs. In run --verify-remote only the
	// check stops: the archive is still made and delivered.
	hungUp := func(args ...string) (int, string) {
		t.Helper()
		gone, hangUp := context.WithCancel(context.Background())
		defer hangUp()
		m.mu.Lock()
		m.onGet = hangUp
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			m.onGet = nil
			m.mu.Unlock()
		}()
		ctx := context.WithValue(withSecret(context.Background(), []byte(m.token)), clientGoneKey{}, gone)
		var out, errb bytes.Buffer
		code := runHost(ctx, env, args, &out, &errb)
		return code, out.String() + errb.String()
	}
	p, err = hosted.ReadProgress(hosted.ProgressPath(filepath.Join(in.data, backups.Dir), res.ArchiveID, key))
	if err != nil || p.Remote == nil {
		t.Fatalf("%+v %v", p, err)
	}
	recorded := *p.Remote
	if code, out := hungUp("backup", "verify-remote", "--archive", res.ArchiveID, "--read-credential", "token"); code == ExitOK || !strings.Contains(out, "cancelled") {
		t.Fatalf("a hung-up verify-remote: %d %q", code, out)
	}
	if p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(in.data, backups.Dir), res.ArchiveID, key)); err != nil || p.Remote == nil || *p.Remote != recorded {
		t.Fatalf("a hung-up check changed the recorded one: %+v %v", p, err)
	}
	code, out = hungUp("backup", "run", "--json", "--verify-remote", "--read-credential", "token")
	if code == ExitOK {
		t.Fatalf("a hung-up run --verify-remote: %d %q", code, out)
	}
	var hung struct {
		ArchiveID string `json:"archiveId"`
	}
	if json.Unmarshal([]byte(out[:strings.LastIndex(out, "}")+1]), &hung) != nil || hung.ArchiveID == "" {
		t.Fatalf("a hung-up run --verify-remote made no archive: %d %q", code, out)
	}
	if p, err := hosted.ReadProgress(hosted.ProgressPath(filepath.Join(in.data, backups.Dir), hung.ArchiveID, key)); err != nil || p == nil || p.State != hosted.StateDelivered || p.Remote != nil {
		t.Fatalf("a hung-up run --verify-remote: %+v %v", p, err)
	}
	if code, out, errOut := host(nil, "backup", "run", "--json"); code != ExitOK {
		t.Fatalf("the backup after a hung-up check: %d %s %q", code, out, errOut)
	}
	for _, d := range []string{in.data, in.dir} {
		filepath.Walk(d, func(path string, info os.FileInfo, err error) error {
			if err == nil && info.Mode().IsRegular() {
				if b, _ := os.ReadFile(path); bytes.Contains(b, []byte(m.token)) {
					t.Errorf("%s holds the Download Token", path)
				}
			}
			return nil
		})
	}
}

// A hosted copy's check holds a maintenance admission slot like any admitted
// request while it downloads. While the GET is held, admission reports Busy()
// == 1 and maintenance begin succeeds with phase draining (closing admission
// without waiting on the in-flight check). Releasing the GET lets the first
// check finish and returns Busy() to 0; while the lease stays open, a second
// hosted check is refused with the closed-admission error before any
// download.
func TestAHostedCheckHoldsAnAdmissionSlot(t *testing.T) {
	m := newMiniService(t)
	in, env := hostedOffline(t, m, "sync = off\n")
	host := func(ctx context.Context, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runHost(withSecret(ctx, []byte(m.token)), env, args, &out, &errb)
		return code, out.String(), errb.String()
	}
	code, out, errOut := host(context.Background(), "backup", "run", "--json")
	var res struct {
		ArchiveID   string `json:"archiveId"`
		UploadError string `json:"uploadError"`
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil || res.UploadError != "" {
		t.Fatalf("a delivered run: %d %s %q", code, out, errOut)
	}

	inGet, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	m.mu.Lock()
	m.onGet = func() { once.Do(func() { close(inGet) }); <-release }
	m.mu.Unlock()
	checked := make(chan string, 1)
	go func() {
		code, out, errOut := host(context.Background(), "backup", "verify-remote", "--archive", res.ArchiveID, "--read-credential", "token", "--json")
		checked <- fmt.Sprintf("%d %s %s", code, out, errOut)
	}()
	select {
	case <-inGet:
	case r := <-checked:
		t.Fatalf("the check ended before its GET: %s", r)
	case <-time.After(10 * time.Second):
		t.Fatal("the check never reached its GET")
	}
	// While the GET is held, the check holds an admission slot.
	if got := env.admission.Busy(); got != 1 {
		t.Fatalf("admission busy while the check downloads = %d, want 1", got)
	}
	// maintenance begin closes admission immediately (phase draining) while
	// the in-flight check still holds its slot.
	code, out, errOut = host(context.Background(), "maintenance", "begin", "--ttl", "1m")
	var gate backup.Gate
	if code != ExitOK || json.Unmarshal([]byte(out), &gate) != nil || gate.ID == "" || gate.Phase != "draining" {
		t.Fatalf("maintenance begin: %d %s %q", code, out, errOut)
	}
	if g, _ := backup.ReadGate(in.data); g == nil || g.Phase != "draining" {
		t.Fatalf("the gate while the check downloads: %+v", g)
	}
	if got := env.admission.Busy(); got != 1 {
		t.Fatalf("admission busy after maintenance begin = %d, want 1", got)
	}
	// Release the GET: the admitted check finishes and releases its slot.
	releaseOnce.Do(func() { close(release) })
	if r := <-checked; !strings.HasPrefix(r, "0 ") {
		t.Fatalf("the admitted check: %s", r)
	}
	if got := env.admission.Busy(); got != 0 {
		t.Fatalf("admission busy after the check ended = %d, want 0", got)
	}
	if got := m.getCount(); got != 1 {
		t.Fatalf("fake server GET count after first check = %d, want 1", got)
	}
	// Admission is still closed under the maintenance lease: a second
	// hosted check is refused before any download.
	code, out, errOut = host(context.Background(), "backup", "verify-remote", "--archive", res.ArchiveID, "--read-credential", "token", "--json")
	if code != ExitFailure || !strings.Contains(errOut, backups.ErrMaintenanceRemote.Error()) {
		t.Fatalf("second hosted check during maintenance: %d %s %q", code, out, errOut)
	}
	if got := m.getCount(); got != 1 {
		t.Fatalf("fake server saw a second GET during maintenance: count = %d, want 1", got)
	}
	if got := env.admission.Busy(); got != 0 {
		t.Fatalf("admission busy after refused check = %d, want 0", got)
	}
	if code, out, errOut := host(context.Background(), "maintenance", "end", gate.ID); code != ExitOK {
		t.Fatalf("maintenance end: %d %s %q", code, out, errOut)
	}
}
