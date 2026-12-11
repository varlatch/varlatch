// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

// A web upgrade's snapshot on a hosted-only installation: `admin backup run
// --json --verify-remote --request <id>`, run by root's helper with the
// request's ID only, claims the read credential varlatchd holds for it, once,
// and records its check for root to re-check.

func TestRequestRunArgs(t *testing.T) {
	id := "upr_" + strings.Repeat("a", 26)
	for _, c := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"run", "--json", "--verify-remote", "--request", id}, true},
		{[]string{"run", "--json", "--verify-remote", "--request", "upr_x"}, false},
		{[]string{"run", "--json", "--request", id}, false},
		{[]string{"run", "--json", "--verify-remote", "--request", id, "--download-token-file", "/f"}, false},
	} {
		if isRequestRun(c.args) != c.ok {
			t.Errorf("%v: %t", c.args, !c.ok)
		}
		if _, msg := backupArgs("backup", c.args); (msg == "") != c.ok && c.ok {
			t.Errorf("%v: the usage refuses it", c.args)
		}
	}
	// Root's: it never drops to the data directory's owner, or the daemon
	// would see the service user's peer.
	if !staysRoot(nil, "backup", []string{"run", "--json", "--verify-remote", "--request", id}) {
		t.Fatal("not root's")
	}
}

// With no varlatchd answering, --request is refused, never run offline:
// nothing is locked, opened or made.
func TestRequestRunNeverOffline(t *testing.T) {
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	code, _, errOut := runAdmin(t, "backup", "run", "--json", "--verify-remote", "--request", "upr_"+strings.Repeat("a", 26), "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "never run offline") {
		t.Fatalf("%d %q", code, errOut)
	}
	if names, _ := os.ReadDir(filepath.Join(in.data, backups.Dir)); len(names) != 0 {
		t.Fatalf("an archive was made: %v", names)
	}
}

// supplyWorld is an offline host environment on a hosted-only destination
// of the mini service, with a staging and captured logs.
type supplyWorld struct {
	m    *miniService
	in   install
	env  *hostEnv
	logs *bytes.Buffer
	key  string
	out  bytes.Buffer
}

func newSupplyWorld(t *testing.T) *supplyWorld {
	t.Helper()
	w := &supplyWorld{m: newMiniService(t), logs: &bytes.Buffer{}}
	dir := t.TempDir()
	w.in = newInstall(t, bekConf(t, dir))
	cfg, err := config.Load(w.in.conf)
	if err != nil {
		t.Fatal(err)
	}
	env, status := openOffline(cfg, "test", io.Discard)
	if env == nil {
		t.Fatalf("open: %d", status)
	}
	t.Cleanup(func() { env.store.Close() })
	env.log = slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if env.gates == nil {
		env.gates = write.NewGates()
	}
	var inst string
	env.backups = newBackups(env)
	var out, errb bytes.Buffer
	runHost(context.Background(), env, []string{"backup", "run", "--json"}, &out, &errb)
	env.store.Reader().QueryRowContext(context.Background(), "SELECT id FROM installation").Scan(&inst)
	cfg.BackupDestinationsFile, cfg.BackupDestination = w.m.hostedOnly(t, w.in, inst), "hosted"
	env.configDir = filepath.Dir(cfg.BackupDestinationsFile)
	pool := w.m.ctl.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(w.m.st.Certificate())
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
	env.staging = &upgraderequests.Staging{}
	w.env = env
	w.key = backup.IdentityKey(w.m.ctl.URL, "hbi_daemonremote")
	return w
}

// take puts the request in the helper's taken state, at phase.
func (w *supplyWorld) take(t *testing.T, id string, phase upgraderequest.Phase) {
	t.Helper()
	if err := upgraderequest.WriteStatus(w.in.data, upgraderequest.Status{Format: upgraderequest.Format, RequestID: id, Version: "0.54.0", Phase: phase,
		UpdatedAt: time.Now().UTC().Format(upgraderequest.TimeLayout)}); err != nil {
		t.Fatal(err)
	}
}

func (w *supplyWorld) stage(t *testing.T, id, value string, received time.Time, ident backups.HostedIdentity) []byte {
	t.Helper()
	c := &upgraderequests.Supplied{Kind: "token", Secret: []byte(value), Received: received}
	held := c.Secret
	w.env.staging.Stage(id, c, ident, "idn_"+strings.Repeat("d", 26))
	return held
}

// run is the command from peer (-1: offline, no peer).
func (w *supplyWorld) run(peer int, id string) (int, string, string) {
	ctx := context.Background()
	if peer >= 0 {
		ctx = withPeer(ctx, peer)
	}
	var out, errb bytes.Buffer
	code := runHost(ctx, w.env, []string{"backup", "run", "--json", "--verify-remote", "--request", id}, &out, &errb)
	w.out.Write(out.Bytes())
	w.out.Write(errb.Bytes())
	return code, out.String(), errb.String()
}

func (w *supplyWorld) archives(t *testing.T) int {
	t.Helper()
	names, _ := os.ReadDir(filepath.Join(w.in.data, backups.Dir))
	n := 0
	for _, e := range names {
		if strings.HasSuffix(e.Name(), ".vltbak") {
			n++
		}
	}
	return n
}

// The refusals before an archive is made: a peer that is not
// root, no peer (offline), a request not taken, nothing held, a held
// credential past its ceiling, and a destination whose identity changed
// since the paste (the credential dropped).
func TestRequestRunRefusesBeforeAnArchive(t *testing.T) {
	w := newSupplyWorld(t)
	id := "upr_" + strings.Repeat("r", 26)
	ident, err := w.env.backups.HostedOnlyIdentity()
	if err != nil {
		t.Fatal(err)
	}
	before := w.archives(t)
	refused := func(peer int, want string) {
		t.Helper()
		code, _, errOut := w.run(peer, id)
		if code != ExitFailure || !strings.Contains(errOut, want) || !strings.Contains(errOut, "no archive was made") {
			t.Fatalf("%d %q (want %q)", code, errOut, want)
		}
		if w.archives(t) != before {
			t.Fatal("an archive was made")
		}
	}
	w.stage(t, id, w.m.token, time.Now(), ident)
	refused(-1, "only root's host helper")
	refused(1000, "only root's host helper")
	if !w.env.staging.Held(id) {
		t.Fatal("a refused peer took the credential")
	}
	// Not taken: still pending.
	if err := upgraderequest.WriteRequest(w.in.data, upgraderequest.NewRequest(id, "0.54.0", "idn_"+strings.Repeat("d", 26), time.Now())); err != nil {
		t.Fatal(err)
	}
	refused(0, "has not been taken")
	if err := upgraderequest.CancelRequest(w.in.data, id); err != nil {
		t.Fatal(err)
	}
	w.take(t, id, upgraderequest.Done)
	refused(0, "not taken")
	w.take(t, id, upgraderequest.BackingUp)
	// The identity changed since the paste: dropped.
	moved := ident
	moved.Origin = "https://elsewhere.example"
	held := w.stage(t, id, w.m.token, time.Now(), moved)
	refused(0, "changed since the read credential was pasted")
	if w.env.staging.Held(id) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("the credential outlived its refused claim, or was not zeroed")
	}
	// Past its ceiling.
	w.stage(t, id, w.m.token, time.Now().Add(-upgraderequests.Ceiling-time.Second), ident)
	refused(0, "no longer held")
	// Nothing held (a restart lost it).
	refused(0, "no longer held: request the upgrade again")
}

// The run with the pasted credential: its archive's hosted copy downloaded
// with it and checked, the record root re-checks written (source
// supplied-credential, this request, the confirmed version, the archive's
// bytes), one audit event with exactly its members, the credential claimed
// once and dropped; and nowhere on disk, in the logs or the outputs.
func TestRequestRunChecksTheHostedCopyWithThePastedCredential(t *testing.T) {
	w := newSupplyWorld(t)
	id := "upr_" + strings.Repeat("s", 26)
	ident, err := w.env.backups.HostedOnlyIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w.take(t, id, upgraderequest.BackingUp)
	held := w.stage(t, id, w.m.token, time.Now(), ident)
	start := time.Now()
	code, out, errOut := w.run(0, id)
	var res struct {
		Path         string               `json:"path"`
		ArchiveID    string               `json:"archiveId"`
		CreatedAt    string               `json:"createdAt"`
		HostedRemote *backups.HostedCheck `json:"hostedRemoteVerification"`
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &res) != nil || res.HostedRemote == nil || !res.HostedRemote.Passed() || res.Path == "" {
		t.Fatalf("%d %s %q", code, out, errOut)
	}
	if w.env.staging.Held(id) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("the credential was kept, or not zeroed")
	}
	// Used once: a second claim finds nothing, and makes no archive.
	n := w.archives(t)
	if code, _, errOut := w.run(0, id); code != ExitFailure || !strings.Contains(errOut, "no longer held") || w.archives(t) != n {
		t.Fatalf("the second claim: %d %q", code, errOut)
	}
	// Root's re-check, as the helper makes it: from its own copy's bytes.
	raw, err := os.ReadFile(hosted.ProgressPath(filepath.Join(w.in.data, backups.Dir), res.ArchiveID, w.key))
	if err != nil {
		t.Fatal(err)
	}
	p, err := hosted.ParseProgress(raw)
	if err != nil {
		t.Fatal(err)
	}
	archive, _ := os.ReadFile(res.Path)
	sum := sha256.Sum256(archive)
	want := hosted.SuppliedWant{RequestID: id, ArchiveID: res.ArchiveID, SHA256: hex.EncodeToString(sum[:]), Start: start, Now: time.Now()}
	if err := want.Check(p); err != nil {
		t.Fatalf("root's re-check: %v (%+v)", err, p.Remote)
	}
	if p.Operation != nil {
		t.Fatal("the web upgrade's hold was left")
	}
	// The audit event: exactly its members, the requester as actor.
	var meta, actor string
	if err := w.env.store.Reader().QueryRowContext(context.Background(), `SELECT metadata, actor_identity_id FROM audit_events WHERE event_type = ?`, UpgradeBackupVerifiedEvent).Scan(&meta, &actor); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal([]byte(meta), &m)
	if len(m) != 4 || m["requestId"] != id || m["archiveId"] != res.ArchiveID || m["versionId"] != p.Confirmed.VersionID || m["result"] != "passed" || actor != "idn_"+strings.Repeat("d", 26) {
		t.Fatalf("the event: %s %s", meta, actor)
	}
	assertNoCredential(t, w, w.m.token)
}

// A credential that fails at the check: the run fails, the event says so,
// the record says no pass, and the credential is nowhere.
func TestRequestRunWithARefusedCredential(t *testing.T) {
	w := newSupplyWorld(t)
	id := "upr_" + strings.Repeat("t", 26)
	ident, _ := w.env.backups.HostedOnlyIdentity()
	w.take(t, id, upgraderequest.BackingUp)
	wrong := "vlbt_" + strings.Repeat("W", 43)
	w.stage(t, id, wrong, time.Now(), ident)
	code, _, errOut := w.run(0, id)
	if code != ExitFailure || !strings.Contains(errOut, "get a new Download Token in the portal") || strings.Contains(errOut, wrong) || strings.Contains(errOut, "sig=") {
		t.Fatalf("%d %q", code, errOut)
	}
	var result string
	w.env.store.Reader().QueryRowContext(context.Background(), `SELECT json_extract(metadata, '$.result') FROM audit_events WHERE event_type = ?`, UpgradeBackupVerifiedEvent).Scan(&result)
	if result != "failed" {
		t.Fatalf("the event's result: %q", result)
	}
	assertNoCredential(t, w, wrong)
}

// assertNoCredential searches the data directory, the configuration's,
// the captured logs and every output for secret and its base64, hex and
// SHA-256 forms.
func assertNoCredential(t *testing.T, w *supplyWorld, secret string) {
	t.Helper()
	sum := sha256.Sum256([]byte(secret))
	forms := [][]byte{[]byte(secret), []byte(base64.StdEncoding.EncodeToString([]byte(secret))), []byte(base64.RawURLEncoding.EncodeToString([]byte(secret))),
		[]byte(hex.EncodeToString([]byte(secret))), []byte(hex.EncodeToString(sum[:])), []byte(secret[5:])}
	check := func(where string, b []byte) {
		for _, f := range forms {
			if bytes.Contains(b, f) {
				t.Fatalf("%s holds the read credential (or a form of it)", where)
			}
		}
	}
	check("the logs", w.logs.Bytes())
	check("the outputs", w.out.Bytes())
	for _, d := range []string{w.in.data, w.in.dir} {
		filepath.Walk(d, func(path string, info os.FileInfo, err error) error {
			if err == nil && info.Mode().IsRegular() {
				b, _ := os.ReadFile(path)
				check(path, b)
			}
			return nil
		})
	}
}
