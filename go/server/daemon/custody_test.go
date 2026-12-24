// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/keyprotect"
	"github.com/varlatch/varlatch/go/server/config"
)

// The key custody host commands, as the TypeScript admin CLI runs them:
// the escrow blob and the Shamir split both give the Root KEK back,
// checked against the installation's canary (or, on a fresh host, with a
// warning), a wrong key fails verify, and the attestations are recorded
// through the daemon and offline and read back for the current key
// version. During maintenance kek and custody attest are refused, and
// custody status is not.
func TestKeyCustodyCommands(t *testing.T) {
	in := newInstall(t, "backup_interval = off\n")
	dir := in.dir
	pass := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	material, _ := os.ReadFile(in.kekFile)
	rootKEK, err := envelope.ParseRootKEK(string(material))
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		t.Helper()
		return runAdmin(t, append(args, "--config", in.conf)...)
	}
	keyHex := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", path, st.Mode())
		}
		return strings.TrimSpace(string(b))
	}

	// A fresh host: no database yet. The key is written with a warning.
	// Existing output files are replaced with mode 0600.
	for _, name := range []string{"blob.json", "restored2", "combined"} {
		os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o644)
	}
	mode := func(name string) os.FileMode {
		t.Helper()
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	code, out, errOut := run("kek", "export", "--out", filepath.Join(dir, "blob.json"), "--passphrase-file", pass)
	if code != ExitOK || out != "Escrow blob written to "+filepath.Join(dir, "blob.json")+".\n" || !strings.Contains(errOut, "only the passphrase must be custodied separately") {
		t.Fatalf("export: %d %q %q", code, out, errOut)
	}
	if mode("blob.json") != 0o600 {
		t.Errorf("the escrow blob's mode is %v", mode("blob.json"))
	}
	code, out, errOut = run("kek", "restore", "--in", filepath.Join(dir, "blob.json"), "--out", filepath.Join(dir, "restored"), "--passphrase-file", pass)
	if code != ExitOK || !strings.HasPrefix(errOut, "WARNING: could not reach the database to verify the restored KEK") || keyHex(filepath.Join(dir, "restored")) != hex.EncodeToString(rootKEK) {
		t.Fatalf("restore on a fresh host: %d %q %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(in.data, "varlatch.db")); !os.IsNotExist(err) {
		t.Errorf("kek created the database: %v", err)
	}

	// No database yet: a failure, but not a mismatch (exit 1, not 3).
	if code, _, errOut := run("kek", "verify"); code != ExitFailure || strings.Contains(errOut, KeyMismatchLine) {
		t.Errorf("verify before the database exists: %d %q, want exit 1 without the mismatch line", code, errOut)
	}

	r := start(t, in)
	code, out, errOut = run("kek", "verify")
	if code != ExitOK || out != "KEK backup matches this installation.\n" {
		t.Errorf("verify: %d %q %q", code, out, errOut)
	}
	wrong := filepath.Join(dir, "wrong")
	os.WriteFile(wrong, []byte(hex.EncodeToString(envelope.GenerateKey())), 0o600)
	// A positive mismatch alone exits 3 with the mismatch line; a file that
	// cannot be read, or holds no key, is a failure that says nothing
	// about the key (exit 1).
	if code, _, errOut := run("kek", "verify", "--file", wrong); code != ExitKeyMismatch || errOut != KeyMismatchLine+"\n" {
		t.Errorf("verify a wrong key: %d %q", code, errOut)
	}
	notKey := filepath.Join(dir, "not-a-key")
	os.WriteFile(notKey, []byte("half a key"), 0o600)
	for _, f := range []string{filepath.Join(dir, "missing"), notKey} {
		if code, _, errOut := run("kek", "verify", "--file", f); code != ExitFailure || strings.Contains(errOut, KeyMismatchLine) {
			t.Errorf("verify %s: %d %q, want exit 1 without the mismatch line", f, code, errOut)
		}
	}
	code, out, errOut = run("kek", "restore", "--in", filepath.Join(dir, "blob.json"), "--out", filepath.Join(dir, "restored2"), "--passphrase-file", pass)
	if code != ExitOK || out != "restored KEK verified against the installation canary.\nKEK written to "+filepath.Join(dir, "restored2")+" (mode 0600).\n" ||
		keyHex(filepath.Join(dir, "restored2")) != hex.EncodeToString(rootKEK) {
		t.Errorf("restore: %d %q %q", code, out, errOut)
	}
	bad := filepath.Join(dir, "badpass")
	os.WriteFile(bad, []byte("not the passphrase at all"), 0o600)
	if code, _, errOut := run("kek", "restore", "--in", filepath.Join(dir, "blob.json"), "--out", filepath.Join(dir, "x"), "--passphrase-file", bad); code != ExitFailure || errOut != "Decryption failed: authentication error\n" {
		t.Errorf("restore with a wrong passphrase: %d %q", code, errOut)
	}

	code, out, errOut = run("kek", "split", "--shares", "5", "--threshold", "3")
	shares := strings.Fields(out)
	if code != ExitOK || len(shares) != 5 || !regexp.MustCompile(`^Any 3 of these 5 shares reconstruct the KEK; fewer reveal nothing\.\nGive each share to a different custodian; never store two together\.\nSplit fingerprint: [0-9a-f]{8}\n\n$`).MatchString(errOut) {
		t.Fatalf("split: %d %q %q", code, out, errOut)
	}
	code, out, errOut = run("kek", "combine", "--out", filepath.Join(dir, "combined"), "--share", shares[4], "--share", shares[0], "--share", shares[2])
	if code != ExitOK || !strings.HasPrefix(out, "combined KEK verified against the installation canary.\n") || keyHex(filepath.Join(dir, "combined")) != hex.EncodeToString(rootKEK) {
		t.Errorf("combine: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := run("kek", "combine", "--out", filepath.Join(dir, "y"), "--share", shares[0], "--share", shares[1]); code != ExitFailure || errOut != "Need 3 distinct shares, got 2\n" {
		t.Errorf("combine with too few: %d %q", code, errOut)
	}
	if code, _, errOut := run("kek", "split", "--shares", "five", "--threshold", "3"); code != ExitFailure || !strings.HasPrefix(errOut, "Usage: admin kek split") {
		t.Errorf("split usage: %d %q", code, errOut)
	}

	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// Attestations, through the daemon.
	code, out, errOut = run("custody", "attest", "--key", "root-kek", "--method", "shamir-split")
	var a struct {
		Key, Method, At string
		KeyVersion      *int
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &a) != nil || a.Key != "root-kek" || a.Method != "shamir-split" || a.KeyVersion == nil || *a.KeyVersion != 1 {
		t.Fatalf("attest: %d %q %q", code, out, errOut)
	}
	if code, out, _ := run("custody", "attest", "--key", "backup-key", "--method", "copy"); code != ExitOK || !strings.HasSuffix(out, `"keyVersion":null}`+"\n") {
		t.Errorf("attest the backup key: %d %q", code, out)
	}
	if code, _, errOut := run("custody", "attest", "--key", "bek", "--method", "copy"); code != ExitFailure || !strings.Contains(errOut, "key must be one of root-kek, backup-key") {
		t.Errorf("attest another key: %d %q", code, errOut)
	}
	code, out, _ = run("custody", "status")
	if want := `{"rootKekVersion":1,"attestations":{"root-kek":{"key":"root-kek","method":"shamir-split","at":"` + a.At + `","keyVersion":1},"backup-key":{"key":"backup-key","method":"copy","at":`; code != ExitOK || !strings.HasPrefix(out, want) {
		t.Errorf("status: %d %q", code, out)
	}

	// During maintenance.
	code, out, _ = run("maintenance", "begin", "--ttl", "1m")
	var gate backup.Gate
	if code != ExitOK || json.Unmarshal([]byte(out), &gate) != nil {
		t.Fatal(out)
	}
	if code, _, errOut := run("kek", "verify"); code != ExitFailure || !strings.Contains(errOut, MaintenanceRefusal) {
		t.Errorf("kek during maintenance: %d %q", code, errOut)
	}
	if code, _, errOut := run("custody", "attest", "--key", "backup-key", "--method", "copy"); code != ExitFailure || !strings.Contains(errOut, MaintenanceRefusal) {
		t.Errorf("attest during maintenance: %d %q", code, errOut)
	}
	if code, _, errOut := run("custody", "status"); code != ExitOK {
		t.Errorf("status during maintenance: %d %q", code, errOut)
	}
	run("maintenance", "end", gate.ID)
	r.stop(t)

	// Offline.
	if code, out, errOut := run("custody", "attest", "--key", "root-kek", "--method", "passphrase-escrow"); code != ExitOK || !strings.Contains(out, `"method":"passphrase-escrow"`) {
		t.Errorf("attest offline: %d %q %q", code, out, errOut)
	}
	time.Sleep(2 * time.Millisecond)
	if code, out, _ := run("custody", "status"); code != ExitOK || !strings.Contains(out, `"root-kek":{"key":"root-kek","method":"passphrase-escrow"`) {
		t.Errorf("status offline: %d %q", code, out)
	}
}

// varlatchd admin run by hand as root outside the unit (what doctor's
// remedies and the README give): the configuration names no key file, and
// the keys are beside it, where the unit's LoadCredential reads them.
// Offline and through the running daemon, the admin commands find them
// there; not as another user (a member of the varlatch group sees that
// root-kek is there); with no Root KEK beside the configuration they say
// what is lacking, a run by hand's own remedy.
func TestAdminFindsTheKeysBesideTheConfiguration(t *testing.T) {
	defer func(was func() bool) { adminAsRoot = was }(adminAsRoot)
	adminAsRoot = func() bool { return true }
	in := newInstall(t, "")
	if err := os.WriteFile(filepath.Join(in.dir, "backup-key"), []byte(hex.EncodeToString(envelope.GenerateKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := "listen = 127.0.0.1:0\ndata_dir = " + in.data + "\naccess_log = " + in.accessLog + "\nbackup_interval = off\n"
	if err := os.WriteFile(in.conf, []byte(conf), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if code, out, errOut := runAdmin(t, "bootstrap-status", "--config", in.conf); code != ExitOK {
		t.Fatalf("bootstrap-status on a fresh host: %d %q %q", code, out, errOut)
	}
	// The daemon as its unit runs it, its credentials handed in.
	t.Setenv("CREDENTIALS_DIRECTORY", in.dir)
	r := start(t, in)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if code, out, errOut := runAdmin(t, "backup", "run", "--json", "--config", in.conf); code != ExitOK || !strings.Contains(out, `"keyMatch":true`) {
		t.Fatalf("backup run: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := runAdmin(t, "custody", "status", "--config", in.conf); code != ExitOK {
		t.Fatalf("custody status: %d %q %q", code, out, errOut)
	}
	r.stop(t)
	if code, out, errOut := runAdmin(t, "custody", "status", "--config", in.conf); code != ExitOK {
		t.Fatalf("custody status offline: %d %q %q", code, out, errOut)
	}

	elsewhere := filepath.Join(t.TempDir(), "varlatchd.conf")
	if err := os.WriteFile(elsewhere, []byte(conf), 0o640); err != nil {
		t.Fatal(err)
	}
	const byHand = "no Root KEK: set root_kek_file, or run this as root with the root-kek file beside the configuration"
	if code, _, errOut := runAdmin(t, "custody", "status", "--config", elsewhere); code != ExitConfig || !strings.Contains(errOut, byHand) || strings.Contains(errOut, "under its unit") {
		t.Fatalf("no Root KEK beside the configuration: %d %q", code, errOut)
	}
	adminAsRoot = func() bool { return false }
	if code, _, errOut := runAdmin(t, "bootstrap-status", "--config", in.conf); code != ExitConfig || !strings.Contains(errOut, byHand) {
		t.Fatalf("not as root: %d %q", code, errOut)
	}
}

// kek verify exits 3 only on a complete, positive mismatch: every canary
// read and decoded, and the key failing authentication against all of
// them. A version row that cannot be read (the query or a row's scan
// failing), a canary that is not JSON, or a malformed envelope (as opposed
// to one the key fails to open) leaves the check incomplete: exit 1,
// without the mismatch line. The right key still matches past a broken
// row. With no root_kek_versions table (a schema older than ADR-0066) the
// installation's canary is every canary there is.
func TestKekVerifyIncompleteIsNotAMismatch(t *testing.T) {
	in := newInstall(t, "backup_interval = off\n")
	r := start(t, in)
	r.stop(t)
	conn, err := sql.Open("sqlite", "file:"+filepath.Join(in.data, config.DatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	exec := func(stmts ...string) {
		t.Helper()
		for _, q := range stmts {
			if _, err := conn.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	exec("PRAGMA ignore_check_constraints = ON")
	var instCanary, verCanary string
	if err := conn.QueryRow("SELECT kek_canary FROM installation").Scan(&instCanary); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow("SELECT canary FROM root_kek_versions WHERE version = 1").Scan(&verCanary); err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	wrong := filepath.Join(in.dir, "wrong")
	if err := os.WriteFile(wrong, []byte(hex.EncodeToString(envelope.GenerateKey())), 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(file string) (int, string, string) {
		t.Helper()
		return runAdmin(t, "kek", "verify", "--file", file, "--config", in.conf)
	}
	mismatch := func(what string) {
		t.Helper()
		if code, out, errOut := verify(wrong); code != ExitKeyMismatch || errOut != KeyMismatchLine+"\n" {
			t.Fatalf("%s: a wrong key = %d %q %q, want exit 3 with the mismatch line", what, code, out, errOut)
		}
	}
	incomplete := func(what, want string) {
		t.Helper()
		code, out, errOut := verify(wrong)
		if code != ExitFailure || strings.Contains(errOut, KeyMismatchLine) || !strings.Contains(errOut, "KEK verification incomplete: ") || !strings.Contains(errOut, want) {
			t.Fatalf("%s: a wrong key = %d %q %q, want exit 1 naming %q, without the mismatch line", what, code, out, errOut, want)
		}
	}
	mismatch("intact")

	// An undecodable version canary: the right key still matches.
	exec("UPDATE root_kek_versions SET canary = 'not json' WHERE version = 1")
	incomplete("an undecodable version canary", "the canary of Root KEK version 1 is not an envelope")
	if code, out, errOut := verify(in.kekFile); code != ExitOK || out != "KEK backup matches this installation.\n" {
		t.Fatalf("the right key past an undecodable version canary = %d %q %q", code, out, errOut)
	}
	// A malformed envelope (no nonce, tag or ciphertext): not an
	// authentication failure.
	exec(`UPDATE root_kek_versions SET canary = '{"formatVersion":1}' WHERE version = 1`)
	incomplete("a malformed version envelope", "the canary of Root KEK version 1 cannot be checked: "+envelope.ErrMalformed.Error())
	exec("UPDATE root_kek_versions SET canary = " + quote(verCanary) + " WHERE version = 1")
	mismatch("version canary put back")
	exec(`UPDATE installation SET kek_canary = '{"formatVersion":1}'`)
	incomplete("a malformed installation envelope", "the installation's canary cannot be checked: "+envelope.ErrMalformed.Error())
	exec("UPDATE installation SET kek_canary = " + quote(instCanary))
	mismatch("installation canary put back")

	// A truncated or empty ciphertext with its nonce and tag intact fails
	// authentication for every key: not a mismatch, and the right key is
	// not called wrong when it is the only canary left to check.
	for _, ct := range []string{"", "AAAA"} {
		var env map[string]any
		if err := json.Unmarshal([]byte(verCanary), &env); err != nil {
			t.Fatal(err)
		}
		env["ciphertext"] = ct
		b, _ := json.Marshal(env)
		exec("UPDATE root_kek_versions SET canary = " + quote(string(b)) + " WHERE version = 1")
		incomplete("a truncated version ciphertext", "the canary of Root KEK version 1 cannot be checked: its ciphertext is not a key's length")
	}
	exec("UPDATE root_kek_versions SET canary = " + quote(verCanary) + " WHERE version = 1")
	mismatch("version canary put back after truncation")

	// A version up to the installation's own with no row (here the
	// installation says version 2 while only version 1 has a row): a key
	// for the missing version could not be recognized.
	exec("UPDATE installation SET root_kek_version = 2")
	incomplete("a missing version row", "the row of Root KEK version 2 is missing")
	exec("UPDATE installation SET root_kek_version = 1")
	mismatch("installation version put back")

	// Rows that cannot be read: the query fails (no state column), or a
	// row's scan does (a NULL canary).
	exec("ALTER TABLE root_kek_versions RENAME TO saved_root_kek_versions",
		"CREATE TABLE root_kek_versions (version INTEGER PRIMARY KEY, canary TEXT)",
		"INSERT INTO root_kek_versions SELECT version, canary FROM saved_root_kek_versions")
	incomplete("the version query failing", "the Root KEK versions cannot be read: ")
	exec("DROP TABLE root_kek_versions",
		"CREATE TABLE root_kek_versions (version INTEGER PRIMARY KEY, state TEXT, canary TEXT)",
		"INSERT INTO root_kek_versions VALUES (1, 'active', NULL)")
	incomplete("a version row's scan failing", "a Root KEK version row cannot be read: ")
	// No table at all: on schema 10 or later it was lost, so the check is
	// incomplete; on an older schema the installation's canary is every
	// canary.
	var schema int
	if err := conn.QueryRow("SELECT version FROM schema_version WHERE singleton = 1").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	exec("DROP TABLE root_kek_versions")
	incomplete("no root_kek_versions table on a current schema", fmt.Sprintf("the Root KEK versions table is missing from a schema %d database", schema))
	exec("UPDATE schema_version SET version = 9 WHERE singleton = 1")
	mismatch("no root_kek_versions table on schema 9")
	exec(fmt.Sprintf("UPDATE schema_version SET version = %d WHERE singleton = 1", schema))
	exec("ALTER TABLE saved_root_kek_versions RENAME TO root_kek_versions")
	mismatch("table put back")
	if code, out, errOut := verify(in.kekFile); code != ExitOK || out != "KEK backup matches this installation.\n" {
		t.Fatalf("the right key after the table was put back = %d %q %q", code, out, errOut)
	}
}

func TestProtectedEscrowOutput(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		DataDir: dir, RootKEKFile: filepath.Join(dir, "root-kek.cred"),
		BackupKeyFile: filepath.Join(dir, "backup-key.cred"), KeyProtection: &keyprotect.Policy{WithKey: "tpm2"},
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root-kek", "backup-key", "root-kek-next"} {
		for _, suffix := range []string{"", ".cred"} {
			var out, diag strings.Builder
			args := []string{"restore", "--in", "unused", "--out", filepath.Join(alias, name+suffix)}
			if code := runKek(cfg, args, nil, &out, &diag); code != ExitFailure || !strings.Contains(diag.String(), "separate escrow path") {
				t.Fatalf("output %s%s: %d %s", name, suffix, code, diag.String())
			}
		}
	}
}
