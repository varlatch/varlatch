// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

func TestTrustedDir(t *testing.T) {
	base := t.TempDir()
	if err := TrustedDir(base); err != nil {
		t.Fatalf("a private directory under a sticky /tmp: %v", err)
	}
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o700)
	os.Chmod(open, 0o770)
	if err := TrustedDir(open); err == nil {
		t.Fatal("a group-writable directory was trusted")
	}
	below := filepath.Join(open, "below")
	os.Mkdir(below, 0o700)
	if err := TrustedDir(below); err == nil {
		t.Fatal("a directory under a group-writable, non-sticky one was trusted")
	}
	real := filepath.Join(base, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(base, "link")
	os.Symlink(real, link)
	if err := TrustedDir(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a symbolic link: %v", err)
	}
	if err := TrustedDir(filepath.Join(link, ".")); err == nil {
		t.Fatal("a path through a symbolic link was trusted")
	}
}

// A pending record that is a link, writable by others, or a FIFO is never
// read: pair refuses rather than acting on it.
func TestRecordsAreReadOnlyWhenTrusted(t *testing.T) {
	svc := newFakeService(t)
	for _, plant := range []string{"link", "group-writable", "fifo"} {
		t.Run(plant, func(t *testing.T) {
			host := &fakeHost{dir: t.TempDir()}
			path := filepath.Join(host.dir, backup.PairingFile)
			elsewhere := filepath.Join(t.TempDir(), "record.json")
			os.WriteFile(elsewhere, []byte(`{"name":"hosted","endpoint":"`+svc.srv.URL+`","installationId":"inst_testinstallation","redemptionId":"r","codeSha256":"x","attempt":1,"previous":"/etc/passwd","next":""}`), 0o600)
			switch plant {
			case "link":
				os.Symlink(elsewhere, path)
			case "group-writable":
				b, _ := os.ReadFile(elsewhere)
				os.WriteFile(path, b, 0o620)
				os.Chmod(path, 0o620)
			case "fifo":
				if err := mkfifo(path); err != nil {
					t.Skip(err)
				}
			}
			if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err == nil {
				t.Fatal("pair acted on an untrusted record")
			}
			if svc.redemptions != 0 {
				t.Fatal("redeemed")
			}
		})
	}
}

func TestPairRefusesAnUntrustedStateDirectory(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	os.Chmod(host.dir, 0o777)
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err == nil || !strings.Contains(err.Error(), "not a trusted directory") {
		t.Fatalf("got %v", err)
	}
	if svc.redemptions != 0 || len(credentialFiles(t, host.dir)) != 0 {
		t.Fatal("something was done in an untrusted directory")
	}
	if _, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil); err == nil || !strings.Contains(err.Error(), "not a trusted directory") {
		t.Fatalf("unpair: %v", err)
	}
}

// A previous credential file in an untrusted directory is left alone.
func TestPreviousOutsideATrustedDirectoryIsLeft(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(t.TempDir(), "open")
	os.Mkdir(open, 0o700)
	moved := filepath.Join(open, "c.json")
	os.Rename(credentialFiles(t, host.dir)[0], moved)
	os.Chmod(open, 0o777)
	e, _ := host.Entry("hosted")
	e.DeliveryCredentialFile = moved
	host.Install(nil, *e)
	svc.code, svc.redemption, svc.lastAttempt = "vlbp_"+strings.Repeat("f", 26), "", 0
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(moved); err != nil || len(res.Left) != 1 || res.Left[0] != moved {
		t.Fatalf("left %v, %v", res.Left, err)
	}
}

// WriteFileSynced returns every error, the owner change's included, and
// leaves nothing at the name when one fails.
func TestWriteFileSyncedReturnsEveryError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give any group")
	}
	path := filepath.Join(t.TempDir(), "record.json")
	if err := WriteFileSynced(path, []byte("{}"), 0o640, -1, 0); err == nil {
		t.Fatal("a refused chown was dropped")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was put in place")
	}
	if left, _ := filepath.Glob(path + ".*.tmp"); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := WriteFileSynced(path, []byte("{}"), 0o640, -1, os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

// --credential-out: an existing output is refused before any redemption,
// and a resumed pairing must name the same output.
func TestCredentialOutPreflightAndBinding(t *testing.T) {
	svc := newFakeService(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "hosted-backup.json")
	os.WriteFile(out, []byte("someone's"), 0o600)
	o := PairOptions{StateDir: dir, Name: "hosted", Endpoint: svc.srv.URL, InstallationID: "inst_testinstallation", Release: "0.54.0",
		Code: func() ([]byte, error) { return []byte(svc.code), nil }, Control: svc.control(t), CredentialOut: out, Mode: 0o600, GID: -1}
	if _, err := Pair(context.Background(), o); err == nil || svc.redemptions != 0 {
		t.Fatalf("an existing output: %v, %d redemptions", err, svc.redemptions)
	}
	os.Remove(out)
	stop := errors.New("crash")
	o.after = func(s string) error {
		if s == "file" {
			return stop
		}
		return nil
	}
	if _, err := Pair(context.Background(), o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	o.after = nil
	other := o
	other.CredentialOut = filepath.Join(dir, "other.json")
	if _, err := Pair(context.Background(), other); err == nil || !strings.Contains(err.Error(), "interrupted pairing") {
		t.Fatalf("another output while one is pending: %v", err)
	}
	// Resumed on the same output: its own unswitched file is removed and
	// the code redeemed again (a new generation), never reused.
	before := svc.redemptions
	res, err := Pair(context.Background(), o)
	if err != nil || svc.redemptions != before+1 || res.Generation != 2 {
		t.Fatalf("resume: %+v %v (%d redemptions)", res, err, svc.redemptions-before)
	}
	c, err := ReadCredentialFile(out)
	if err != nil || c.Generation != 2 {
		t.Fatalf("%+v %v", c, err)
	}
}

// The fallback install (no unnamed files): a crash once the temporary file
// is written leaves it at its recorded name; pair run again removes it.
func TestTemporaryCredentialFileIsRemovedOnResume(t *testing.T) {
	useTmpfile = false
	defer func() { useTmpfile, afterTemp = true, nil }()
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	stop := errors.New("crash")
	afterTemp = func() error { return stop }
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	temps, _ := filepath.Glob(filepath.Join(host.dir, ".hosted-credential-*.tmp"))
	if len(temps) != 1 {
		t.Fatalf("temporary files: %v", temps)
	}
	afterTemp = nil
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	if temps, _ := filepath.Glob(filepath.Join(host.dir, ".*.tmp")); len(temps) != 0 {
		t.Fatalf("a temporary file with the credential is left: %v", temps)
	}
	if len(credentialFiles(t, host.dir)) != 1 {
		t.Fatal("credential files")
	}
}

// reloadHost records the reloads unpair asks for, and moves the
// destinations file varlatchd.conf names once step 1 ran.
type reloadHost struct {
	unpairFake
	reloads []bool
	file    string
}

func (r *reloadHost) DestinationsFile() string { return r.file }
func (r *reloadHost) Detach(rec backup.DetachRecord, reload bool) (UnpairCounts, error) {
	r.reloads = append(r.reloads, reload)
	return r.unpairFake.Detach(rec, reload)
}
func (r *reloadHost) Entry(file, name string) (*backup.HostedDestination, error) {
	if !exists(file) {
		return nil, nil
	}
	return r.unpairFake.fakeHost.Entry(name)
}

// A hosted-only unpair stopped after varlatchd.conf changed: the retry
// still reads the selection again in the daemon, and finds the entry in
// the destinations file its record kept, whatever varlatchd.conf names
// now.
func TestHostedOnlyUnpairRetryReloadsAndKeepsItsFile(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	r := &reloadHost{unpairFake: unpairFake{host}, file: host.DestinationsFile()}
	stop := errors.New("crash")
	if _, err := Unpair(host.dir, host.conf(), "hosted", r, -1, func(s string) error {
		if s == "deselect" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	// varlatchd.conf names no file now: the default is elsewhere.
	r.file = filepath.Join(t.TempDir(), "default.json")
	res, err := Unpair(host.dir, host.conf(), "hosted", r, -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.reloads) != 1 || !r.reloads[0] || !res.Record.HostedOnly || res.Record.DestinationsFile != host.DestinationsFile() {
		t.Fatalf("reloads %v, record %+v", r.reloads, res.Record)
	}
	if e, _ := host.Entry("hosted"); e != nil || len(credentialFiles(t, host.dir)) != 0 {
		t.Fatal("the entry or its file is left")
	}
}

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }

// The original destinations file's directory is checked at every
// unpair, the first and every resumed one, before anything is written or
// removed there.
func TestUnpairChecksTheDestinationsDirectoryEveryTime(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	// The destinations file elsewhere, in a directory others may write.
	other := filepath.Join(t.TempDir(), "dest")
	os.Mkdir(other, 0o700)
	moved := filepath.Join(other, "backup-destinations.json")
	raw, _ := os.ReadFile(host.DestinationsFile())
	os.WriteFile(moved, raw, 0o640)
	r := &reloadHost{unpairFake: unpairFake{host}, file: moved}
	os.Chmod(other, 0o777)
	if _, err := Unpair(host.dir, host.conf(), "hosted", r, -1, nil); err == nil || !strings.Contains(err.Error(), "not a trusted directory") {
		t.Fatalf("a first unpair: %v", err)
	}
	if _, err := os.Stat(filepath.Join(host.dir, backup.DetachFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the detach record was written")
	}
	// Trusted at step 0, untrusted on the resume.
	os.Chmod(other, 0o700)
	stop := errors.New("crash")
	if _, err := Unpair(host.dir, host.conf(), "hosted", r, -1, func(s string) error {
		if s == "record" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	os.Chmod(other, 0o777)
	if _, err := Unpair(host.dir, host.conf(), "hosted", r, -1, nil); err == nil || !strings.Contains(err.Error(), "not a trusted directory") {
		t.Fatalf("a resumed unpair: %v", err)
	}
	if b, _ := os.ReadFile(moved); string(b) != string(raw) || len(credentialFiles(t, host.dir)) != 1 {
		t.Fatal("something was changed in an untrusted directory")
	}
	os.Chmod(other, 0o700)
}

// The detach record is bound to its configuration.
func TestUnpairResumeBoundToItsConfiguration(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("crash")
	if _, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, func(s string) error {
		if s == "record" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if _, err := Unpair(host.dir, filepath.Join(host.dir, "other.conf"), "hosted", unpairFake{host}, -1, nil); err == nil || !strings.Contains(err.Error(), "is for") {
		t.Fatalf("another configuration: %v", err)
	}
	if _, err := Unpair(host.dir, "relative.conf", "hosted", unpairFake{host}, -1, nil); err == nil {
		t.Fatal("a relative configuration path")
	}
	res, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil)
	if err != nil || res.Record.Config != host.conf() || !filepath.IsAbs(res.Record.DestinationsFile) {
		t.Fatalf("%+v %v", res.Record, err)
	}
}

// Recovery removes only what the pending record proves is its own.
func TestRecoveryRemovesOnlyProvenFiles(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	stop := errors.New("crash")
	o := pairOpts(t, svc, host)
	o.after = func(s string) error {
		if s == "file" {
			return stop
		}
		return nil
	}
	if _, err := Pair(context.Background(), o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	pendingPath := filepath.Join(host.dir, backup.PairingFile)
	p, err := ReadPending(pendingPath)
	if err != nil || p == nil || p.Next == "" {
		t.Fatal(p, err)
	}
	rewrite := func(p *Pending) {
		d, _ := backup.OpenTrusted(host.dir)
		defer d.Close()
		if err := writeRecordIn(d, backup.PairingFile, p, -1); err != nil {
			t.Fatal(err)
		}
	}
	// A recorded path outside the credential directory: refused.
	outside := *p
	outside.Next = filepath.Join(t.TempDir(), "victim.json")
	os.WriteFile(outside.Next, []byte("keep"), 0o600)
	rewrite(&outside)
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("a path outside: %v", err)
	}
	if b, _ := os.ReadFile(outside.Next); string(b) != "keep" {
		t.Fatal("removed outside the trusted directory")
	}
	// The recorded file, of this redemption but another generation: left.
	other := *p
	other.NextGeneration = p.NextGeneration + 7
	rewrite(&other)
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.Next); err != nil || len(res.Left) == 0 || res.Left[0] != p.Next {
		t.Fatalf("a file of another generation: left %v, %v", res.Left, err)
	}
	// A recorded temporary file that holds something else: left.
	alien := filepath.Join(host.dir, ".hosted-credential-0011223344556677.tmp")
	os.WriteFile(alien, []byte(`{"someone":"else"}`), 0o600)
	q := Pending{Name: "hosted", Endpoint: svc.srv.URL, InstallationID: "inst_testinstallation", RedemptionID: "zzz", CodeSHA256: "x", Attempt: 1, Temp: alien}
	q.Endpoint, _ = httpsOrigin(svc.srv.URL)
	rewrite(&q)
	svc.code, svc.redemption, svc.lastAttempt = "vlbp_"+strings.Repeat("g", 26), "", 0
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(alien); string(b) != `{"someone":"else"}` {
		t.Fatal("a temporary name it cannot prove it made was removed")
	}
}

// The previous file goes only when it still holds what the pairing
// recorded of it at its start.
func TestPreviousRemovedOnlyWhenUnchanged(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	first := credentialFiles(t, host.dir)[0]
	svc.code, svc.redemption, svc.lastAttempt = "vlbp_"+strings.Repeat("h", 26), "", 0
	o := pairOpts(t, svc, host)
	stop := errors.New("crash")
	o.after = func(s string) error {
		if s == "switch" {
			return stop
		}
		return nil
	}
	if _, err := Pair(context.Background(), o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	// The previous name now holds another credential.
	os.Remove(first)
	c := CredentialFile{DeliveryCredential: "vlbd_" + strings.Repeat("q", 43), Endpoint: "https://elsewhere.example", InstallationRef: "hbi_other", Generation: 9, Pairing: "theirs"}
	if err := install(t, first, c, 0o640); err != nil {
		t.Fatal(err)
	}
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadCredentialFile(first); err != nil || got.Pairing != "theirs" || len(res.Left) != 1 {
		t.Fatalf("the changed previous file: %+v %v, left %v", got, err, res.Left)
	}
}

// P2: --credential-out never names pairing's own files.
func TestCredentialOutRefusesReservedNames(t *testing.T) {
	svc := newFakeService(t)
	dir := t.TempDir()
	for _, name := range []string{backup.PairingFile, backup.DetachFile, backup.PairingLockFile, ".hidden.json"} {
		o := PairOptions{StateDir: dir, Name: "hosted", Endpoint: svc.srv.URL, InstallationID: "inst_testinstallation", Release: "0.54.0",
			Code: func() ([]byte, error) { return []byte(svc.code), nil }, Control: svc.control(t), CredentialOut: filepath.Join(dir, name), Mode: 0o600, GID: -1}
		if _, err := Pair(context.Background(), o); err == nil || !strings.Contains(err.Error(), "keeps for itself") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if svc.redemptions != 0 {
		t.Fatal("redeemed")
	}
}

// The operations of an opened trusted directory stay with the directory
// that was checked, whatever its path leads to afterwards.
func TestTrustedDirOperationsAreRelative(t *testing.T) {
	base := t.TempDir()
	a := filepath.Join(base, "a")
	os.Mkdir(a, 0o700)
	d, err := backup.OpenTrusted(a)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	os.Rename(a, filepath.Join(base, "b"))
	os.Mkdir(a, 0o700)
	if err := d.Write("x.json", []byte("{}"), 0o600, -1, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(base, "b", "x.json")); err != nil {
		t.Fatal("not written in the checked directory")
	}
	if _, err := os.Stat(filepath.Join(a, "x.json")); err == nil {
		t.Fatal("written where the path leads now")
	}
}

// A FIFO as the detach record never blocks its reader.
func TestDetachRecordFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	if err := mkfifo(filepath.Join(dir, backup.DetachFile)); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := backup.ReadDetach(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reading a FIFO detach record blocked")
	}
}
