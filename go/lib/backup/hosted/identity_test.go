// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Every destructive step proves the file or entry it acts on is the one it
// recorded.

// A resumed unpair finds another destination at its recorded name (another
// installation): it neither deselects nor removes it.
func TestResumedUnpairRefusesAReplacedEntry(t *testing.T) {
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
	f := host.read()
	e, err := f.Hosted("hosted")
	if err != nil {
		t.Fatal(err)
	}
	e.InstallationRef = "hbi_another"
	f.Set(e)
	if err := os.WriteFile(host.DestinationsFile(), f.Marshal(), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil); !errors.Is(err, backup.ErrDetachMismatch) {
		t.Fatalf("got %v", err)
	}
	if host.confName != "hosted" || host.detached != 0 {
		t.Fatalf("the replacement was deselected (%q) or detached (%d)", host.confName, host.detached)
	}
	if got, _ := host.Entry("hosted"); got == nil || got.InstallationRef != "hbi_another" {
		t.Fatalf("the replacement entry was removed: %+v", got)
	}
}

// An entry that names another slot's credential file (misconfigured) is
// paired again; that file is not recorded as the previous one, and it is
// left.
func TestPreviousOfAnotherSlotIsLeft(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	origin, _ := httpsOrigin(svc.srv.URL)
	theirs := filepath.Join(host.dir, "hosted-other.g3.0a0b0c0d.json")
	c := CredentialFile{DeliveryCredential: "vlbd_" + strings.Repeat("q", 43), Endpoint: origin, InstallationRef: "hbi_otherslot", Generation: 3, Pairing: "theirs"}
	if err := install(t, theirs, c, 0o640); err != nil {
		t.Fatal(err)
	}
	f := host.read()
	e, _ := f.Hosted("hosted")
	e.DeliveryCredentialFile = filepath.Base(theirs)
	f.Set(e)
	os.WriteFile(host.DestinationsFile(), f.Marshal(), 0o640)
	svc.code, svc.redemption, svc.lastAttempt = "vlbp_"+strings.Repeat("k", 26), "", 0
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadCredentialFile(theirs); err != nil || got.Pairing != "theirs" {
		t.Fatalf("another slot's file was removed: %+v %v", got, err)
	}
	if !slices.Contains(res.Left, theirs) {
		t.Fatalf("left %v", res.Left)
	}
	consistent(t, host)
}

// An interrupted fallback install's temporary name now holds an unrelated
// empty file (another inode): recovery leaves and reports it.
func TestTemporaryFileRecoveryChecksItsIdentity(t *testing.T) {
	useTmpfile = false
	defer func() { useTmpfile, afterTemp = true, nil }()
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	stop := errors.New("crash")
	afterTemp = func() error { return stop }
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	p, err := ReadPending(filepath.Join(host.dir, backup.PairingFile))
	if err != nil || p == nil || p.Temp == "" || p.TempID == nil || !p.TempID.Valid() {
		t.Fatalf("%+v %v", p, err)
	}
	// Another empty file, made while the first exists (so another inode),
	// put at the recorded name.
	other := filepath.Join(host.dir, "unrelated")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, p.Temp); err != nil {
		t.Fatal(err)
	}
	afterTemp = nil
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.Temp); err != nil || !slices.Contains(res.Left, p.Temp) {
		t.Fatalf("the unrelated file: %v, left %v", err, res.Left)
	}
	consistent(t, host)
}

// The fallback's link finds its name taken: the filled temporary file (a copy
// of the live credential) is removed before ErrNameTaken, and the record no
// longer names it.
func TestNameTakenAtLinkRemovesTheTemporaryFile(t *testing.T) {
	useTmpfile = false
	defer func() { useTmpfile, afterTemp = true, nil }()
	dir := t.TempDir()
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	name := "hosted-hosted.g1.00000000.json"
	afterTemp = func() error { return os.WriteFile(filepath.Join(dir, name), []byte("theirs"), 0o600) }
	var records []string
	c := CredentialFile{DeliveryCredential: "vlbd_" + strings.Repeat("a", 43), Endpoint: "https://backup.example.com", InstallationRef: "hbi_a", Generation: 1, Pairing: "p"}
	err = InstallCredentialFile(d, name, c, 0o640, -1, func(temp string, id backup.FileID) error {
		if temp != "" && !id.Valid() {
			t.Errorf("%s recorded without its identity", temp)
		}
		records = append(records, temp)
		return nil
	})
	if !errors.Is(err, ErrNameTaken) {
		t.Fatalf("got %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Fatalf("the filled temporary file is left: %v", left)
	}
	if len(records) != 2 || records[0] == "" || records[1] != "" {
		t.Fatalf("records %q", records)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, name)); string(b) != "theirs" {
		t.Fatal("replaced")
	}
}

// Through Pair: the first name is taken at the link; the pairing records a
// new one and finishes with no temporary file left.
func TestPairNameTakenAtLinkLeavesNoTemporaryFile(t *testing.T) {
	useTmpfile = false
	defer func() { useTmpfile, afterTemp = true, nil }()
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	var squatter string
	afterTemp = func() error {
		if squatter != "" {
			return nil
		}
		p, err := ReadPending(filepath.Join(host.dir, backup.PairingFile))
		if err != nil || p == nil {
			return errors.New("no pending record")
		}
		squatter = p.Next
		return os.WriteFile(squatter, []byte("theirs"), 0o600)
	}
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(host.dir, ".*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if b, _ := os.ReadFile(squatter); string(b) != "theirs" || !slices.Contains(res.Left, squatter) {
		t.Fatalf("the squatter: %q, left %v", b, res.Left)
	}
	consistent(t, host)
}

// A --credential-out name that is, on a case-insensitive volume, one of
// pairing's own files is refused before any redemption: by Unicode case
// folding, and by file identity once the record exists (a hard link stands in
// for another spelling of the same name).
func TestCredentialOutReservedNamesOnCaseInsensitiveVolumes(t *testing.T) {
	svc := newFakeService(t)
	dir := t.TempDir()
	opts := func(out string) PairOptions {
		return PairOptions{StateDir: dir, Name: "hosted", Endpoint: svc.srv.URL, InstallationID: "inst_testinstallation", Release: "0.54.0",
			Code: func() ([]byte, error) { return []byte(svc.code), nil }, Control: svc.control(t), CredentialOut: filepath.Join(dir, out), Mode: 0o600, GID: -1}
	}
	for _, name := range []string{"HOSTED-PAIRING.JSON", "Hosted-Detach.Json", "hoſted-pairing.json"} {
		if _, err := Pair(context.Background(), opts(name)); err == nil || !strings.Contains(err.Error(), "keeps for itself") {
			t.Errorf("%s: %v", name, err)
		}
	}
	o := opts("alias.json")
	pending := filepath.Join(dir, backup.PairingFile)
	o.after = func(s string) error {
		if s == "attempt" {
			return os.Link(pending, filepath.Join(dir, "alias.json"))
		}
		return nil
	}
	if _, err := Pair(context.Background(), o); err == nil || !strings.Contains(err.Error(), "is "+backup.PairingFile+" on this volume") {
		t.Fatalf("an alias of the pending record: %v", err)
	}
	if svc.redemptions != 0 {
		t.Fatal("redeemed")
	}
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the new pending record is left")
	}
}
