// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/server/config"
)

// A destinations file pair or unpair could not rewrite (here group writable)
// is refused before anything: no code redeemed, no record, no credential
// file, varlatchd.conf as it was.
func TestAnUntrustedDestinationsFileIsRefusedFirst(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)
	file := filepath.Join(in.dir, defaultDestinationsFile)
	if err := os.WriteFile(file, []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	os.Chmod(file, 0o664)
	conf, _ := os.ReadFile(in.conf)
	code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "writable by its group or others") {
		t.Fatalf("pair: %d %q", code, errOut)
	}
	if svc.generation != 0 {
		t.Fatal("the code was redeemed")
	}
	creds, _ := filepath.Glob(filepath.Join(in.dir, "hosted-*.json"))
	if _, err := os.Stat(filepath.Join(in.dir, backup.PairingFile)); !os.IsNotExist(err) || len(creds) != 0 {
		t.Fatalf("pair left a record or a credential file: %v %v", err, creds)
	}
	if after, _ := os.ReadFile(in.conf); string(after) != string(conf) {
		t.Fatal("varlatchd.conf changed")
	}

	// Paired, then the file made group writable: unpair writes no record
	// and leaves the selection.
	os.Chmod(file, 0o640)
	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair: %d %q %q", code, out, errOut)
	}
	os.Chmod(file, 0o664)
	conf, _ = os.ReadFile(in.conf)
	code, _, errOut = runAdmin(t, "backup", "unpair", "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "writable by its group or others") {
		t.Fatalf("unpair: %d %q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(in.dir, backup.DetachFile)); !os.IsNotExist(err) {
		t.Fatal("unpair wrote its record")
	}
	if after, _ := os.ReadFile(in.conf); string(after) != string(conf) {
		t.Fatal("varlatchd.conf changed")
	}
}

// A resumed unpair whose varlatchd.conf now names the destination in another
// destinations file changes nothing, says how to finish, and finishes once
// the recorded file is named again.
func TestResumedUnpairDeselectsOnlyTheRecordedFile(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)
	if code, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf); code != ExitOK {
		t.Fatalf("pair: %d %q %q", code, out, errOut)
	}
	file := filepath.Join(in.dir, defaultDestinationsFile)
	sel, err := backup.ReadSelection(file, "hosted", "")
	if err != nil || sel.Hosted == nil {
		t.Fatal(sel, err)
	}
	rec := fmt.Sprintf(`{"name":"hosted","endpoint":%q,"installationRef":%q,"deliveryCredentialFile":%q,"destinationsFile":%q,"hostedOnly":true,"config":%q}`,
		sel.Hosted.Origin(), sel.Hosted.InstallationRef, sel.Hosted.CredentialPath(file), file, in.conf)
	if err := os.WriteFile(filepath.Join(in.dir, backup.DetachFile), []byte(rec), 0o640); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(in.dir, "other-destinations.json")
	raw, _ := os.ReadFile(file)
	os.WriteFile(other, raw, 0o640)
	paired, _ := os.ReadFile(in.conf)
	moved := strings.Replace(string(paired), "backup_destinations_file = "+file+"\n", "backup_destinations_file = "+other+"\n", 1)
	if moved == string(paired) {
		t.Fatalf("varlatchd.conf:\n%s", paired)
	}
	os.WriteFile(in.conf, []byte(moved), 0o644)
	code, _, errOut := runAdmin(t, "backup", "unpair", "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "set backup_destinations_file back to "+file) {
		t.Fatalf("unpair: %d %q", code, errOut)
	}
	if after, _ := os.ReadFile(in.conf); string(after) != moved {
		t.Fatalf("varlatchd.conf changed:\n%s", after)
	}
	if _, err := os.Stat(filepath.Join(in.dir, backup.DetachFile)); err != nil {
		t.Fatal("the detach record is gone")
	}
	if _, err := os.Stat(sel.Hosted.CredentialPath(file)); err != nil {
		t.Fatal("the credential file is gone")
	}
	// The remedy: name the recorded file again.
	os.WriteFile(in.conf, paired, 0o644)
	if code, out, errOut := runAdmin(t, "backup", "unpair", "--config", in.conf); code != ExitOK {
		t.Fatalf("unpair: %d %q %q", code, out, errOut)
	}
	if after, _ := os.ReadFile(in.conf); strings.Contains(string(after), "backup_destination") {
		t.Fatalf("varlatchd.conf still selects:\n%s", after)
	}
}

func hostedEntry() backup.HostedDestination {
	return backup.HostedDestination{Name: "hosted", Endpoint: "https://backup.example.com", InstallationID: "inst_testinstallation",
		InstallationRef: "hbi_slotone", DeliveryCredentialFile: "hosted-hosted.g1.0a0b0c0d.json"}
}

// Install writes through the directory the credential was written in, and
// refuses when the destinations file's path leads elsewhere now.
func TestInstallWritesThroughTheCredentialsDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "etc")
	os.Mkdir(dir, 0o700)
	file := filepath.Join(dir, defaultDestinationsFile)
	h := &hostedHost{cfg: &config.Config{}, file: file, gid: -1}
	d, err := backup.OpenTrusted(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	os.Rename(dir, filepath.Join(base, "old"))
	os.Mkdir(dir, 0o700)
	if err := h.Install(d, hostedEntry()); err == nil || !strings.Contains(err.Error(), "no longer the directory that was checked") {
		t.Fatal(err)
	}
	for _, p := range []string{file, filepath.Join(base, "old", defaultDestinationsFile)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s was written", p)
		}
	}
	other, err := backup.OpenTrusted(base)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := h.Install(other, hostedEntry()); err == nil {
		t.Fatal("an entry was written beside another directory's credential")
	}
	here, err := backup.OpenTrusted(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	if err := h.Install(here, hostedEntry()); err != nil {
		t.Fatal(err)
	}
	if f, err := backup.ReadDestinations(file); err != nil || !f.Has("hosted") {
		t.Fatal(err)
	}
}

// A destinations file replaced in its directory between the read and the
// write is kept, and nothing is written.
func TestDestinationsEditRefusesAReplacedFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, defaultDestinationsFile)
	f, _ := backup.ParseDestinations([]byte("{}"))
	f.Set(hostedEntry())
	if err := os.WriteFile(file, f.Marshal(), 0o640); err != nil {
		t.Fatal(err)
	}
	newer := []byte(`{"other":{"region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`)
	defer func(was func()) { destinationsRead = was }(destinationsRead)
	destinationsRead = func() {
		os.WriteFile(file+".new", newer, 0o640)
		os.Rename(file+".new", file)
	}
	h := &hostedHost{cfg: &config.Config{}, file: file, gid: -1}
	e := hostedEntry()
	rec := backup.DetachRecord{Name: "hosted", Endpoint: e.Origin(), InstallationRef: e.InstallationRef, DestinationsFile: file}
	if err := (unpairHost{h}).Remove(rec); !errors.Is(err, backup.ErrChanged) {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != string(newer) {
		t.Fatalf("the replacement was overwritten: %s", b)
	}
}

// A varlatchd.conf that a group could write is refused before the code is
// redeemed, as the destinations file is.
func TestAnUntrustedConfIsRefusedFirst(t *testing.T) {
	svc := newRedeemer(t)
	withCode(t)
	dir := t.TempDir()
	in := newInstall(t, bekConf(t, dir))
	start(t, in).stop(t)
	info, err := os.Stat(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(in.conf, 0o664)
	defer os.Chmod(in.conf, info.Mode().Perm())
	conf, _ := os.ReadFile(in.conf)
	code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", svc.srv.URL, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "writable by its group or others") {
		t.Fatalf("pair: %d %q", code, errOut)
	}
	if svc.generation != 0 {
		t.Fatal("the code was redeemed")
	}
	if _, err := os.Stat(filepath.Join(in.dir, backup.PairingFile)); !os.IsNotExist(err) {
		t.Fatalf("pair left its record: %v", err)
	}
	if after, _ := os.ReadFile(in.conf); string(after) != string(conf) {
		t.Fatal("varlatchd.conf changed")
	}
}
