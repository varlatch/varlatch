// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/watcher"
)

// managedContainer makes in what a managed container is: the image, the
// runtime volume with the launcher's record, and a configuration directory
// nobody can write. It returns the cloud directory.
func managedContainer(t *testing.T, in install) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	old := clouddir.RuntimeDir
	clouddir.RuntimeDir = t.TempDir()
	t.Cleanup(func() { clouddir.RuntimeDir = old })
	if err := os.WriteFile(filepath.Join(clouddir.RuntimeDir, "record.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VARLATCH_IMAGE", "varlatchd")
	if err := os.WriteFile(in.accessLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(in.dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(in.dir, 0o700) })
	return filepath.Join(clouddir.RuntimeDir, clouddir.Name)
}

func typeCode(t *testing.T, code string) {
	old := adminStdin
	adminStdin = func() io.Reader { return strings.NewReader(code + "\n") }
	t.Cleanup(func() { adminStdin = old })
}

func adminOK(t *testing.T, conf string, args ...string) string {
	t.Helper()
	code, out, errOut := runAdmin(t, append(args, "--config", conf)...)
	if code != ExitOK {
		t.Fatalf("%v = %d %q %q", args, code, out, errOut)
	}
	return out
}

// holds is whether any file under dir holds any of the texts.
func holds(t *testing.T, dir string, texts ...string) string {
	t.Helper()
	found := ""
	filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return nil
		}
		raw, _ := os.ReadFile(path)
		for _, s := range texts {
			if strings.Contains(string(raw), s) {
				found = path
			}
		}
		return nil
	})
	return found
}

// The guard for every command that writes the Cloud service's files: in a
// managed container, where varlatchd.conf's directory is read-only, they
// work, their files are in the runtime volume and only there, and they
// survive a restart and go away with unpair.
func TestCloudCommandsWithAReadOnlyConfigurationDirectory(t *testing.T) {
	cloud := newCombinedHostedCloud(t)
	replication.TrustedUID = clouddir.OwnerUID // newCombinedHostedCloud restores it
	watch := newWatchService(t)
	in := newInstall(t, bekConf(t, t.TempDir()))
	dir := managedContainer(t, in)
	confBefore, _ := os.ReadFile(in.conf)
	run := start(t, in)

	withCode(t)
	adminOK(t, in.conf, "backup", "pair", "--endpoint", cloud.srv.URL)
	typeCode(t, watchToken(t, "vlwp_"))
	adminOK(t, in.conf, "watcher", "pair", "--endpoint", watch.srv.URL)
	run.stop(t)
	run = start(t, in)
	adminOK(t, in.conf, "replication", "enable")
	pollUntil(t, 20*time.Second, "a recorded replica base", func() bool {
		return readRepStatusJSON(t, in.conf).LastRecordedAt != ""
	})
	// Re-created, upgraded or rolled back: another start with the volume.
	run.stop(t)
	before := watch.count()
	start(t, in)
	if st := readRepStatusJSON(t, in.conf); !st.Enabled || st.Reason != "" {
		t.Fatalf("replication after a restart: %+v", st)
	}
	pollUntil(t, 20*time.Second, "a heartbeat after the restart", func() bool { return watch.count() > before })

	cfg, err := config.Load(in.conf)
	if err != nil || cfg.BackupDestinationsFile != filepath.Join(dir, clouddir.DestinationsFile) || cfg.BackupDestination != defaultHostedName || cfg.Watcher == nil {
		t.Fatalf("the configuration with cloud.conf: %+v %v", cfg, err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if info, _ := e.Info(); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %v", e.Name(), info.Mode())
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the cloud directory: %v %v", info, err)
	}
	secrets := []string{cloud.fc.DeliveryCred(), cloud.fc.CurrentCred(), watch.credential}
	if holds(t, dir, secrets...) == "" {
		t.Fatal("setup: the credentials are not where they should be")
	}
	if path := holds(t, in.dir, secrets...); path != "" {
		t.Fatalf("a credential in %s: an archive, a replica or a copy of the data directory could take it along", path)
	}
	if _, out, _ := runAdmin(t, "doctor", "--json", "--config", in.conf); !strings.Contains(out, filepath.Join(dir, replication.CredentialFileName)) {
		t.Fatalf("doctor does not look in %s: %s", dir, out)
	}

	// A wrong owner or mode is refused as it is on a host.
	cred := filepath.Join(dir, watcher.CredentialFileName)
	if err := os.Chmod(cred, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := watcher.ReadCredential(cred, watch.srv.URL, -1, ""); err == nil {
		t.Fatal("a Watcher Credential others can write was taken")
	}
	os.Chmod(cred, 0o600)

	adminOK(t, in.conf, "replication", "disable")
	adminOK(t, in.conf, "watcher", "unpair")
	adminOK(t, in.conf, "backup", "unpair")
	if path := holds(t, dir, secrets[0], secrets[1], secrets[2]); path != "" {
		t.Fatalf("unpair left a credential in %s", path)
	}
	if cfg, err := config.Load(in.conf); err != nil || cfg.BackupDestinationsFile != "" || cfg.Watcher != nil {
		t.Fatalf("after unpairing: %+v %v", cfg, err)
	}
	if after, _ := os.ReadFile(in.conf); string(after) != string(confBefore) {
		t.Fatal("varlatchd.conf changed")
	}
}

// A container's own bucket file is read-only too: pair adds the hosted
// destination beside it without touching it.
func TestPairBesideABucketInAManagedContainer(t *testing.T) {
	cloud := newRedeemer(t)
	withCode(t)
	keys := t.TempDir()
	file := filepath.Join(keys, "destinations.json")
	bucket := `{"offsite":{"region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`
	if err := os.WriteFile(file, []byte(bucket), 0o400); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, bekConf(t, t.TempDir())+"backup_destinations_file = "+file+"\n")
	dir := managedContainer(t, in)
	start(t, in)
	if code, _, errOut := runAdmin(t, "backup", "pair", "--name", "offsite", "--endpoint", cloud.srv.URL, "--config", in.conf); code == ExitOK || !strings.Contains(errOut, "choose another --name") {
		t.Fatalf("pair under the bucket's name: %d %q", code, errOut)
	}
	// A hosted entry of the operator's own, not selected, would hide the new one.
	shadowed := strings.TrimSuffix(bucket, "}") + `,"hosted":{"kind":"hosted","endpoint":"https://backup.example.com","installationId":"inst_a","installationRef":"hbi_a","deliveryCredentialFile":"c.json"}}`
	if err := errors.Join(os.Chmod(file, 0o600), os.WriteFile(file, []byte(shadowed), 0o600)); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code == ExitOK || !strings.Contains(errOut, "already has a hosted destination hosted") {
		t.Fatalf("pair under the operator's hosted name: %d %q", code, errOut)
	}
	if err := errors.Join(os.Chmod(file, 0o600), os.WriteFile(file, []byte(bucket), 0o600), os.Chmod(file, 0o400)); err != nil {
		t.Fatal(err)
	}
	if cloud.generation != 0 {
		t.Fatal("the code was redeemed for a pairing that was refused")
	}
	adminOK(t, in.conf, "backup", "pair", "--endpoint", cloud.srv.URL)
	sel, err := backup.ReadSelection(file, "offsite", dir)
	if err != nil || sel.S3 == nil || sel.Additional == nil || !strings.HasPrefix(sel.Additional.CredentialPath(file), dir+"/") {
		t.Fatalf("selection %+v %v", sel, err)
	}
	if raw, _ := os.ReadFile(file); string(raw) != bucket {
		t.Fatal("the operator's file changed")
	}
	if _, err := os.Stat(filepath.Join(dir, clouddir.ConfFile)); !os.IsNotExist(err) {
		t.Fatal("cloud.conf was written though varlatchd.conf names the destination")
	}
	adminOK(t, in.conf, "backup", "unpair")
	if sel, err := backup.ReadSelection(file, "offsite", dir); err != nil || sel.Additional != nil {
		t.Fatalf("after unpair: %+v %v", sel, err)
	}
}

// What varlatchd.conf itself sets cannot be changed by pairing: it says so
// before the code is used. A container without a runtime volume is told
// what it needs.
func TestPairRefusedBeforeTheCodeIsUsed(t *testing.T) {
	cloud, watch := newRedeemer(t), newWatchService(t)
	withCode(t)
	in := newInstall(t, bekConf(t, t.TempDir())+"watcher = off\nbackup_destinations_file = /nowhere/x.json\n")
	managedContainer(t, in)
	start(t, in)
	if code, _, errOut := runAdmin(t, "watcher", "pair", "--endpoint", watch.srv.URL, "--config", in.conf); code == ExitOK || !strings.Contains(errOut, "varlatchd.conf sets watcher") {
		t.Fatalf("watcher pair: %d %q", code, errOut)
	}
	if code, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", cloud.srv.URL, "--config", in.conf); code == ExitOK {
		t.Fatalf("backup pair: %q", errOut)
	}
	os.Remove(filepath.Join(clouddir.RuntimeDir, "record.json"))
	for _, args := range [][]string{{"backup", "pair", "--endpoint", cloud.srv.URL}, {"backup", "unpair"}} {
		if code, _, errOut := runAdmin(t, append(args, "--config", in.conf)...); code == ExitOK || !strings.Contains(errOut, "releases = managed") {
			t.Fatalf("%v unmanaged: %d %q", args, code, errOut)
		}
	}
	if cloud.generation != 0 || len(watch.redemptions) != 0 {
		t.Fatal("a code was redeemed")
	}
}

// varlatchd.conf itself naming the hosted destination pairing made: the new
// pairing could not take effect, so the code is not used for it.
func TestPairRefusedWhereVarlatchdConfSelectsTheHostedDestination(t *testing.T) {
	cloud := newRedeemer(t)
	withCode(t)
	in := newInstall(t, bekConf(t, t.TempDir()))
	dir := managedContainer(t, in)
	run := start(t, in)
	adminOK(t, in.conf, "backup", "pair", "--endpoint", cloud.srv.URL)
	if cloud.generation != 1 {
		t.Fatalf("setup: generation %d", cloud.generation)
	}
	run.stop(t)
	raw, _ := os.ReadFile(in.conf)
	for _, own := range []string{
		"backup_destinations_file = " + filepath.Join(dir, clouddir.DestinationsFile) + "\nbackup_destination = hosted\n",
		"backup_destination = hosted\n",
	} {
		if err := os.WriteFile(in.conf, append([]byte(own), raw...), 0o600); err != nil {
			t.Fatal(err)
		}
		run = start(t, in)
		for _, name := range []string{"hosted", "other"} {
			if code, _, errOut := runAdmin(t, "backup", "pair", "--name", name, "--endpoint", cloud.srv.URL, "--config", in.conf); code == ExitOK || !strings.Contains(errOut, "varlatchd.conf sets backup_destination") && !strings.Contains(errOut, "varlatchd.conf sets backup_destinations_file") {
				t.Fatalf("pair --name %s = %d %q", name, code, errOut)
			}
		}
		run.stop(t)
	}
	if cloud.generation != 1 {
		t.Fatal("the code was redeemed for a pairing that cannot take effect")
	}
}

// The server can change its files' modes. It starts all the same, without
// the Cloud settings, says so everywhere, and the operator's pair repairs
// them.
func TestUnusableCloudSettingsStopNothing(t *testing.T) {
	cloud := newRedeemer(t)
	withCode(t)
	in := newInstall(t, bekConf(t, t.TempDir()))
	dir := managedContainer(t, in)
	run := start(t, in)
	adminOK(t, in.conf, "backup", "pair", "--endpoint", cloud.srv.URL)
	run.stop(t)
	conf := filepath.Join(dir, clouddir.ConfFile)
	if err := errors.Join(os.Chmod(conf, 0o666), os.Chmod(filepath.Join(dir, clouddir.DestinationsFile), 0), os.Chmod(dir, 0o777|os.ModeSetgid), os.Chmod(clouddir.RuntimeDir, 0o777)); err != nil {
		t.Fatal(err)
	}
	run = start(t, in)
	if log := run.stderr.String(); !strings.Contains(log, "started without the Cloud settings") {
		t.Fatalf("log: %s", log)
	}
	if _, out, _ := runAdmin(t, "doctor", "--json", "--config", in.conf); !strings.Contains(out, `"files.cloud"`) {
		t.Fatalf("doctor: %s", out)
	}
	if out := adminOK(t, in.conf, "backup", "status"); !strings.Contains(out, "the Cloud settings") {
		t.Fatalf("status: %s", out)
	}
	if res := backupRun(t, in.conf); !strings.Contains(res.UploadError, "nothing was sent to a hosted destination; local archive remains available") {
		t.Fatalf("run: %+v", res)
	}
	adminOK(t, in.conf, "backup", "pair", "--endpoint", cloud.srv.URL)
	if c, err := config.Load(in.conf); err != nil || c.CloudError != nil || c.BackupDestination != defaultHostedName {
		t.Fatalf("after pairing: %+v %v", c, err)
	}
	if _, out, _ := runAdmin(t, "doctor", "--json", "--config", in.conf); strings.Contains(out, `"files.cloud"`) {
		t.Fatalf("doctor after the repair: %s", out)
	}
	if out := adminOK(t, in.conf, "backup", "status"); strings.Contains(out, "the Cloud settings") {
		t.Fatalf("status after the repair: %s", out)
	}
}

// A bucket varlatchd.conf names is used whatever becomes of the hosted
// destinations beside it, and their problem is reported.
func TestABucketBesideUnusableCloudSettings(t *testing.T) {
	in := newInstall(t, bekConf(t, t.TempDir()))
	dir := managedContainer(t, in)
	file := filepath.Join(t.TempDir(), "destinations.json")
	if err := errors.Join(os.WriteFile(file, []byte(`{"offsite":{"region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`), 0o600), os.Mkdir(dir, 0o700), os.WriteFile(filepath.Join(dir, clouddir.DestinationsFile), []byte("{"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if d, err := backup.ReadDestination(file, "offsite"); err != nil || d.Bucket != "b" {
		t.Fatalf("the bucket: %+v %v", d, err)
	}
	if _, err := backup.ReadSelection(file, "offsite", dir); err == nil {
		t.Fatal("the hosted destinations' problem is not reported")
	}
}

// Two commands that change different settings of one file both keep theirs
// (varlatchd.conf on a host, cloud.conf in a managed container).
func TestConfEditsTakeTurns(t *testing.T) {
	in := newInstall(t, bekConf(t, t.TempDir()))
	cfg, err := config.LoadHost(in.conf, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	host := newHostedHost(cfg, in.conf, io.Discard)
	second := make(chan error, 1)
	var once sync.Once
	confRead = func() {
		once.Do(func() {
			d, err := os.Open(in.dir)
			if err != nil {
				t.Error(err)
				return
			}
			defer d.Close()
			if err := unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
				t.Errorf("the file can be edited between another edit's read and its write (%v)", err)
			}
			go func() {
				second <- host.editConf(map[string]string{"watcher": "on", "watcher_endpoint": "https://w.example", "watcher_credential_file": "/w.json"}, nil)
			}()
		})
	}
	t.Cleanup(func() { confRead = func() {} })
	if err := host.editConf(map[string]string{"backup_destinations_file": "/d.json", "backup_destination": "hosted"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if c, err := config.LoadHost(in.conf, os.Getenv); err != nil || c.Watcher == nil || c.BackupDestination != "hosted" {
		t.Fatalf("a change was lost: %+v %v", c, err)
	}
}

// A pair that started before another one finished sees what it selected.
func TestPairSeesTheSelectionUnderItsLock(t *testing.T) {
	cloud := newRedeemer(t)
	withCode(t)
	in := newInstall(t, bekConf(t, t.TempDir()))
	managedContainer(t, in)
	start(t, in)
	stale, err := config.Load(in.conf)
	if err != nil {
		t.Fatal(err)
	}
	h := newHostedHost(stale, in.conf, io.Discard)
	adminOK(t, in.conf, "backup", "pair", "--endpoint", cloud.srv.URL)
	if _, err := h.Additional("other"); err == nil || !strings.Contains(err.Error(), "backup_destination names the hosted destination hosted") {
		t.Fatalf("a second first pairing: %v", err)
	}
}

// Off only because the Cloud settings cannot be read is not said to be off.
func TestWatcherStatusWithUnusableCloudSettings(t *testing.T) {
	broken := &config.Config{CloudError: errors.New("unusable")}
	if _, err := watcherAnswer(broken, watcher.Status{}); err == nil {
		t.Fatal("an unknown watcher was reported as off")
	}
	if _, err := watcherAnswer(broken, watcher.Status{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := watcherAnswer(&config.Config{}, watcher.Status{}); err != nil {
		t.Fatal(err)
	}
}
