// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/clouddir"
)

func TestWithCloud(t *testing.T) {
	const pair = "backup_destinations_file = /r/d.json\nbackup_destination = hosted\n"
	for _, c := range []struct{ name, conf, cloud, want string }{
		{"none", "listen = x\n", "", "listen = x\n"},
		{"added, also after a file with no last newline", "listen = x", pair, "listen = x\n" + pair},
		{"varlatchd.conf's group wins whole", "backup_destination = mine\n", pair + "watcher = on\n", "backup_destination = mine\n\nwatcher = on\n"},
		{"a comment sets nothing", "# watcher = off\n", "watcher = on\n", "# watcher = off\n\nwatcher = on\n"},
		{"nothing else is taken", "", "outbound_allow = 0.0.0.0/0\nroot_kek_file = /r/k\nreleases = managed\n#watcher = on\n", ""},
	} {
		if got := string(WithCloud([]byte(c.conf), []byte(c.cloud))); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// cloud.conf is read in a managed container only; on a host a file there
// changes nothing.
func TestCloudConfIsTheManagedContainersOnly(t *testing.T) {
	old := clouddir.RuntimeDir
	clouddir.RuntimeDir = t.TempDir()
	t.Cleanup(func() { clouddir.RuntimeDir = old })
	conf := filepath.Join(t.TempDir(), "varlatchd.conf")
	put := func(path, text string) {
		os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(conf, "listen = 127.0.0.1:0\n")
	put(clouddir.RuntimeDir+"/cloud/cloud.conf", "backup_destinations_file = /r/d.json\nbackup_destination = hosted\n")
	want := func(image, file string) {
		t.Helper()
		t.Setenv("VARLATCH_IMAGE", image)
		if b, err := LoadBackupDestinations(conf); err != nil || b.DestinationsFile != file {
			t.Fatalf("image %q: %+v %v", image, b, err)
		}
	}
	want("", "")
	want("varlatchd", "") // not managed: no record
	put(clouddir.RuntimeDir+"/record.json", "{}")
	want("", "")
	want("varlatchd", "/r/d.json")
	os.Chmod(clouddir.RuntimeDir+"/cloud/cloud.conf", 0o666)
	if _, err := LoadBackupDestinations(conf); err == nil {
		t.Fatal("a cloud.conf others can write was taken")
	}
	// A file with no end is read no further than the limit.
	if _, err := LoadBackupDestinations("/dev/zero"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("an endless file: %v", err)
	}
}

// Cloud settings that cannot be used (the running server can make them so
// by changing modes) never stop a start or a command, and never read as
// "no destination" to the launcher.
func TestUnusableCloudSettings(t *testing.T) {
	for name, breakIt := range map[string]func(dir string) error{
		"cloud.conf others can write": func(dir string) error { return os.Chmod(dir+"/cloud.conf", 0o666) },
		"cloud.conf nobody can read":  func(dir string) error { return os.Chmod(dir+"/cloud.conf", 0) },
		"cloud.conf not valid":        func(dir string) error { return os.WriteFile(dir+"/cloud.conf", []byte("watcher = maybe\n"), 0o600) },
		"cloud.conf too large":        func(dir string) error { return os.WriteFile(dir+"/cloud.conf", make([]byte, 1<<20+1), 0o600) },
		"cloud.conf a link": func(dir string) error {
			return errors.Join(os.Rename(dir+"/cloud.conf", dir+"/x"), os.Symlink("x", dir+"/cloud.conf"))
		},
		"the directory a link": func(dir string) error {
			return errors.Join(os.Rename(dir, dir+"2"), os.Symlink("cloud2", dir))
		},
		"the directory's mode": func(dir string) error { return os.Chmod(dir, 0o755) },
		"the volume's mode":    func(dir string) error { return os.Chmod(filepath.Dir(dir), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root reads a file nobody can")
			}
			old := clouddir.RuntimeDir
			clouddir.RuntimeDir = t.TempDir()
			t.Cleanup(func() { os.Chmod(clouddir.RuntimeDir, 0o700); clouddir.RuntimeDir = old })
			t.Setenv("VARLATCH_IMAGE", "varlatchd")
			conf := filepath.Join(t.TempDir(), "varlatchd.conf")
			dir := clouddir.RuntimeDir + "/cloud"
			if err := errors.Join(
				os.WriteFile(conf, []byte("root_kek_file = /k\nbackup_key_file = /b\n"), 0o600),
				os.WriteFile(clouddir.RuntimeDir+"/record.json", []byte("{}"), 0o600),
				os.Mkdir(dir, 0o700),
				os.WriteFile(dir+"/cloud.conf", []byte("backup_destinations_file = /r/d.json\nbackup_destination = hosted\n"), 0o600),
			); err != nil {
				t.Fatal(err)
			}
			if c, err := Load(conf); err != nil || c.CloudError != nil || c.BackupDestination != "hosted" {
				t.Fatalf("setup: %+v %v", c, err)
			}
			if err := breakIt(dir); err != nil {
				t.Fatal(err)
			}
			for what, load := range map[string]func() (*Config, error){
				"Load":     func() (*Config, error) { return Load(conf) },
				"LoadHost": func() (*Config, error) { return LoadHost(conf, os.Getenv) },
			} {
				c, err := load()
				if err != nil || c.CloudError == nil || c.BackupDestinationsFile != "" || c.BackupKeyFile != "/b" {
					t.Errorf("%s: %+v %v", what, c, err)
				}
			}
			if b, err := LoadBackupDestinations(conf); err == nil {
				t.Errorf("the launcher read %+v", b)
			}
			// What varlatchd.conf itself says is wrong is still an error.
			os.WriteFile(conf, []byte("no_such_setting = 1\n"), 0o600)
			if _, err := Load(conf); err == nil {
				t.Error("varlatchd.conf is not valid, and was taken")
			}
		})
	}
}

// The size limit is cloud.conf's: a host's varlatchd.conf has none.
func TestALargeConfigurationFile(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "varlatchd.conf")
	text := "root_kek_file = /k\n" + strings.Repeat("# "+strings.Repeat("x", 1000)+"\n", 1200)
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(conf); err != nil {
		t.Fatal(err)
	}
}
