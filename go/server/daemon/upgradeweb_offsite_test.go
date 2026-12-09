// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/managedbackup"
)

// The Release tab's pre-flight applies the launcher's own rule
// (go/lib/managedbackup) to varlatchd's view of the mounts: the keys mount is
// the Root KEK file's directory, the runtime volume the container default.
// Regression for the documented layout (docs/self-hosting/docker-and-coolify.md:
// /keys read-only and only the conf FILE at /etc/varlatch/varlatchd.conf),
// whose destinations file on /keys was refused before 0.62.0.
func TestManagedOffsitePreflightDocumentedLayout(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "var/lib/varlatch")
	runtimeDir := filepath.Join(root, "var/lib/varlatch-runtime")
	conf := filepath.Join(root, "etc/varlatch")
	keys := filepath.Join(root, "keys")
	m := managedbackup.Mounts{DataDir: data, RuntimeDir: runtimeDir, ConfDir: conf, KeysDir: keys}
	for _, d := range []string{data, runtimeDir, conf, keys, filepath.Join(keys, "active")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	put := func(path, body string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o400); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// root_kek_file in a subdirectory of /keys (P1-1): the keys mount is
	// still /keys, as the launcher sees it.
	put(filepath.Join(keys, "active", "root-kek"), "x")
	cred := put(filepath.Join(keys, "s3-write.json"), "{}")
	s3 := fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","writeCredentialsFile":%q}}`, cred)

	t.Run("destinations and credentials on /keys pass", func(t *testing.T) {
		dests := put(filepath.Join(keys, "backup-destinations.json"), s3)
		off, msg := managedOffsiteForPreflight(m, dests, "offsite")
		if msg != "" || off != managedbackup.Usable {
			t.Fatalf("offsite = %q, %q; want usable", off, msg)
		}
	})
	t.Run("destinations on the data volume fail, naming both places", func(t *testing.T) {
		dests := put(filepath.Join(data, "backup-destinations.json"), s3)
		off, msg := managedOffsiteForPreflight(m, dests, "offsite")
		if off != "" || !strings.Contains(msg, "inside the data volume") || !strings.Contains(msg, conf) || !strings.Contains(msg, keys) {
			t.Fatalf("offsite = %q, %q", off, msg)
		}
	})
	t.Run("no destination is waivable", func(t *testing.T) {
		off, msg := managedOffsiteForPreflight(m, "", "")
		if msg != "" || off != managedbackup.None || !off.Waivable() {
			t.Fatalf("offsite = %q, %q; want none", off, msg)
		}
	})
	t.Run("hosted-only on /keys is waivable", func(t *testing.T) {
		dests := put(filepath.Join(keys, "hosted.json"), `{"offsite":{"type":"hosted"}}`)
		off, msg := managedOffsiteForPreflight(m, dests, "offsite")
		if msg != "" || off != managedbackup.HostedOnly {
			t.Fatalf("offsite = %q, %q; want hosted-only", off, msg)
		}
	})
}

// P1-1: varlatchd's pre-flight judges the same mounts as the launcher: the
// shared container mounts (the launcher's production paths), whatever
// root_kek_file or the configuration path name.
func TestPreflightMountsAreTheLaunchersMounts(t *testing.T) {
	if preflightMounts != managedbackup.ContainerMounts || preflightMounts.KeysDir != "/keys" {
		t.Fatalf("pre-flight mounts %+v, shared %+v", preflightMounts, managedbackup.ContainerMounts)
	}
}
