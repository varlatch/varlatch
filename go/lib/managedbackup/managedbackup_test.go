// SPDX-License-Identifier: Apache-2.0

package managedbackup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// layout is a container's mounts under a temporary root: the documented
// layout (docs/self-hosting/docker-and-coolify.md) mounts /keys read-only and
// only the configuration FILE at /etc/varlatch/varlatchd.conf.
type layout struct {
	Root  string
	Mount Mounts
}

func newLayout(t *testing.T) layout {
	t.Helper()
	root := t.TempDir()
	m := Mounts{
		DataDir:    filepath.Join(root, "var/lib/varlatch"),
		RuntimeDir: filepath.Join(root, "var/lib/varlatch-runtime"),
		ConfDir:    filepath.Join(root, "etc/varlatch"),
		KeysDir:    filepath.Join(root, "keys"),
	}
	for _, d := range []string{m.DataDir, m.RuntimeDir, m.ConfDir, m.KeysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return layout{Root: root, Mount: m}
}

func write(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func s3Dest(cred string) string {
	return fmt.Sprintf(`{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","writeCredentialsFile":%q}}`, cred)
}

var files = Files{
	Read: os.ReadFile,
	CheckCredentials: func(path string) error {
		fi, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("not a regular file")
		}
		return nil
	},
}

// tcase is one row of the shared table: the launcher's and varlatchd's tests
// run the same rows through their own wrappers.
type tcase struct {
	Name string
	// Setup writes the files and returns the destinations file ("" for none).
	Setup   func(t *testing.T, l layout) string
	Want    Offsite
	WantErr string
}

// cases is the table both callers share.
func cases() []tcase {
	return []tcase{
		{Name: "documented layout: destinations and credentials on /keys", Want: Usable, Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
		}},
		{Name: "destinations on /keys, relative credentials beside it", Want: Usable, Setup: func(t *testing.T, l layout) string {
			write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest("s3-write.json"))
		}},
		{Name: "destinations on /etc/varlatch, credentials on /keys", Want: Usable, Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.ConfDir, "backup-destinations.json"), s3Dest(cred))
		}},
		{Name: "no destination", Want: None, Setup: func(*testing.T, layout) string { return "" }},
		{Name: "hosted-only on /keys", Want: HostedOnly, Setup: func(t *testing.T, l layout) string {
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), `{"offsite":{"type":"hosted"}}`)
		}},
		{Name: "a paired hosted entry on /keys", Want: HostedOnly, Setup: func(t *testing.T, l layout) string {
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), `{"offsite":{"kind":"hosted","endpoint":"https://backup.example.com","installationId":"inst_a","installationRef":"hbi_a","deliveryCredentialFile":"c.json"}}`)
		}},
		{Name: "upload-only on /keys", Want: UploadOnly, Setup: func(t *testing.T, l layout) string {
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), `{"offsite":{"endpoint":"http://127.0.0.1:9000","region":"us-east-1","bucket":"b","uploadOnly":true}}`)
		}},
		{Name: "destinations on the data volume", WantErr: "inside the data volume", Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.DataDir, "backup-destinations.json"), s3Dest(cred))
		}},
		{Name: "destinations on the runtime volume", WantErr: "runtime volume", Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.RuntimeDir, "backup-destinations.json"), s3Dest(cred))
		}},
		{Name: "destinations symlinked from /keys into the data volume", WantErr: "inside the data volume", Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			real := write(t, filepath.Join(l.Mount.DataDir, "backup-destinations.json"), s3Dest(cred))
			link := filepath.Join(l.Mount.KeysDir, "backup-destinations.json")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{Name: "credentials on the data volume", WantErr: "inside the data volume", Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.DataDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
		}},
		{Name: "credentials on the runtime volume", WantErr: "runtime volume", Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.RuntimeDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
		}},
		{Name: "destinations elsewhere on the root filesystem", WantErr: "must be on the read-only configuration mount", Setup: func(t *testing.T, l layout) string {
			cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
			return write(t, filepath.Join(l.Root, "tmp/backup-destinations.json"), s3Dest(cred))
		}},
	}
}

func TestClassifyTable(t *testing.T) {
	for _, tc := range cases() {
		t.Run(tc.Name, func(t *testing.T) {
			l := newLayout(t)
			dests := tc.Setup(t, l)
			got, err := Classify(l.Mount, dests, "offsite", files)
			if tc.WantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.WantErr) {
					t.Fatalf("Classify = %q, %v; want error containing %q", got, err, tc.WantErr)
				}
				if !IsLocationError(err) {
					t.Fatalf("expected a LocationError, got %T: %v", err, err)
				}
				if !strings.Contains(err.Error(), l.Mount.KeysDir) {
					t.Fatalf("error does not name the keys mount: %v", err)
				}
				return
			}
			if err != nil || got != tc.Want {
				t.Fatalf("Classify = %q, %v; want %q", got, err, tc.Want)
			}
		})
	}
}

// A keys mount placed inside the data volume is not a read-only place.
func TestKeysDirInsideDataVolumeIsNotAccepted(t *testing.T) {
	l := newLayout(t)
	l.Mount.KeysDir = filepath.Join(l.Mount.DataDir, "keys")
	cred := write(t, filepath.Join(l.Mount.KeysDir, "s3-write.json"), "{}")
	dests := write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), s3Dest(cred))
	if _, err := Classify(l.Mount, dests, "offsite", files); err == nil {
		t.Fatal("expected refusal for a keys mount inside the data volume")
	}
}

func TestWaivable(t *testing.T) {
	for o, want := range map[Offsite]bool{Usable: false, None: true, HostedOnly: true, UploadOnly: true, "": false} {
		if o.Waivable() != want {
			t.Fatalf("%q.Waivable() = %v", o, !want)
		}
	}
}

func TestConfirmed(t *testing.T) {
	for typed, want := range map[string]bool{"no off-site copy": true, "  No Off-Site Copy ": true, "no off-site": false, "yes": false, "": false} {
		if Confirmed(typed) != want {
			t.Fatalf("Confirmed(%q) = %v", typed, !want)
		}
	}
}

// The destinations file a pairing in the container wrote is on the runtime
// volume, which varlatchd cannot write: a hosted destination named from it
// is hosted-only, to be waived; a bucket there, or any other file there or
// on the data volume, is still refused.
func TestClassifyTheContainersPairing(t *testing.T) {
	l := newLayout(t)
	hosted := `{"offsite":{"kind":"hosted","endpoint":"https://backup.example.com","installationId":"inst_a","installationRef":"hbi_a","deliveryCredentialFile":"c.json"}}`
	file := write(t, filepath.Join(l.Mount.RuntimeDir, "cloud", "backup-destinations.json"), hosted)
	if off, err := Classify(l.Mount, file, "offsite", files); err != nil || off != HostedOnly || !off.Waivable() {
		t.Fatalf("the pairing's file: %q %v", off, err)
	}
	for _, refused := range []string{
		write(t, filepath.Join(l.Mount.RuntimeDir, "other", "backup-destinations.json"), hosted),
		write(t, filepath.Join(l.Mount.DataDir, "cloud", "backup-destinations.json"), hosted),
		write(t, file, s3Dest("/keys/s3.json")),
	} {
		if off, err := Classify(l.Mount, refused, "offsite", files); !IsLocationError(err) {
			t.Fatalf("%s: %q %v", refused, off, err)
		}
	}
}

// A hosted entry that cannot be used is a configuration to correct: never a
// hosted-only destination an admin may waive.
func TestAMalformedHostedEntryIsNotWaivable(t *testing.T) {
	for entry, want := range map[string]string{
		`{"kind":"hosted"}`: "needs a kind, an endpoint",
		`{"kind":"hosted","endpoint":"https://backup.example.com","installationId":"inst_a","installationRef":"hbi_a","deliveryCredentialFile":"c.json","x":1}`: "unknown setting",
	} {
		l := newLayout(t)
		file := write(t, filepath.Join(l.Mount.KeysDir, "backup-destinations.json"), `{"offsite":`+entry+`}`)
		off, err := Classify(l.Mount, file, "offsite", files)
		if off.Waivable() || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q %v", entry, off, err)
		}
	}
}
