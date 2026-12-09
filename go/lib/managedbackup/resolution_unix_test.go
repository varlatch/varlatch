// SPDX-License-Identifier: Apache-2.0

//go:build unix

package managedbackup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedPathResolutionMatchesOpen(t *testing.T) {
	l := newLayout(t)
	keys := l.Mount.KeysDir
	left := write(t, filepath.Join(keys, "fixture"), "left")
	right := write(t, filepath.Join(l.Mount.ConfDir, "fixture"), "right")
	sub := filepath.Join(l.Mount.ConfDir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	link := func(name, target string) string {
		t.Helper()
		path := filepath.Join(keys, name)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dir := link("directory", sub)
	for name, path := range map[string]string{
		"path":            dir + "/../fixture",
		"relative target": link("relative", "directory/../fixture"),
		"absolute target": link("absolute", dir+"/../fixture"),
	} {
		t.Run(name, func(t *testing.T) {
			want, err := os.ReadFile(path)
			if err != nil || string(want) != "right" {
				t.Fatalf("opening fixture: %q, %v", want, err)
			}
			got, err := CheckLocation(l.Mount, "fixture", path)
			if err != nil {
				t.Fatal(err)
			}
			checked, err := os.ReadFile(got)
			if err != nil || string(checked) != string(want) {
				t.Fatalf("checked %q (%v), open reads %q; other fixture is %q", got, err, right, left)
			}
		})
	}

	for name, vol := range map[string]string{"data volume": l.Mount.DataDir, "runtime volume": l.Mount.RuntimeDir} {
		t.Run(name, func(t *testing.T) {
			// The relative target visits the volume and returns to /keys.
			toVolume, err := filepath.Rel(keys, vol)
			if err != nil {
				t.Fatal(err)
			}
			backToKeys, err := filepath.Rel(vol, keys)
			if err != nil {
				t.Fatal(err)
			}
			viaVolume := toVolume + "/" + backToKeys + "/"
			path := link("via-"+filepath.Base(vol), viaVolume+"fixture")
			if got, err := os.ReadFile(path); err != nil || string(got) != "left" {
				t.Fatalf("opening fixture: %q, %v", got, err)
			}
			dest := write(t, filepath.Join(keys, "destinations.json"), s3Dest(path))
			destLink := link("destinations-via-"+filepath.Base(vol), viaVolume+"destinations.json")
			for label, destFile := range map[string]string{"destinations file": destLink, "credentials file": dest} {
				t.Run(label, func(t *testing.T) {
					_, err := Classify(l.Mount, destFile, "offsite", ContainerFiles)
					if !IsLocationError(err) || !strings.Contains(err.Error(), name) {
						t.Fatalf("Classify got %v, want location refusal naming %s", err, name)
					}
				})
			}
		})
	}
}
