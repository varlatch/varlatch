// SPDX-License-Identifier: Apache-2.0

//go:build linux

package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The service's configuration, its container paths mapped to the bind
// paths; a file setting elsewhere refused.
func TestDeriveConfig(t *testing.T) {
	conf := "# the service's\nlisten = 0.0.0.0:8686\npublic_url = https://vault.example.test\nroot_kek_file = /keys/root-kek\n" +
		"backup_key_file = /keys/backup-key\naccess_log = /var/lib/varlatch/access.log\nbackup_destinations_file = /etc/varlatch/destinations.json\n"
	got, err := DeriveConfig(conf, "/srv/data", "/srv/keys", "/srv/conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"listen = 0.0.0.0:8686\n", "public_url = https://vault.example.test\n", "root_kek_file = /srv/keys/root-kek\n",
		"backup_key_file = /srv/keys/backup-key\n", "access_log = /srv/data/access.log\n", "backup_destinations_file = /srv/conf/destinations.json\n",
		"data_dir = /srv/data\n", "# the service's\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// A line beyond a scanner's 64 KiB is kept whole, and so is the rest.
	long := "# " + strings.Repeat("x", 200<<10)
	got, err = DeriveConfig(long+"\nlisten = 0.0.0.0:8686\nroot_kek_file = /keys/root-kek\n", "/srv/data", "/srv/keys", "/srv/conf")
	if err != nil || !strings.Contains(got, long+"\n") || !strings.Contains(got, "listen = 0.0.0.0:8686\n") || !strings.Contains(got, "root_kek_file = /srv/keys/root-kek\n") {
		t.Errorf("a long line: %v (%d bytes)", err, len(got))
	}
	if _, err := DeriveConfig("root_kek_file = /run/secrets/kek\n", "/d", "/k", "/c"); err == nil || !strings.Contains(err.Error(), "this host cannot reach it") {
		t.Errorf("a key elsewhere: %v", err)
	}
	for _, out := range []string{"data_dir = /var/lib/varlatch/../elsewhere\nroot_kek_file = /keys/k\n", "root_kek_file = /keys/../../etc/shadow\n",
		"access_log = /var/lib/varlatch/a/../../x\nroot_kek_file = /keys/k\n"} {
		if _, err := DeriveConfig(out, "/srv/data", "/srv/keys", "/srv/conf"); err == nil || !strings.Contains(err.Error(), "leads out of") {
			t.Errorf("%q: %v", out, err)
		}
	}
	if got, err := DeriveConfig("data_dir = /var/lib/varlatch/./db/..\nroot_kek_file = /keys/k\n", "/srv/data", "/srv/keys", "/srv/conf"); err != nil || !strings.Contains(got, "data_dir = /srv/data\n") {
		t.Errorf("a path that stays: %q %v", got, err)
	}
	if got, _ := DeriveConfig("data_dir = /var/lib/varlatch\nroot_kek_file = /keys/k\n", "/d", "/k", "/c"); strings.Count(got, "data_dir") != 1 {
		t.Errorf("data_dir twice: %s", got)
	}
}

// What PrepareImage refuses, and what it writes.
func TestPrepareImage(t *testing.T) {
	me := Owner{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
	dirs := func() (string, string, string) {
		root := t.TempDir()
		data, keys, confDir := filepath.Join(root, "data"), filepath.Join(root, "keys"), filepath.Join(root, "conf")
		for _, d := range []string{data, keys, confDir} {
			_ = os.Mkdir(d, 0o700)
		}
		_ = os.WriteFile(filepath.Join(confDir, "varlatchd.conf"), []byte("root_kek_file = /keys/root-kek\npublic_url = https://vault.example.test\n"), 0o644)
		return data, keys, filepath.Join(confDir, "varlatchd.conf")
	}
	digest := "sha256:" + hexOf(randomBytes(32))
	state := func(running bool) Ran {
		return Ran{Answer: []byte(fmt.Sprintf(`{"journal":null,"database":false,"dataDir":"/x","release":"0.50.0","publicUrl":"https://vault.example.test",`+
			`"listen":"127.0.0.1:8686","listenHttps":"","migrationGate":false,"running":%v}`, running))}
	}
	for _, c := range []struct {
		name    string
		ref     string
		user    Owner
		running bool
		mode    os.FileMode
		why     string
	}{
		{"not pinned", "ghcr.io/varlatch/varlatchd:0.50.0", me, false, 0o700, "is not pinned"},
		{"another release", "ghcr.io/varlatch/varlatchd:0.50.1@" + digest, me, false, 0o700, "is release 0.50.1; this host's varlatchd is 0.50.0"},
		{"another owner", "ghcr.io/varlatch/varlatchd:0.50.0@" + digest, Owner{UID: me.UID + 1, GID: me.GID}, false, 0o700, "chown"},
		{"writable by others", "ghcr.io/varlatch/varlatchd:0.50.0@" + digest, me, false, 0o777, "writable by others"},
		{"a service that serves", "ghcr.io/varlatch/varlatchd:0.50.0@" + digest, me, true, 0o700, "must be in setup mode"},
		{"ready", "ghcr.io/varlatch/varlatchd:0.50.0@" + digest, me, false, 0o700, ""},
		{"ready, a V tag", "ghcr.io/varlatch/varlatchd:V0.50.0@" + digest, me, false, 0o700, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			data, keys, conf := dirs()
			_ = os.Chmod(data, c.mode)
			run := &scripted{t: t, answers: map[string]Ran{"/usr/bin/varlatchd admin migrate state": state(c.running)}}
			img := &Image{Host: &Host{Varlatchd: "/usr/bin/varlatchd", Run: run}, Service: "varlatch-go", Ref: c.ref, DataDir: data, KeysDir: keys, ServiceConfig: conf, User: c.user}
			cleanup, err := PrepareImage(context.Background(), img, t.TempDir(), true)
			defer cleanup()
			if c.why == "" {
				b, rerr := os.ReadFile(img.Host.Config)
				if err != nil || rerr != nil || !strings.Contains(string(b), "root_kek_file = "+filepath.Join(keys, "root-kek")) || !strings.Contains(string(b), "data_dir = "+data) {
					t.Fatalf("%v %v %s", err, rerr, b)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.why) {
				t.Fatalf("%v, want %q", err, c.why)
			}
		})
	}
}

// --to-image's refusal names a reference by digest in its parts, never
// whole (no at-sign for the CLI's fail-safe to take for a password's), and
// does not show any other value (B3's run on the box read "varlatch
// migrate:[redacted]@sha256:<digest>", the reason gone).
func TestImageRefRefusal(t *testing.T) {
	digest := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct{ ref, want, hidden string }{
		{"127.0.0.1:32768/vl-rh/varlatchd@" + digest, "names image 127.0.0.1:32768/vl-rh/varlatchd, digest " + digest + ", and no tag", ""},
		{"ghcr.io/varlatch/varlatchd:0.50.0", "is not pinned: give the repository", "0.50.0"},
		{"https://user:s3cret@registry.example/r@" + digest, "the value given is not shown", "s3cret"},
		{"user:s3cret@registry.example/r@" + digest, "the value given is not shown", "s3cret"},
		{"registry.example/r@sha256:<digest>", "the value given is not shown", "registry.example"},
	} {
		err := refusedImageRef(c.ref)
		var re *ImageRefError
		if !errors.As(err, &re) || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "@") ||
			c.hidden != "" && strings.Contains(err.Error(), c.hidden) {
			t.Errorf("%q: %v; want %q, no at-sign, %q not shown", c.ref, err, c.want, c.hidden)
		}
	}
}

// The image's service through the engine: one stop for the operator's
// steps (start the service, move the domain), --resume until both are
// done, then switched and opened live (no stop or start). An abort while
// the service runs waits for it to be stopped, and is resumed as an undo.
func TestTheImagesSteps(t *testing.T) {
	w := newWorld(t)
	w.eng.Options.Ingress, w.eng.Options.TransferTimeout = Coolify, 4*time.Second
	w.tgt.human = true
	j, err := w.eng.Run(context.Background(), false)
	said := strings.Join(w.said, "\n")
	if !errors.Is(err, ErrAwaitingOperator) || j.Phase != Transfer || !strings.Contains(said, "step 1: in Coolify, move the domain") || !strings.Contains(said, "step 2: Start the Go service") {
		t.Fatalf("the stop: %+v %v\n%s", j, err, said)
	}
	// Not started yet: the same stop again.
	if _, err := w.eng.Resume(context.Background()); !errors.Is(err, ErrAwaitingOperator) {
		t.Fatalf("a resume before the start: %v", err)
	}
	w.tgt.running, w.prober.moved = true, true
	if j, err = w.eng.Resume(context.Background()); err != nil || j.Phase != Open || w.tgt.gate || !w.tgt.running {
		t.Fatalf("the resume: %+v %v", j, err)
	}
	for _, c := range w.tgt.calls {
		if c == "journal open" {
			t.Fatal("an image's open went through the offline journal, not the live open")
		}
	}

	w = newWorld(t)
	w.eng.Options.Ingress = Coolify
	w.tgt.human = true
	if _, err := w.eng.Run(context.Background(), false); !errors.Is(err, ErrAwaitingOperator) {
		t.Fatal(err)
	}
	w.tgt.running = true
	j, err = w.eng.Abort(context.Background())
	if err == nil || !strings.Contains(err.Error(), "undoing did not finish") || !j.Undoing || !strings.Contains(strings.Join(w.said, "\n"), "To undo, by hand: Stop the Go service") {
		t.Fatalf("an abort while the service runs: %+v %v", j, err)
	}
	w.tgt.running = false
	if j, err = w.eng.Resume(context.Background()); j.Phase != Released || err == nil || !strings.Contains(err.Error(), "reopened unchanged") {
		t.Fatalf("the resumed undo: %+v %v", j, err)
	}
}
