// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

func TestSetupBucket(t *testing.T) {
	skipOffUnix(t)
	h, said := newFakeHost(t), &recorder{}
	id, wrong, secret := rand.Text(), rand.Text(), rand.Text()
	var attempts atomic.Int32
	store := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "PUT" || !strings.HasPrefix(r.URL.Path, "/archives/production/bucket-test/") ||
			string(body) != "Varlatch setup upload test\n" || r.Header.Get("Content-MD5") == "" ||
			!strings.Contains(r.Header.Get("Authorization"), "Credential="+id+"/") {
			t.Error("expected a signed marker upload")
		}
		if _, err := os.Stat(h.Path(Journal)); !errors.Is(err, fs.ErrNotExist) {
			t.Error("saved the answers before the test upload succeeded")
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(403)
			fmt.Fprintf(w, "<Error><Code>SignatureDoesNotMatch</Code><Message>%s %s</Message></Error>", id, wrong)
		}
	}))
	defer store.Close()
	previous := http.DefaultTransport
	http.DefaultTransport = store.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	ask := &typing{lines: []string{"", "http://insecure.invalid", store.URL, "eu-west-1", "archives", store.URL, "eu-west-1", "archives"}}
	ask.picks = map[string][]int{"Where do backups go": {1}}
	keys := []string{id, wrong, id, secret}
	ask.secret = func(string) []byte {
		if len(keys) == 0 {
			t.Fatal("asked for another key")
		}
		k := keys[0]
		keys = keys[1:]
		return []byte(k)
	}
	o := Options{Host: h, Given: Answers{Ingress: Localhost, BackupDestination: "nightly"}, Ask: ask, Say: said.say, StopAfter: "answers"}
	stop := func() {
		t.Helper()
		if err := Run(t.Context(), o); !errors.Is(err, ErrStopped) {
			t.Fatal(err)
		}
	}
	noLeak := func() {
		t.Helper()
		raw, err := os.ReadFile(h.Path(Journal))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{id, wrong, secret} {
			if strings.Contains(string(raw)+strings.Join(said.lines, "\n"), k) {
				t.Fatal("bucket credentials reached output or the journal")
			}
		}
	}
	stop()
	noLeak()
	if out := strings.Join(said.lines, "\n"); !strings.Contains(out, "SignatureDoesNotMatch") || !strings.Contains(out, "check its ID and secret") || !strings.Contains(out, "write access only") {
		t.Fatal("missing advice or safe error detail")
	}
	// A file appears after the initial check. Resume even after only
	// the credentials were linked, without accepting the other file.
	o.StopAfter = "config"
	if err := os.WriteFile(h.Path(bucketDestinations), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), o); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("collision: %v", err)
	}
	if b, err := os.ReadFile(h.Path(bucketDestinations)); err != nil || string(b) != "mine" {
		t.Fatal("overwrote the existing file")
	}
	if err := os.Remove(h.Path(bucketDestinations)); err != nil {
		t.Fatal(err)
	}
	stop()
	noLeak()
	d, err := backup.ReadDestination(h.Path(bucketDestinations), "nightly")
	if err != nil || d.Endpoint != store.URL || d.Bucket != "archives" || d.Region != "eu-west-1" || d.Prefix != "production/" || !d.ForcePathStyle || d.WriteCredentialsFile != bucketCredentials {
		t.Fatalf("destination: %+v, %v", d, err)
	}
	k, err := backup.ReadCredentials(h.Path(bucketCredentials))
	if err != nil || k.AccessKeyID != id || k.SecretAccessKey != secret {
		t.Fatal("the service did not get the tested key")
	}
	for _, path := range []string{bucketDestinations, bucketCredentials} {
		st, err := os.Stat(h.Path(path))
		if err != nil || st.Mode().Perm() != 0o640 || h.chowns[path] != [2]int{0, 990} {
			t.Errorf("%s: wrong owner or mode", path)
		}
	}
	before := snapshot(t, h.root)
	stop()
	if !maps.Equal(before, snapshot(t, h.root)) || attempts.Load() != 2 {
		t.Fatal("rerun changed files or repeated the upload")
	}
}

func TestSetupBucketFile(t *testing.T) {
	skipOffUnix(t)
	h := newFakeHost(t)
	o := options(h, &recorder{}, t.TempDir())
	o.Given.Backups = "bucket"
	o.StopAfter = "config"
	if err := Run(t.Context(), o); !errors.Is(err, ErrNotAnswered) || !strings.Contains(err.Error(), "--backup-destinations-file") {
		t.Fatalf("without a terminal: %v", err)
	}
	if err := os.MkdirAll(h.Path(EtcDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.Path(bucketCredentials), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, h.root)
	o.Ask = &typing{lines: []string{""}}
	if err := Run(t.Context(), o); err == nil || !strings.Contains(err.Error(), bucketCredentials) || !maps.Equal(before, snapshot(t, h.root)) {
		t.Fatalf("existing key: %v", err)
	}
	if err := os.WriteFile(h.Path(bucketDestinations), []byte(`{"offsite":{"region":"us-east-1","bucket":"mine","writeCredentialsFile":"bucket-write.json"}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	o.Ask = &typing{lines: []string{bucketDestinations}}
	if err := Run(t.Context(), o); !errors.Is(err, ErrStopped) {
		t.Fatalf("existing path: %v", err)
	}
	files := snapshot(t, h.Path(EtcDir))
	o.Ask = nil
	o.Given.BackupDestinationsFile = bucketDestinations
	if err := Run(t.Context(), o); !errors.Is(err, ErrStopped) {
		t.Fatalf("flag: %v", err)
	}
	if !maps.Equal(files, snapshot(t, h.Path(EtcDir))) {
		t.Fatal("rerun with flags changed existing files")
	}
}
