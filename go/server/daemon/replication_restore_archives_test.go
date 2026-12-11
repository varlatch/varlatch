// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/backups"
)

// storedArchive is one archive in the fake store. Its age is what the store
// says, whatever the archive itself says.
type storedArchive struct {
	id      string
	raw     []byte
	age     time.Duration
	missing bool
}

// archiveStore serves archives as an S3 bucket read with the Archive Read Key
// and records the IDs it served.
type archiveStore struct {
	list  []storedArchive
	reads []string
	bytes int
}

func (s *archiveStore) serve(t *testing.T, slot string) *httptest.Server {
	now := time.Now().UTC()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Has("versions") {
			io.WriteString(w, "<ListVersionsResult><IsTruncated>false</IsTruncated>")
			for _, a := range s.list {
				fmt.Fprintf(w, "<Version><Key>%s/%s.vltbak</Key><VersionId>v1</VersionId><Size>%d</Size><LastModified>%s</LastModified></Version>",
					slot, a.id, len(a.raw), now.Add(-a.age).Format(time.RFC3339))
			}
			io.WriteString(w, "</ListVersionsResult>")
			return
		}
		if q.Has("retention") {
			// One date for all: the lock doesn't say which is newest.
			fmt.Fprintf(w, "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>", now.Add(90*24*time.Hour).Format(time.RFC3339))
			return
		}
		for _, a := range s.list {
			if r.URL.Path != "/archives/"+slot+"/"+a.id+".vltbak" {
				continue
			}
			s.reads = append(s.reads, a.id)
			if a.missing {
				break
			}
			s.bytes += len(a.raw)
			w.Header().Set("X-Amz-Version-Id", "v1")
			w.Header().Set("Content-Length", fmt.Sprint(len(a.raw)))
			w.Write(a.raw)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestHostedRestoreDownloadsTheNewestArchiveOnly(t *testing.T) {
	extra := bekConf(t, t.TempDir())
	in := newInstall(t, extra)
	run := start(t, in)
	var made []storedArchive
	for range 4 {
		// An audited change, so each archive holds more history than the last.
		code, _, errOut := runAdmin(t, "bootstrap", "--cli-credential", "--config", in.conf)
		if code != ExitOK {
			identity := regexp.MustCompile(`idn_[0-9a-z]+`).FindString(errOut)
			code, _, errOut = runAdmin(t, "recover", "--identity", identity, "--config", in.conf)
		}
		if code != ExitOK {
			t.Fatalf("no change: %d %q", code, errOut)
		}
		_, out, errOut := runAdmin(t, "backup", "run", "--json", "--config", in.conf)
		var r struct {
			ArchiveID string `json:"archiveId"`
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil || r.ArchiveID == "" {
			t.Fatalf("backup run: %q %q", out, errOut)
		}
		raw, err := os.ReadFile(filepath.Join(in.data, backups.Dir, r.ArchiveID+".vltbak"))
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, storedArchive{id: r.ArchiveID, raw: raw})
	}
	run.stop(t)
	installation := installationOf(t, in)

	const day = 24 * time.Hour
	// Oldest first: made[3] is the newest.
	ages := func(age ...time.Duration) []storedArchive {
		list := slices.Clone(made)
		for i := range list {
			list[i].age = age[i]
		}
		return list
	}
	damaged := func(a *storedArchive) {
		a.raw = slices.Clone(a.raw)
		a.raw[len(a.raw)/2] ^= 1
	}
	for _, c := range []struct {
		name  string
		list  func() []storedArchive
		reads []int
		take  int
		says  string
	}{
		{"newest only", func() []storedArchive { return ages(3*day, 2*day, day, 0) }, []int{3}, 3, "Did not download 3 archives. They were delivered before archive " + made[3].id},
		{"the newest is gone", func() []storedArchive {
			l := ages(3*day, 2*day, day, 0)
			l[3].missing = true
			return l
		}, []int{3, 2}, 2, "Archive " + made[3].id + " could not be downloaded"},
		{"the newest is damaged", func() []storedArchive {
			l := ages(3*day, 2*day, day, 0)
			damaged(&l[3])
			return l
		}, []int{3, 2}, 2, "Skipped 1 copies that could not be verified."},
		{"the two newest are unusable", func() []storedArchive {
			l := ages(3*day, 2*day, day, 0)
			l[3].missing = true
			damaged(&l[2])
			return l
		}, []int{3, 2, 1}, 1, "Did not download 1 archive (" + made[0].id + ")"},
		// The listing says the oldest is the newest. It opens as made just
		// now, so one delivered since is fetched as well.
		{"a listing in the wrong order", func() []storedArchive { return ages(0, 2*day, day, time.Minute) }, []int{0, 3}, 3, "Did not download 2 archives"},
		{"one newer than the host's clock explains", func() []storedArchive { return ages(0, time.Minute, 2*time.Minute, 3*time.Minute) }, []int{0, 1, 2, 3}, 3, "Chose the archive"},
	} {
		t.Run(c.name, func(t *testing.T) {
			slot := "hbi_newestarchive"
			store := &archiveStore{list: c.list()}
			srv := store.serve(t, slot)
			old := hostedRestoreProvider
			hostedRestoreProvider = func(pin backup.ArchiveStore, key *hosted.ReadKey, slot, id string, opts hosted.ProviderOptions) (*hosted.Provider, error) {
				opts.Storage.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
				return hosted.NewProvider(pin, key, slot, id, opts)
			}
			defer func() { hostedRestoreProvider = old }()
			doc, err := json.Marshal(map[string]any{
				"version": 1, "kind": hosted.ReadKeyKind, "installationId": installation,
				"slot": slot, "prefix": slot + "/", "endpoint": srv.URL, "region": "us-east-1", "bucket": "archives",
				"accessKeyId": "test-" + rand.Text(), "secretAccessKey": rand.Text(),
			})
			if err != nil {
				t.Fatal(err)
			}
			key := filepath.Join(t.TempDir(), "read-key.json")
			if err := os.WriteFile(key, doc, 0o600); err != nil {
				t.Fatal(err)
			}
			dest := newInstall(t, extra)
			dest.kekFile = in.kekFile
			dest.write(t, extra)
			code, out, errOut := runAdmin(t, "backup", "restore", "--from", "archive", "--read-key-file", key,
				"--archive-store", srv.URL+",us-east-1,archives", "--storage-allow", "127.0.0.1/32", "--config", dest.conf)
			var want []string
			for _, i := range c.reads {
				want = append(want, made[i].id)
			}
			t.Logf("downloaded %d archives, %d bytes", len(store.reads), store.bytes)
			if code != ExitOK || !slices.Equal(store.reads, want) {
				t.Fatalf("restore = (%d, %q, %q)\nread %v\nwant %v", code, out, errOut, store.reads, want)
			}
			if hold, err := backup.ReadHold(dest.data); err != nil || hold == nil || hold.ArchiveID != made[c.take].id {
				t.Fatalf("restored %+v, %v, want %s", hold, err, made[c.take].id)
			}
			if !strings.Contains(out, c.says) {
				t.Fatalf("output %q does not say %q", out, c.says)
			}
			if _, err := os.Stat(filepath.Join(dest.data, backup.RestoreDownloadWork)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the downloads were left behind: %v", err)
			}
		})
	}
}

func TestArchiveSupply(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	verified := func(h int) *backup.Manifest {
		return &backup.Manifest{ArchiveID: "verified", CreatedAt: hosted.FormatTimestamp(at(h))}
	}
	gone := &hosted.ProviderError{Step: "the archive's read", Reason: hosted.ReasonNotFound}
	revoked := hosted.ReadFailure(&hosted.Failure{Kind: hosted.KindError, Code: hosted.CredentialRevoked})
	busy := &hosted.Failure{Kind: hosted.KindRetry, Status: 429}
	refused := &hosted.ProviderError{Step: "the archive's read", Reason: hosted.ReasonRefused}
	other := &hosted.ProviderError{Step: "the archive's read", Reason: hosted.ReasonMalformed + " (another version)"}
	broken := &hosted.ProviderError{Step: "the archive's read", Reason: hosted.ReasonMalformed}
	disk := fmt.Errorf("the download could not be written: %w", syscall.EIO)
	type entry struct {
		id   string
		when time.Time
		size int64
		err  error
	}
	for _, c := range []struct {
		name     string
		list     []entry
		pending  string
		verified *backup.Manifest
		want     string
		err      error
	}{
		{"nothing verified takes all, newest first", []entry{{id: "a", when: at(1)}, {id: "c", when: at(3)}, {id: "b", when: at(2)}}, "", nil, "c b a", nil},
		{"delivered before the verified was made", []entry{{id: "a", when: at(1)}, {id: "b", when: at(30)}}, "", verified(24), "b", nil},
		{"within the clocks' slack", []entry{{id: "a", when: at(12)}, {id: "b", when: at(12).Add(-time.Millisecond)}}, "", verified(24), "a", nil},
		{"an unknown time is never older", []entry{{id: "a"}, {id: "b", when: at(1)}}, "", verified(24), "a", nil},
		{"a verified time that can't be read", []entry{{id: "a", when: at(1)}}, "", &backup.Manifest{CreatedAt: "x"}, "a", nil},
		{"only the pending one", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9)}}, "a", nil, "a", nil},
		{"the pending one is gone", []entry{{id: "b", when: at(9)}}, "a", nil, "", nil},
		{"too large goes on", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), size: 1 << 50}}, "", nil, "a", nil},
		{"unavailable goes on", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: gone}}, "", nil, "a", nil},
		{"another version goes on", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: other}}, "", nil, "a", nil},
		{"a server error stops", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: broken}}, "", nil, "", broken},
		{"a revoked credential stops", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: revoked}}, "", nil, "", revoked},
		{"a busy service stops", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: busy}}, "", nil, "", busy},
		{"storage that refuses stops", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: refused}}, "", nil, "", refused},
		{"this host's disk stops", []entry{{id: "a", when: at(1)}, {id: "b", when: at(9), err: disk}}, "", nil, "", disk},
	} {
		t.Run(c.name, func(t *testing.T) {
			var list []remoteArchive
			var fetched []string
			for _, e := range c.list {
				list = append(list, remoteArchive{e.id, max(e.size, 1), e.when, func(context.Context, string) error {
					if e.err == nil {
						fetched = append(fetched, e.id)
					}
					return e.err
				}})
			}
			budget := &restoreStageBudget{freeSpace: func(string) (int64, error) { return 1 << 40, nil }}
			s := newArchiveSupply(list, t.TempDir(), c.pending, io.Discard, budget)
			var err error
			for {
				var path string
				if path, err = s.next(t.Context(), c.verified); path == "" || err != nil {
					break
				}
			}
			if got := strings.Join(fetched, " "); got != c.want || !errors.Is(err, c.err) {
				t.Fatalf("fetched %q, %v; want %q, %v", got, err, c.want, c.err)
			}
		})
	}
	t.Run("a cancelled restore stops", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		s := newArchiveSupply([]remoteArchive{{"a", 1, at(1), func(context.Context, string) error { cancel(); return gone }}}, t.TempDir(), "", io.Discard, &restoreStageBudget{})
		if _, err := s.next(ctx, nil); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
	t.Run("it says what it left out", func(t *testing.T) {
		var out bytes.Buffer
		s := newArchiveSupply([]remoteArchive{{"a", 1, at(1), nil}, {"b", 1, at(2), nil}}, t.TempDir(), "", &out, &restoreStageBudget{})
		if path, err := s.next(t.Context(), verified(30)); path != "" || err != nil {
			t.Fatal(path, err)
		}
		s.report()
		if out.String() != "Did not download 2 archives. They were delivered before archive verified, which verified, was made.\n" {
			t.Fatal(out.String())
		}
	})
}

func TestTokenArchivesCarryTheServicesTimes(t *testing.T) {
	ids := []string{"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/archives" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var rows []any
		for i, id := range ids {
			rows = append(rows, map[string]any{"archiveId": id, "confirmed": map[string]any{"versionId": "v", "size": 2000 + i,
				"sha256": strings.Repeat("a", 64), "deliveredAt": fmt.Sprintf("2026-12-0%dT12:00:00.000Z", i+1), "retainUntil": "2027-03-01T12:00:00.000Z"}})
		}
		json.NewEncoder(w).Encode(map[string]any{"archives": rows, "nextCursor": nil})
	}))
	defer srv.Close()
	control, err := hosted.NewControl(srv.URL, hosted.Options{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	defer control.CloseIdle()
	_, token := tokenFile(t, t.TempDir())
	credential, err := hosted.ParseReadCredential("token", []byte(token))
	if err != nil {
		t.Fatal(err)
	}
	list, err := tokenArchives(t.Context(), hosted.Retrieval{Control: control, Credential: credential})
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	for i, a := range list {
		if a.id != ids[i] || a.size != int64(2000+i) || !a.delivered.Equal(time.Date(2026, 12, i+1, 12, 0, 0, 0, time.UTC)) {
			t.Errorf("%+v", a)
		}
	}
}
