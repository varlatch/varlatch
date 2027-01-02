// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	s3Entry1     = `{"region":"region-1","bucket":"example-backups","writeCredentialsFile":"bucket1-write.json"}`
	hostedFields = `"endpoint":"https://backup.example.com","installationId":"inst_abc","installationRef":"hbi_abc","deliveryCredentialFile":"hosted-hosted.g1.0a0b0c0d.json"`
)

func hostedEntry(extra string) string { return `{"kind":"hosted"` + extra + `,` + hostedFields + `}` }

// oldReadDestination is an older release's reading (main 001f098c): the
// whole file as a map of objects, then the named entry only.
func oldReadDestination(raw []byte, name string) (map[string]any, error) {
	var all map[string]map[string]any
	if err := decodeStrict(raw, &all); err != nil {
		return nil, err
	}
	o, ok := all[name]
	if !ok {
		return nil, errors.New("no destination")
	}
	for k := range o {
		if !strings.Contains(" endpoint region bucket prefix writeCredentialsFile forcePathStyle ", " "+k+" ") {
			return nil, errors.New("The destination has an unknown setting " + k)
		}
	}
	return o, nil
}

func TestLayouts(t *testing.T) {
	cases := []struct {
		name, file, named string
		s3, hosted, extra bool
		err               string
	}{
		{name: "S3 only", file: `{"bucket1":` + s3Entry1 + `}`, named: "bucket1", s3: true},
		{name: "S3 and hosted", file: `{"bucket1":` + s3Entry1 + `,"hosted":` + hostedEntry(`,"additional":true`) + `}`, named: "bucket1", s3: true, extra: true},
		{name: "hosted only", file: `{"hosted":` + hostedEntry("") + `}`, named: "hosted", hosted: true},
		{name: "two additional entries", file: `{"bucket1":` + s3Entry1 + `,"h1":` + hostedEntry(`,"additional":true`) + `,"h2":` + hostedEntry(`,"additional":true`) + `}`, named: "bucket1", err: "More than one"},
		{name: "an additional S3 entry", file: `{"bucket1":` + s3Entry1 + `,"b3":{"additional":true,"region":"r","bucket":"b","writeCredentialsFile":"k"}}`, named: "bucket1", err: "only a hosted destination"},
		{name: "the named entry marked additional", file: `{"hosted":` + hostedEntry(`,"additional":true`) + `}`, named: "hosted", err: "named by backup_destination and marked additional"},
		{name: "a duplicate name", file: `{"bucket1":` + s3Entry1 + `,"bucket1":` + s3Entry1 + `}`, named: "bucket1", err: "twice"},
		{name: "a duplicate name inside an entry", file: `{"bucket1":{"region":"a","region":"b","bucket":"b","writeCredentialsFile":"k"}}`, named: "bucket1", err: "twice"},
		{name: "a non-object member", file: `{"bucket1":` + s3Entry1 + `,"x":[]}`, named: "bucket1", err: "not valid"},
		{name: "an unknown hosted member", file: `{"hosted":{"kind":"hosted","color":"red",` + hostedFields + `}}`, named: "hosted", err: "unknown setting color"},
		{name: "a hosted endpoint over http", file: `{"hosted":{"kind":"hosted",` + strings.Replace(hostedFields, "https://", "http://", 1) + `}}`, named: "hosted", err: "endpoint"},
		{name: "a hosted endpoint with a path", file: `{"hosted":{"kind":"hosted",` + strings.Replace(hostedFields, ".com\"", ".com/v1\"", 1) + `}}`, named: "hosted", err: "endpoint"},
		{name: "an S3 entry with kind s3", file: `{"bucket1":{"kind":"s3","region":"r","bucket":"b","writeCredentialsFile":"k"}}`, named: "bucket1", err: "kind"},
		{name: "no entry of that name", file: `{"bucket1":` + s3Entry1 + `}`, named: "offsite", err: "No destination named offsite"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, err := ParseDestinations([]byte(c.file))
			var sel Selection
			if err == nil {
				sel, err = f.Select(c.named, nil)
			}
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("got %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (sel.S3 != nil) != c.s3 || (sel.Hosted != nil) != c.hosted || (sel.Additional != nil) != c.extra {
				t.Fatalf("selection %+v", sel)
			}
		})
	}
}

// TestOlderReleaseReadsTheBucket: in the S3-and-hosted layout an older
// release decodes the file and reads its named bucket; in the hosted-only
// layout it refuses the named entry (an upload fails; it still starts).
func TestOlderReleaseReadsTheBucket(t *testing.T) {
	f, _ := ParseDestinations([]byte(`{"bucket1":` + s3Entry1 + `}`))
	f.Set(HostedDestination{Name: "hosted", Additional: true, Endpoint: "https://backup.example.com", InstallationID: "inst_abc", InstallationRef: "hbi_abc", DeliveryCredentialFile: "c.json"})
	raw := f.Marshal()
	if _, err := oldReadDestination(raw, "bucket1"); err != nil {
		t.Fatalf("an older release: %v\n%s", err, raw)
	}
	if _, err := oldReadDestination(raw, "hosted"); err == nil || !strings.Contains(err.Error(), "unknown setting") {
		t.Fatalf("an older release reading the hosted entry: %v", err)
	}
	// Every top-level member is an object, and the bucket's bytes are kept.
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil || string(all["bucket1"]) != s3Entry1 {
		t.Fatalf("%s", raw)
	}
	if strings.Contains(string(all["bucket1"]), "kind") {
		t.Fatal("a kind was added to the bucket entry")
	}
}

func TestDetachRecordDeselects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backup-destinations.json")
	os.WriteFile(path, []byte(`{"bucket1":`+s3Entry1+`,"hosted":`+hostedEntry(`,"additional":true`)+`}`), 0o640)
	sel, err := ReadSelection(path, "bucket1", "")
	if err != nil || sel.Additional == nil {
		t.Fatalf("%+v %v", sel, err)
	}
	for _, rec := range []string{
		`{"name":"hosted","endpoint":"https://elsewhere.example","installationRef":"hbi_x","deliveryCredentialFile":"/x"}`,
		`{"name":"renamed","endpoint":"https://backup.example.com","installationRef":"hbi_abc","deliveryCredentialFile":"/x"}`,
	} {
		os.WriteFile(filepath.Join(dir, DetachFile), []byte(rec), 0o640)
		sel, err = ReadSelection(path, "bucket1", "")
		if err != nil || sel.Additional != nil || sel.Detached != "hosted" || sel.S3 == nil {
			t.Fatalf("with %s: %+v %v", rec, sel, err)
		}
	}
	// A record that cannot be read stops the selection rather than ignoring
	// it.
	os.WriteFile(filepath.Join(dir, DetachFile), []byte(`{`), 0o640)
	if _, err := ReadSelection(path, "bucket1", ""); err == nil {
		t.Fatal("an unreadable detach record was ignored")
	}
}

func TestReadDestinationRefusesHostedAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "d.json")
	os.WriteFile(path, []byte(`{"hosted":`+hostedEntry("")+`}`), 0o640)
	var h *HostedNamedError
	if _, err := ReadDestination(path, "hosted"); !errors.As(err, &h) {
		t.Fatalf("got %v", err)
	}
	os.WriteFile(path, []byte(`{"bucket1":`+s3Entry1+`,"bucket1":{"region":"x","bucket":"evil","writeCredentialsFile":"k"}}`), 0o640)
	if _, err := ReadDestination(path, "bucket1"); !errors.Is(err, ErrDuplicateDestination) {
		t.Fatalf("got %v", err)
	}
}

func TestHTTPSOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://backup.varlatch.com": "https://backup.varlatch.com", "https://Backup.Varlatch.com:443/": "https://backup.varlatch.com",
		"https://127.0.0.1:8443": "https://127.0.0.1:8443", "https://[::1]:8443": "https://[::1]:8443",
	} {
		if got, err := HTTPSOrigin(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"http://backup.varlatch.com", "https://user@backup.varlatch.com", "https://backup.varlatch.com/v1", "https://backup.varlatch.com?x", "https://backup.varlatch.com#f", "https://", "backup.varlatch.com"} {
		if _, err := HTTPSOrigin(in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

// The default service's archive store is built in; any other service's is
// the operator's to pin.
func TestDefaultArchiveStore(t *testing.T) {
	a := DefaultArchiveStore(DefaultHostedEndpoint)
	if a == nil || *a != (ArchiveStore{Endpoint: "https://s3.eu-central-003.backblazeb2.com", Region: "eu-central-003", Bucket: "varlatch-archives"}) {
		t.Fatalf("got %+v", a)
	}
	if origin, err := HTTPSOrigin(a.Endpoint); err != nil || origin != a.Endpoint {
		t.Fatalf("not an origin: %q %v", origin, err)
	}
	if a := DefaultArchiveStore("https://backup.example.com"); a != nil {
		t.Fatalf("another service: %+v", a)
	}
}

func TestIdentityKey(t *testing.T) {
	h := HostedDestination{Endpoint: "https://Backup.Example.com:443", InstallationRef: "hbi_abc"}
	k := h.IdentityKey()
	if len(k) != 16 || k != IdentityKey("https://backup.example.com", "hbi_abc") || k == IdentityKey("https://backup.example.com", "hbi_abd") {
		t.Fatalf("key %q", k)
	}
}

// An unpair removes the entry at its recorded name only while it is the
// destination it recorded.
func TestRemoveRecorded(t *testing.T) {
	read := func() *Destinations {
		f, err := ParseDestinations([]byte(`{"hosted":` + hostedEntry("") + `,"bucket1":` + s3Entry1 + `}`))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	rec := DetachRecord{Name: "hosted", Endpoint: "https://backup.example.com", InstallationRef: "hbi_abc"}
	for _, r := range []DetachRecord{
		{Name: "hosted", Endpoint: "https://backup.example.com", InstallationRef: "hbi_other"},
		{Name: "hosted", Endpoint: "https://elsewhere.example.com", InstallationRef: "hbi_abc"},
		{Name: "bucket1", Endpoint: rec.Endpoint, InstallationRef: rec.InstallationRef},
	} {
		f := read()
		if removed, err := f.RemoveRecorded(r); removed || !errors.Is(err, ErrDetachMismatch) || !f.Has(r.Name) {
			t.Errorf("%+v: removed %t, %v", r, removed, err)
		}
	}
	f := read()
	if removed, err := f.RemoveRecorded(rec); !removed || err != nil || f.Has("hosted") || !f.Has("bucket1") {
		t.Fatalf("the recorded entry: removed %t, %v", removed, err)
	}
	if removed, err := f.RemoveRecorded(rec); removed || err != nil {
		t.Fatalf("no entry: removed %t, %v", removed, err)
	}
}
