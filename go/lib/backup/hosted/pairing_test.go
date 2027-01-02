// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// fakeService is a redemption endpoint with v1's rules for one code.
type fakeService struct {
	mu          sync.Mutex
	code        string
	redemption  string
	lastAttempt int64
	generation  int64
	redemptions int
	// refuse answers every redemption with this code; wrongAttempt
	// echoes another attempt.
	refuse       Code
	wrongAttempt bool
	srv          *httptest.Server
}

func newFakeService(t *testing.T) *fakeService {
	f := &fakeService{code: "vlbp_" + strings.Repeat("c", 26)}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeService) control(t *testing.T) *Control {
	pool := f.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c, err := NewControl(f.srv.URL, Options{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fakeService) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	refuse := func(code Code) {
		w.WriteHeader(e1[code].status)
		fmt.Fprintf(w, `{"error":{"code":%q,"message":"refused","requestId":"r"}}`, code)
	}
	if r.URL.Path != "/v1/pairings/redeem" || r.Header.Get("Authorization") != "" {
		refuse(ValidationFailed)
		return
	}
	var req RedeemRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil {
		refuse(ValidationFailed)
		return
	}
	f.redemptions++
	switch {
	case f.refuse != "":
		refuse(f.refuse)
		return
	case req.PairingCode != f.code, f.redemption != "" && f.redemption != req.RedemptionID:
		refuse(PairingInvalid)
		return
	case req.Attempt <= f.lastAttempt:
		refuse(PairingStaleAttempt)
		return
	}
	f.redemption, f.lastAttempt = req.RedemptionID, req.Attempt
	f.generation++
	attempt := req.Attempt
	if f.wrongAttempt {
		attempt++
	}
	fmt.Fprintf(w, `{"deliveryCredential":%q,"installationRef":"hbi_slotone","attempt":%d,"generation":%d,"repaired":false,"portalUrl":%q}`,
		fmt.Sprintf("vlbd_%043d", f.generation), attempt, f.generation, f.srv.URL+"/portal/hbi_slotone")
}

// fakeHost is a host on real files in a directory: the destinations
// file, and varlatchd.conf's two settings in memory.
type fakeHost struct {
	replicaCleaned int
	dir            string
	confFile       string
	confName       string
	activated      []bool
	detachErr      error
	detached       int
}

func (h *fakeHost) DestinationsFile() string { return filepath.Join(h.dir, "backup-destinations.json") }

// conf is the varlatchd.conf an unpair is bound to.
func (h *fakeHost) conf() string { return filepath.Join(h.dir, "varlatchd.conf") }

// install puts c at path through its trusted directory.
func install(t *testing.T, path string, c CredentialFile, mode os.FileMode) error {
	t.Helper()
	d, err := backup.OpenTrusted(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	return InstallCredentialFile(d, filepath.Base(path), c, mode, -1, func(string, backup.FileID) error { return nil })
}

func (h *fakeHost) read() *backup.Destinations {
	f, err := backup.ReadDestinations(h.DestinationsFile())
	if err != nil {
		f, _ = backup.ParseDestinations([]byte("{}"))
	}
	return f
}

func (h *fakeHost) Entry(name string) (*backup.HostedDestination, error) {
	f := h.read()
	if !f.Has(name) {
		return nil, nil
	}
	e, err := f.Hosted(name)
	return &e, err
}

func (h *fakeHost) Additional(name string) (bool, error) {
	f := h.read()
	return h.confFile != "" && f.Has(h.confName) && !f.IsHosted(h.confName) && h.confName != name, nil
}

func (h *fakeHost) Install(_ *backup.Dir, e backup.HostedDestination) error {
	f := h.read()
	f.Set(e)
	return os.WriteFile(h.DestinationsFile(), f.Marshal(), 0o640)
}

// unpairFake is the fake host as unpair sees it.
type unpairFake struct{ *fakeHost }

func (u unpairFake) Entry(file, name string) (*backup.HostedDestination, error) {
	if file != u.DestinationsFile() {
		return nil, fmt.Errorf("unpair read %s", file)
	}
	return u.fakeHost.Entry(name)
}

func (u unpairFake) Remove(r backup.DetachRecord) error {
	f := u.read()
	if changed, err := f.RemoveRecorded(r); err != nil || !changed {
		return err
	}
	return os.WriteFile(r.DestinationsFile, f.Marshal(), 0o640)
}

func (h *fakeHost) CleanReplica(backup.DetachRecord) error { h.replicaCleaned++; return nil }

func (h *fakeHost) Select(e backup.HostedDestination) error {
	h.confFile, h.confName = h.DestinationsFile(), e.Name
	return nil
}

func (h *fakeHost) Deselect(file, name string) (bool, error) {
	if h.confName != name || h.confFile == "" {
		return false, nil
	}
	if h.confFile != file {
		return false, backup.ErrDetachMismatch
	}
	h.confFile, h.confName = "", ""
	return true, nil
}

func (h *fakeHost) Activate(reload bool) (bool, error) {
	h.activated = append(h.activated, reload)
	return true, nil
}

func (h *fakeHost) Detach(backup.DetachRecord, bool) (UnpairCounts, error) {
	if h.detachErr != nil {
		return UnpairCounts{}, h.detachErr
	}
	h.detached++
	return UnpairCounts{Queued: 1}, nil
}

func pairOpts(t *testing.T, svc *fakeService, host *fakeHost) PairOptions {
	return PairOptions{
		StateDir: host.dir, Name: "hosted", Endpoint: svc.srv.URL, InstallationID: "inst_testinstallation", Release: "0.54.0",
		Code: func() ([]byte, error) { return []byte(svc.code), nil }, Control: svc.control(t), Host: host, Mode: 0o640, GID: -1,
	}
}

// credentialFiles are the credential files in dir.
func credentialFiles(t *testing.T, dir string) []string {
	m, err := filepath.Glob(filepath.Join(dir, "hosted-hosted.g*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// consistent checks the invariant every state keeps: the entry, when
// there is one, names a regular credential file bound to it.
func consistent(t *testing.T, host *fakeHost) {
	t.Helper()
	e, err := host.Entry("hosted")
	if err != nil {
		t.Fatal(err)
	}
	if e == nil {
		return
	}
	c, err := ReadCredentialFile(e.CredentialPath(host.DestinationsFile()))
	if err != nil {
		t.Fatalf("the entry names %s: %v", e.DeliveryCredentialFile, err)
	}
	if err := c.BoundTo(*e); err != nil {
		t.Fatalf("the entry's file is not bound to it: %v", err)
	}
}

func TestPairHostedOnly(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if res.Entry.Additional || host.confName != "hosted" || !slices.Equal(host.activated, []bool{true}) {
		t.Fatalf("hosted-only: additional %t, conf %q, activated %v", res.Entry.Additional, host.confName, host.activated)
	}
	files := credentialFiles(t, host.dir)
	if len(files) != 1 {
		t.Fatalf("credential files: %v", files)
	}
	info, _ := os.Stat(files[0])
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	c, _ := ReadCredentialFile(files[0])
	if c.Generation != 1 || c.InstallationRef != "hbi_slotone" || c.Pairing == "" {
		t.Fatalf("file: %+v", c)
	}
	if res.PortalURL != svc.srv.URL+"/portal/hbi_slotone" {
		t.Fatalf("portal %q", res.PortalURL)
	}
	consistent(t, host)
	if _, err := os.Stat(filepath.Join(host.dir, backup.PairingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the pending record is left")
	}
	// The pending record never held the code.
	raw, _ := os.ReadFile(host.DestinationsFile())
	if bytes.Contains(raw, []byte("vlbd_")) || bytes.Contains(raw, []byte(svc.code)) {
		t.Fatal("a secret is in the destinations file")
	}
}

func TestPairBesideS3KeepsTheBucketEntry(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	s3 := `{"bucket1": {"region":"region-1","bucket":"example-backups",  "writeCredentialsFile":"bucket1-write.json"}}`
	if err := os.WriteFile(host.DestinationsFile(), []byte(s3), 0o640); err != nil {
		t.Fatal(err)
	}
	host.confFile, host.confName = host.DestinationsFile(), "bucket1"
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Entry.Additional || host.confName != "bucket1" || !slices.Equal(host.activated, []bool{false}) {
		t.Fatalf("S3 and hosted: additional %t, conf %q, activated %v", res.Entry.Additional, host.confName, host.activated)
	}
	raw, _ := os.ReadFile(host.DestinationsFile())
	if !bytes.Contains(raw, []byte(`{"region":"region-1","bucket":"example-backups",  "writeCredentialsFile":"bucket1-write.json"}`)) {
		t.Fatalf("the bucket entry was rewritten:\n%s", raw)
	}
	// An older release's reading (ReadDestination's map of objects, the
	// named entry only) still finds the bucket.
	var all map[string]map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.ReadDestination(host.DestinationsFile(), "bucket1"); err != nil {
		t.Fatal(err)
	}
	sel, err := backup.ReadSelection(host.DestinationsFile(), "bucket1", "")
	if err != nil || sel.S3 == nil || sel.Additional == nil || sel.Additional.Name != "hosted" {
		t.Fatalf("selection %+v, %v", sel, err)
	}
}

func TestRePairWritesANewFileAndRemovesThePrevious(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	first := credentialFiles(t, host.dir)
	svc.code, svc.redemption, svc.lastAttempt = "vlbp_"+strings.Repeat("d", 26), "", 0
	res, err := Pair(context.Background(), pairOpts(t, svc, host))
	if err != nil {
		t.Fatal(err)
	}
	second := credentialFiles(t, host.dir)
	if len(second) != 1 || second[0] == first[0] || res.Generation != 2 {
		t.Fatalf("first %v, then %v, generation %d", first, second, res.Generation)
	}
	consistent(t, host)
}

// TestPairCrashTable stops pair after each step, checks
// every state lets a delivery use a matched pair, and that pair run again
// finishes, with exactly one credential file left.
func TestPairCrashTable(t *testing.T) {
	for _, layout := range []string{"hosted-only", "s3-and-hosted"} {
		for _, repair := range []bool{false, true} {
			for _, step := range []string{"record", "file", "switch", "select", "previous", "pending"} {
				t.Run(fmt.Sprintf("%s/repair=%t/%s", layout, repair, step), func(t *testing.T) {
					svc := newFakeService(t)
					host := &fakeHost{dir: t.TempDir()}
					if layout == "s3-and-hosted" {
						os.WriteFile(host.DestinationsFile(), []byte(`{"bucket1":{"region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`), 0o640)
						host.confFile, host.confName = host.DestinationsFile(), "bucket1"
					}
					if repair {
						if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
							t.Fatal(err)
						}
						// A re-pair is with a new Pairing Code.
						svc.code, svc.redemption, svc.lastAttempt = "vlbp_"+strings.Repeat("e", 26), "", 0
					}
					before := svc.redemptions
					o := pairOpts(t, svc, host)
					stop := errors.New("crash")
					o.after = func(s string) error {
						if s == step {
							return stop
						}
						return nil
					}
					if _, err := Pair(context.Background(), o); !errors.Is(err, stop) {
						t.Fatalf("pair: %v", err)
					}
					consistent(t, host)
					// Run again: it finishes. After the switch, no redemption.
					mid := svc.redemptions
					res, err := Pair(context.Background(), pairOpts(t, svc, host))
					if step == "pending" {
						// After step 6 only the activation was left, and the
						// code is spent: nothing is left to do but activate.
						if !Is(err, PairingInvalid) {
							t.Fatalf("after step 6: %v", err)
						}
						consistent(t, host)
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					switched := slices.Contains([]string{"switch", "select", "previous", "pending"}, step)
					if switched && svc.redemptions != mid {
						t.Fatalf("a resumed pairing after the switch redeemed again")
					}
					if !res.Resumed {
						t.Fatalf("not resumed")
					}
					consistent(t, host)
					if files := credentialFiles(t, host.dir); len(files) != 1 {
						t.Fatalf("credential files after resume: %v (redemptions %d to %d)", files, before, svc.redemptions)
					}
					if _, err := os.Stat(filepath.Join(host.dir, backup.PairingFile)); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("the pending record is left")
					}
					if layout == "hosted-only" && host.confName != "hosted" || layout != "hosted-only" && host.confName != "bucket1" {
						t.Fatalf("conf names %q", host.confName)
					}
				})
			}
		}
	}
}

func TestPairRefusalsKeepThePendingRecord(t *testing.T) {
	for _, code := range []Code{PairingInvalid, NotEntitled, PairingSuperseded} {
		t.Run(string(code), func(t *testing.T) {
			svc := newFakeService(t)
			svc.refuse = code
			host := &fakeHost{dir: t.TempDir()}
			_, err := Pair(context.Background(), pairOpts(t, svc, host))
			if !Is(err, code) {
				t.Fatalf("got %v", err)
			}
			if p, _ := ReadPending(filepath.Join(host.dir, backup.PairingFile)); p == nil || p.Attempt != 1 || p.Next != "" {
				t.Fatalf("pending %+v", p)
			}
			if len(credentialFiles(t, host.dir)) != 0 {
				t.Fatal("a file was written")
			}
			// The same code redeems once the service takes it (NOT_ENTITLED at
			// capacity: the code stays usable).
			svc.refuse = ""
			if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
				t.Fatal(err)
			}
			if p, _ := ReadPending(filepath.Join(host.dir, backup.PairingFile)); p != nil {
				t.Fatal("pending left")
			}
		})
	}
}

func TestPairInstallsOnlyTheAttemptSent(t *testing.T) {
	svc := newFakeService(t)
	svc.wrongAttempt = true
	host := &fakeHost{dir: t.TempDir()}
	_, err := Pair(context.Background(), pairOpts(t, svc, host))
	var f *Failure
	if !errors.As(err, &f) || f.Kind != KindMalformed {
		t.Fatalf("got %v", err)
	}
	if len(credentialFiles(t, host.dir)) != 0 {
		t.Fatal("an answer for another attempt was installed")
	}
}

func TestPairRefusedWhileUnpairUnfinished(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	os.WriteFile(filepath.Join(host.dir, backup.DetachFile), []byte(`{"name":"hosted","endpoint":"https://x.example","installationRef":"hbi_a","deliveryCredentialFile":"/nowhere"}`), 0o600)
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); !errors.Is(err, ErrDetachPending) {
		t.Fatalf("got %v", err)
	}
	if svc.redemptions != 0 {
		t.Fatal("redeemed")
	}
}

func TestInstallNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	c := CredentialFile{DeliveryCredential: "vlbd_" + strings.Repeat("a", 43), Endpoint: "https://backup.example.com", InstallationRef: "hbi_a", Generation: 1, Pairing: "p"}
	path := filepath.Join(dir, "hosted-hosted.g1.00000000.json")
	os.WriteFile(path, []byte("theirs"), 0o600)
	if err := install(t, path, c, 0o640); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "theirs" {
		t.Fatal("replaced")
	}
	link := filepath.Join(dir, "hosted-hosted.g1.11111111.json")
	os.Symlink(filepath.Join(dir, "target"), link)
	if err := install(t, link, c, 0o640); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("through a link: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "target")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written through a link")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

func TestOwnershipIsInTheFile(t *testing.T) {
	dir := t.TempDir()
	c := CredentialFile{DeliveryCredential: "vlbd_" + strings.Repeat("a", 43), Endpoint: "https://backup.example.com", InstallationRef: "hbi_a", Generation: 1, Pairing: "mine"}
	path := filepath.Join(dir, "f.json")
	if err := install(t, path, c, 0o600); err != nil {
		t.Fatal(err)
	}
	if !OwnedByPairing(path, "mine") || OwnedByPairing(path, "theirs") {
		t.Fatal("ownership by redemption")
	}
	if !OwnedByIdentity(path, "https://backup.example.com", "hbi_a") || OwnedByIdentity(path, "https://backup.example.com", "hbi_b") {
		t.Fatal("ownership by identity")
	}
	link := filepath.Join(dir, "link.json")
	os.Symlink(path, link)
	if OwnedByPairing(link, "mine") || OwnedByIdentity(link, "https://backup.example.com", "hbi_a") {
		t.Fatal("a link is never owned")
	}
}

func TestCredentialBinding(t *testing.T) {
	c := CredentialFile{Endpoint: "https://Backup.Example.com:443/", InstallationRef: "hbi_a"}
	h := backup.HostedDestination{Endpoint: "https://backup.example.com", InstallationRef: "hbi_a"}
	if err := c.BoundTo(h); err != nil {
		t.Fatalf("same origin refused: %v", err)
	}
	for _, other := range []backup.HostedDestination{
		{Endpoint: "https://backup.example.net", InstallationRef: "hbi_a"},
		{Endpoint: "https://backup.example.com:8443", InstallationRef: "hbi_a"},
		{Endpoint: "https://backup.example.com", InstallationRef: "hbi_b"},
	} {
		if !errors.Is(c.BoundTo(other), ErrCredentialMismatch) {
			t.Errorf("bound to %+v", other)
		}
	}
}

func TestCredentialOut(t *testing.T) {
	svc := newFakeService(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "hosted-backup.json")
	o := PairOptions{StateDir: dir, Name: "hosted", Endpoint: svc.srv.URL, InstallationID: "inst_testinstallation", Release: "0.54.0",
		Code: func() ([]byte, error) { return []byte(svc.code), nil }, Control: svc.control(t), CredentialOut: out, Mode: 0o600, GID: -1}
	res, err := Pair(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 || res.Entry.InstallationRef != "hbi_slotone" {
		t.Fatalf("out %v %v %+v", info, err, res.Entry)
	}
	// Never over another file.
	if _, err := Pair(context.Background(), o); err == nil {
		t.Fatal("wrote over the existing file")
	}
}

// TestUnpairCrashTable stops unpair after each step, checks no delivery
// could select the destination from then on, and that unpair run again
// finishes.
func TestUnpairCrashTable(t *testing.T) {
	for _, layout := range []string{"hosted-only", "s3-and-hosted"} {
		for _, step := range []string{"record", "deselect", "detach", "entry", "file", "replica"} {
			t.Run(layout+"/"+step, func(t *testing.T) {
				svc := newFakeService(t)
				host := &fakeHost{dir: t.TempDir()}
				if layout == "s3-and-hosted" {
					os.WriteFile(host.DestinationsFile(), []byte(`{"bucket1":{"region":"r","bucket":"b","writeCredentialsFile":"k.json"}}`), 0o640)
					host.confFile, host.confName = host.DestinationsFile(), "bucket1"
				}
				if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
					t.Fatal(err)
				}
				stop := errors.New("crash")
				_, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, func(s string) error {
					if s == step {
						return stop
					}
					return nil
				})
				if !errors.Is(err, stop) {
					t.Fatalf("unpair: %v", err)
				}
				// From the record on, the selection leaves the destination out.
				if sel, err := backup.ReadSelection(host.DestinationsFile(), map[bool]string{true: "hosted", false: "bucket1"}[layout == "hosted-only"], ""); err == nil {
					if sel.Additional != nil || sel.Hosted != nil {
						t.Fatalf("still selected after %s: %+v", step, sel)
					}
				}
				if _, err := Pair(context.Background(), pairOpts(t, svc, host)); !errors.Is(err, ErrDetachPending) {
					t.Fatalf("pair during an unfinished unpair: %v", err)
				}
				res, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !res.Resumed || host.replicaCleaned == 0 {
					t.Fatalf("resumed %v, replication cleaned %d times", res.Resumed, host.replicaCleaned)
				}
				if len(credentialFiles(t, host.dir)) != 0 {
					t.Fatal("the credential file is left")
				}
				if e, _ := host.Entry("hosted"); e != nil {
					t.Fatal("the entry is left")
				}
				if _, err := os.Stat(filepath.Join(host.dir, backup.DetachFile)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("the detach record is left")
				}
				if layout == "hosted-only" && host.confName != "" || layout != "hosted-only" && host.confName != "bucket1" {
					t.Fatalf("conf names %q", host.confName)
				}
			})
		}
	}
}

// TestUnpairStopsWhenTheDaemonDoesNotDetach: a running varlatchd that does
// not answer may still be delivering with the credential, so nothing is
// removed.
func TestUnpairStopsWhenTheDaemonDoesNotDetach(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	host.detachErr = errors.New("the control socket gave no answer")
	_, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil)
	if err == nil {
		t.Fatal("unpair went on")
	}
	// The detach record is written, so never "nothing was changed"; it says
	// the state and how to resume, as status does.
	if msg := err.Error(); strings.Contains(msg, "nothing was changed") || !strings.Contains(msg, "unpair of hosted is unfinished") ||
		!strings.Contains(msg, "the control socket gave no answer") || !strings.Contains(msg, "unpair --name hosted again to resume it") {
		t.Fatalf("the error text: %v", err)
	}
	if w := UnfinishedUnpair(host.dir); !strings.Contains(w, "unpair of the hosted destination hosted is unfinished") {
		t.Fatalf("the unfinished unpair is not said: %q", w)
	}
	if e, _ := host.Entry("hosted"); e == nil || len(credentialFiles(t, host.dir)) != 1 {
		t.Fatal("something was removed")
	}
	host.detachErr = nil
	if _, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil); err != nil {
		t.Fatal(err)
	}
	if w := UnfinishedUnpair(host.dir); w != "" {
		t.Fatalf("a finished unpair is said unfinished: %q", w)
	}
}

// TestUnpairRemovesOnlyItsOwnFile: a file at the recorded name that is not
// bound to the destination is left alone.
func TestUnpairRemovesOnlyItsOwnFile(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	path := credentialFiles(t, host.dir)[0]
	os.Remove(path)
	os.WriteFile(path, []byte(`{"not":"ours"}`), 0o640)
	res, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil)
	if err != nil || res.Left != path {
		t.Fatalf("left %q, %v", res.Left, err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, []byte(`{"not":"ours"}`)) {
		t.Fatal("removed")
	}
}

var _ = io.Discard

// TestUnpairResumeRemovesACustomCredentialPath: an entry whose credential
// file is at a custom path, unpair stopped once the entry is gone; run
// again, it removes the file by the name the detach record kept.
func TestUnpairResumeRemovesACustomCredentialPath(t *testing.T) {
	svc := newFakeService(t)
	host := &fakeHost{dir: t.TempDir()}
	if _, err := Pair(context.Background(), pairOpts(t, svc, host)); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(t.TempDir(), "elsewhere", "credential.json")
	os.MkdirAll(filepath.Dir(custom), 0o700)
	if err := os.Rename(credentialFiles(t, host.dir)[0], custom); err != nil {
		t.Fatal(err)
	}
	e, _ := host.Entry("hosted")
	e.DeliveryCredentialFile = custom
	if err := host.Install(nil, *e); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("crash")
	if _, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, func(s string) error {
		if s == "entry" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if e, _ := host.Entry("hosted"); e != nil {
		t.Fatal("the entry is still there")
	}
	if _, err := Unpair(host.dir, host.conf(), "hosted", unpairFake{host}, -1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(custom); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the custom credential file is left")
	}
}
