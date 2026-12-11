// SPDX-License-Identifier: AGPL-3.0-or-later

package watcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/watch"
)

// testRef is an installation reference of the service's form.
var testRef = "hbi_" + strings.Repeat("q", 26)

// asRoot makes the test's user stand for root in the credential file's
// read (TrustedUID), as a host's root-owned files are.
func asRoot(t *testing.T) {
	t.Helper()
	prev := TrustedUID
	uid := os.Geteuid()
	TrustedUID = func() int { return uid }
	t.Cleanup(func() { TrustedUID = prev })
}

func pairClient(t *testing.T, f *fakeWatcher) *watch.Client {
	t.Helper()
	c, err := watch.NewClient(f.srv.URL, f.client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func redeemed(f *fakeWatcher, r watch.Redemption) string {
	return fmt.Sprintf(`{"watcherCredential":%q,"installationRef":%q,"attempt":%d,"generation":2,"repaired":false,"portalUrl":"https://portal.example/portal/%s"}`, f.credential, testRef, r.Attempt, testRef)
}

// pendingPath is code's pending record in dir.
func pendingPath(dir string, code []byte) string {
	sum := sha256.Sum256(bytes.TrimSpace(code))
	return filepath.Join(dir, pendingName(hex.EncodeToString(sum[:])))
}

// TestPairLostAnswer: an attempt whose answer was lost is sent again with
// the same redemption ID and a higher attempt, in the same run and by pair
// run again with the same code.
func TestPairLostAnswer(t *testing.T) {
	asRoot(t)
	f := newFake(t)
	f.redeem = func(n int, r watch.Redemption) (int, string, bool) {
		if n == 1 {
			return 0, "", false
		}
		return 200, redeemed(f, r), true
	}
	dir := t.TempDir()
	code := []byte(token(t, "vlwp_", 32) + "\n")
	var installed string
	res, err := Pair(context.Background(), PairOptions{ConfigDir: dir, InstallationID: "inst_test", Code: code, Client: pairClient(t, f), UID: -1, GID: -1,
		Install: func(path string) error { installed = path; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.redemptions) != 2 || f.redemptions[0].RedemptionID != f.redemptions[1].RedemptionID || f.redemptions[0].Attempt != 1 || f.redemptions[1].Attempt != 2 {
		t.Fatalf("redemptions %+v", f.redemptions)
	}
	// The link is the service's (its public origin), as checked.
	if installed != res.CredentialFile || res.Generation != 2 || res.PortalURL != "https://portal.example/portal/"+testRef {
		t.Fatalf("result %+v", res)
	}
	c, _, err := ReadCredential(res.CredentialFile, f.srv.URL, -1, "")
	if err != nil || c.WatcherCredential != f.credential || c.Pairing != f.redemptions[0].RedemptionID {
		t.Fatalf("credential file: %v", err)
	}
	if info, _ := os.Stat(res.CredentialFile); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode())
	}
	if _, err := os.Stat(pendingPath(dir, code)); !os.IsNotExist(err) {
		t.Fatal("the pending record is left")
	}

	// Across runs: one attempt per run, the first answer lost.
	f.redemptions = nil
	f.redeem = func(n int, r watch.Redemption) (int, string, bool) {
		if n == 1 {
			return 0, "", false
		}
		return 200, redeemed(f, r), true
	}
	code = []byte(token(t, "vlwp_", 32))
	o := PairOptions{ConfigDir: dir, InstallationID: "inst_test", Code: code, Client: pairClient(t, f), UID: -1, GID: -1, Attempts: 1}
	if _, err := Pair(context.Background(), o); err == nil {
		t.Fatal("a lost answer succeeded")
	}
	raw, err := os.ReadFile(pendingPath(dir, code))
	if err != nil {
		t.Fatal(err)
	}
	var p Pending
	if json.Unmarshal(raw, &p) != nil || p.Attempt != 1 || p.RedemptionID != f.redemptions[0].RedemptionID {
		t.Fatalf("pending %+v", p)
	}
	if bytes.Contains(raw, code[5:]) {
		t.Fatal("the pending record holds the code")
	}
	res, err = Pair(context.Background(), o)
	if err != nil || !res.Resumed {
		t.Fatalf("resumed: %+v %v", res, err)
	}
	if f.redemptions[1].RedemptionID != f.redemptions[0].RedemptionID || f.redemptions[1].Attempt != 2 {
		t.Fatalf("redemptions %+v", f.redemptions)
	}
	// Another code starts a new redemption.
	f.redemptions = nil
	f.redeem = func(n int, r watch.Redemption) (int, string, bool) { return 0, "", false }
	o.Code = []byte(token(t, "vlwp_", 32))
	_, _ = Pair(context.Background(), o)
	o.Code = []byte(token(t, "vlwp_", 32))
	_, _ = Pair(context.Background(), o)
	if f.redemptions[0].RedemptionID == f.redemptions[1].RedemptionID || f.redemptions[1].Attempt != 1 {
		t.Fatalf("redemptions %+v", f.redemptions)
	}
}

// A pairing never removes another pairing's pending record. A pairing whose
// answer was lost can still be taken up with its code after another code was
// paired.
func TestPairKeepsAnotherPairingsRecord(t *testing.T) {
	asRoot(t)
	f := newFake(t)
	dir := t.TempDir()
	lost := []byte(token(t, "vlwp_", 32))
	f.redeem = func(int, watch.Redemption) (int, string, bool) { return 0, "", false }
	if _, err := Pair(context.Background(), PairOptions{ConfigDir: dir, InstallationID: "inst_test", Code: lost, Client: pairClient(t, f), UID: -1, GID: -1, Attempts: 1}); err == nil {
		t.Fatal("a lost answer succeeded")
	}
	first := f.redemptions[0]
	f.redeem = func(_ int, r watch.Redemption) (int, string, bool) { return 200, redeemed(f, r), true }
	if _, err := Pair(context.Background(), PairOptions{ConfigDir: dir, InstallationID: "inst_test", Code: []byte(token(t, "vlwp_", 32)), Client: pairClient(t, f), UID: -1, GID: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pendingPath(dir, lost)); err != nil {
		t.Fatalf("another pairing removed the lost one's record: %v", err)
	}
	res, err := Pair(context.Background(), PairOptions{ConfigDir: dir, InstallationID: "inst_test", Code: lost, Client: pairClient(t, f), UID: -1, GID: -1})
	last := f.redemptions[len(f.redemptions)-1]
	if err != nil || !res.Resumed || last.RedemptionID != first.RedemptionID || last.Attempt != 2 {
		t.Fatalf("resumed: %+v %v %+v", res, err, last)
	}
}

func TestPairRefusals(t *testing.T) {
	asRoot(t)
	f := newFake(t)
	dir := t.TempDir()
	o := PairOptions{ConfigDir: dir, InstallationID: "inst_test", Client: pairClient(t, f), UID: -1, GID: -1}
	o.Code = []byte("vlwp_short")
	if _, err := Pair(context.Background(), o); err != ErrCode {
		t.Fatalf("a bad code: %v", err)
	}
	o.Code = []byte(token(t, "vlwp_", 32))
	f.redeem = func(int, watch.Redemption) (int, string, bool) {
		return 403, `{"error":{"code":"NOT_ENTITLED","message":"m","requestId":"r","details":{"reason":"server_limit"}}}`, true
	}
	_, err := Pair(context.Background(), o)
	if !watch.Is(err, watch.NotEntitled) || len(f.redemptions) != 1 {
		t.Fatalf("not entitled: %v (%d sent)", err, len(f.redemptions))
	}
	if _, err := os.Stat(pendingPath(dir, o.Code)); err != nil {
		t.Fatal("NOT_ENTITLED removed the pending record: the code stays usable")
	}
	f.redeem = func(int, watch.Redemption) (int, string, bool) {
		return 400, `{"error":{"code":"PAIRING_INVALID","message":"m","requestId":"r"}}`, true
	}
	if _, err := Pair(context.Background(), o); !watch.Is(err, watch.PairingInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	if _, err := os.Stat(pendingPath(dir, o.Code)); !os.IsNotExist(err) {
		t.Fatal("PAIRING_INVALID left the pending record")
	}
}

// An answer whose link repeats the Pairing Code is refused before anything is
// written or printed.
func TestPairRefusesAnEcho(t *testing.T) {
	asRoot(t)
	f := newFake(t)
	dir := t.TempDir()
	code := token(t, "vlwp_", 32)
	host := strings.ToLower(code[5:])
	f.redeem = func(_ int, r watch.Redemption) (int, string, bool) {
		return 200, fmt.Sprintf(`{"watcherCredential":%q,"installationRef":%q,"attempt":%d,"generation":1,"repaired":false,"portalUrl":"https://%s.example/portal/%s"}`, f.credential, testRef, r.Attempt, host, testRef), true
	}
	res, err := Pair(context.Background(), PairOptions{ConfigDir: dir, InstallationID: "inst_test", Code: []byte(code), Client: pairClient(t, f), UID: -1, GID: -1,
		Install: func(string) error { t.Fatal("installed"); return nil }})
	if !errors.Is(err, ErrEcho) || res.PortalURL != "" || strings.Contains(err.Error(), code[5:]) {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, CredentialFileName)); !os.IsNotExist(err) {
		t.Fatal("the credential was written")
	}
}

// Pair and unpair hold one lock; a second waits, then gives up with ErrBusy.
func TestLockPairing(t *testing.T) {
	asRoot(t)
	dir := t.TempDir()
	unlock, err := LockPairing(dir, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := LockPairing(dir, 200*time.Millisecond); !errors.Is(err, ErrBusy) || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("a second holder: %v after %v", err, time.Since(start))
	}
	got := make(chan error, 1)
	go func() {
		u, err := LockPairing(dir, 5*time.Second)
		if err == nil {
			u()
		}
		got <- err
	}()
	time.Sleep(100 * time.Millisecond)
	unlock()
	if err := <-got; err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
}

// An existing lock file that another account could open (and lock) is
// refused, not waited on.
func TestLockPairingRefusesAnOpenLockFile(t *testing.T) {
	asRoot(t)
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		dir := t.TempDir()
		path := filepath.Join(dir, LockFileName)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := LockPairing(dir, 5*time.Second); err == nil || errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "not root's own file") || time.Since(start) > time.Second {
			t.Errorf("mode %04o: %v after %v", mode, err, time.Since(start))
		}
	}
	// The service account's own 0600 file is refused too.
	TrustedUID = func() int { return 0 }
	if os.Geteuid() != 0 {
		if _, err := LockPairing(t.TempDir(), time.Second); err == nil || !strings.Contains(err.Error(), "not root's own file") {
			t.Errorf("a lock file owned by uid %d: %v", os.Geteuid(), err)
		}
	}
}

func writeCredentialFile(t *testing.T, path string) {
	t.Helper()
	b, _ := json.Marshal(Credential{WatcherCredential: token(t, "vlwh_", 32), Endpoint: "https://w.example", InstallationRef: testRef, Generation: 1, Pairing: strings.Repeat("p", 22)})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestUnpairRemovesOnlyACredentialFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, CredentialFileName)
	if err := os.WriteFile(path, []byte("something else"), 0o600); err != nil {
		t.Fatal(err)
	}
	if removed, kept, err := FinishUnpair(dir, path); err != nil || removed || len(kept) != 1 || kept[0] != path {
		t.Fatalf("removed %v kept %v %v", removed, kept, err)
	}
	writeCredentialFile(t, path)
	if removed, kept, err := FinishUnpair(dir, path); err != nil || !removed || len(kept) != 0 {
		t.Fatalf("removed %v kept %v %v", removed, kept, err)
	}
}

// An unpair stopped after varlatchd.conf lost the watcher's settings is
// finished by unpair run again: from the fixed name, and from the record of a
// credential file elsewhere. The content check stays before each removal.
func TestUnpairResumes(t *testing.T) {
	conf := t.TempDir()
	other := t.TempDir()
	custom := filepath.Join(other, "watcher.json")
	writeCredentialFile(t, custom)
	writeCredentialFile(t, filepath.Join(conf, CredentialFileName))
	code := []byte(token(t, "vlwp_", 32))
	if err := os.WriteFile(pendingPath(conf, code), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BeginUnpair(conf, custom); err != nil {
		t.Fatal(err)
	}
	// Stopped here: varlatchd.conf names no credential file any more.
	removed, kept, err := FinishUnpair(conf, "")
	if err != nil || !removed || len(kept) != 0 {
		t.Fatalf("removed %v kept %v %v", removed, kept, err)
	}
	for _, p := range []string{custom, filepath.Join(conf, CredentialFileName), pendingPath(conf, code), filepath.Join(conf, UnpairFileName)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s is left: %v", p, err)
		}
	}
	// Again: nothing left to do.
	if removed, kept, err := FinishUnpair(conf, ""); err != nil || removed || len(kept) != 0 {
		t.Fatalf("again: %v %v %v", removed, kept, err)
	}
	// A recorded path that is not a credential file is left, and named.
	if err := os.WriteFile(custom, []byte("not a credential"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BeginUnpair(conf, custom); err != nil {
		t.Fatal(err)
	}
	if removed, kept, err := FinishUnpair(conf, ""); err != nil || removed || len(kept) != 1 || kept[0] != custom {
		t.Fatalf("not a credential: %v %v %v", removed, kept, err)
	}
	if _, err := os.Stat(custom); err != nil {
		t.Fatal("removed a file that is not a credential file")
	}
}

// The credential file varlatchd reads is never under the data directory,
// never through a link, and root's along its whole way.
func TestTheCredentialFileIsRoots(t *testing.T) {
	asRoot(t)
	base := t.TempDir()
	data := filepath.Join(base, "data")
	conf := filepath.Join(base, "conf")
	for _, d := range []string{data, conf} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(conf, CredentialFileName)
	writeCredentialFile(t, good)
	if _, _, err := ReadCredential(good, "https://w.example", -1, data); err != nil {
		t.Fatalf("beside varlatchd.conf: %v", err)
	}
	under := filepath.Join(data, CredentialFileName)
	writeCredentialFile(t, under)
	if _, _, err := ReadCredential(under, "https://w.example", -1, data); err == nil || !strings.Contains(err.Error(), "under the data directory") {
		t.Fatalf("under the data directory: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(conf, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredential(filepath.Join(link, CredentialFileName), "https://w.example", -1, data); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a linked directory: %v", err)
	}
	if err := os.Symlink(good, filepath.Join(conf, "linked.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredential(filepath.Join(conf, "linked.json"), "https://w.example", -1, data); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a linked file: %v", err)
	}
	if err := os.Chmod(conf, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCredential(good, "https://w.example", -1, data); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("a directory its group writes: %v", err)
	}
	if err := os.Chmod(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	// Owned by the service account (anyone but root): refused.
	if os.Geteuid() == 0 {
		t.Skip("run as root: every file here is root's")
	}
	TrustedUID = func() int { return 0 }
	if _, _, err := ReadCredential(good, "https://w.example", -1, data); err == nil || !strings.Contains(err.Error(), "not root") {
		t.Fatalf("the service account's file: %v", err)
	}
}
