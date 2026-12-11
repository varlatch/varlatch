// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/watcher"
)

// watcherFixture is a healthy installation with the watcher on, its
// credential file written as pair writes it (the test's user standing
// for root), holding credential.
func watcherFixture(t *testing.T) (*fixture, string) {
	t.Helper()
	prev := watcher.TrustedUID
	uid := os.Geteuid()
	watcher.TrustedUID = func() int { return uid }
	t.Cleanup(func() { watcher.TrustedUID = prev })
	keys := t.TempDir()
	path := filepath.Join(keys, watcher.CredentialFileName)
	f := newFixture(t, "watcher = on\nwatcher_endpoint = https://watch.example\nwatcher_credential_file = "+path+"\n")
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	credential := "vlwh_" + base64.RawURLEncoding.EncodeToString(b)
	raw, _ := json.Marshal(watcher.Credential{WatcherCredential: credential, Endpoint: "https://watch.example", InstallationRef: "hbi_" + strings.Repeat("q", 26), Generation: 1, Pairing: strings.Repeat("p", 22)})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return f, credential
}

// The watcher's line for each state, the daemon's own facts apart from what
// the watcher service said; advisory, so an unwatched server never fails
// doctor.
func TestWatcherCheck(t *testing.T) {
	f, _ := watcherFixture(t)
	facts := watcher.Status{Enabled: true, Endpoint: "https://watch.example", Ready: true, LastSent: "2026-11-20T11:58:00Z", LastAccepted: "2026-11-20T11:58:01Z"}
	with := func(edit func(*watcher.Status)) *watcher.Status {
		st := facts
		edit(&st)
		return &st
	}
	for _, c := range []struct {
		name   string
		st     *watcher.Status
		status string
		has    []string
		remedy string
	}{
		{"watched", with(func(s *watcher.Status) {
			s.Monitoring, s.Coverage, s.Watched = "watching", watcher.CoverageWatched, true
		}), Pass, []string{"being watched", "this host: ready yes, held no, last beat sent 2026-11-20T11:58:00Z, last beat accepted 2026-11-20T11:58:01Z", "the watcher service said: watching"}, ""},
		{"suspended", with(func(s *watcher.Status) {
			s.Monitoring, s.Reason, s.Coverage, s.Why = "suspended", "canaries", watcher.CoverageSuspended, "the watcher service suspended monitoring (canaries)"
		}), Fail, []string{"monitoring suspended: the watcher service suspended monitoring (canaries)", "the watcher service said: suspended (canaries)"}, "resumes it by itself"},
		{"not watched", with(func(s *watcher.Status) {
			s.LastAccepted, s.LastError, s.Coverage, s.Why = "", "the watcher service's request (watch-beat) failed: network error", watcher.CoverageNotWatched, "no beat has been accepted for 15 minutes"
		}), Fail, []string{"this server is not being watched: no beat has been accepted for 15 minutes", "last beat accepted never, last failure: the watcher service's request (watch-beat) failed: network error", "the watcher service said: nothing yet"}, "reaches the watcher service"},
		{"pair again", with(func(s *watcher.Status) {
			s.PairAgain, s.Coverage = string(watch.RepairNeeded), watcher.CoverageNotWatched
		}), Fail, []string{"not watched: the watcher service ended this host's credential (REPAIR_NEEDED)", "the watcher service said: pair again (REPAIR_NEEDED)"}, "sudo varlatch admin watcher pair"},
		{"unknown yet", with(func(s *watcher.Status) {
			s.LastAccepted, s.Coverage, s.Why = "", watcher.CoverageUnknown, "no beat has been accepted yet"
		}), Unknown, []string{"not known yet whether this server is being watched: no beat has been accepted yet"}, ""},
		{"not paired", with(func(s *watcher.Status) {
			s.CredentialProblem, s.Coverage = "/etc/varlatch/watcher-credential.json: no such file", watcher.CoverageNotWatched
		}), Fail, []string{"not paired: the Watcher Credential's file cannot be used: /etc/varlatch/watcher-credential.json: no such file"}, "sudo varlatch admin watcher pair"},
		// Waiting for the Root KEK does not hide it.
		{"not paired, not ready", with(func(s *watcher.Status) {
			s.Ready, s.LastSent, s.LastAccepted = false, "", ""
			s.CredentialProblem, s.Coverage = "/etc/varlatch/watcher-credential.json: no such file", watcher.CoverageNotWatched
		}), Fail, []string{"not paired: the Watcher Credential's file cannot be used", "this host: ready no"}, "sudo varlatch admin watcher pair"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.in.Live.Watcher = c.st
			r := f.run(t)
			got := checkOf(t, r, "watcher")
			if got.Status != c.status || got.Class != Advisory || !strings.Contains(got.Remedy, c.remedy) || r.Failed() {
				t.Fatalf("%+v (failed %v)", got, r.Failed())
			}
			for _, h := range c.has {
				if !strings.Contains(got.Detail, h) {
					t.Errorf("detail %q lacks %q", got.Detail, h)
				}
			}
		})
	}
}

// Off passes; with varlatchd stopped the line is unknown, from the settings
// and the credential file's checks; a file that cannot be used is "not
// paired". The credential is never in the report.
func TestWatcherCheckOffline(t *testing.T) {
	off := newFixture(t, "")
	if c := checkOf(t, off.run(t), "watcher"); c.Status != Pass || !strings.HasPrefix(c.Detail, "off:") {
		t.Fatalf("off: %+v", c)
	}
	f, credential := watcherFixture(t)
	f.in.Live = nil
	r := f.run(t)
	c := checkOf(t, r, "watcher")
	if c.Status != Unknown || !strings.Contains(c.Detail, notRunning) || c.Remedy != startIt {
		t.Fatalf("stopped: %+v", c)
	}
	raw, _ := json.Marshal(r)
	if watch.Echoes(string(raw), credential) {
		t.Fatal("the credential is in the report")
	}
	// The file's content is never read out, even when it is not a
	// credential file at all.
	if err := os.WriteFile(f.cfg.Watcher.CredentialFile, []byte(credential+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = f.run(t)
	c = checkOf(t, r, "watcher")
	if c.Status != Fail || !strings.Contains(c.Detail, "not paired") || !strings.Contains(c.Remedy, "watcher pair") {
		t.Fatalf("a bad file: %+v", c)
	}
	raw, _ = json.Marshal(r)
	if watch.Echoes(string(raw), credential) {
		t.Fatalf("the file's content is in the report: %s", c.Detail)
	}
	if err := os.Remove(f.cfg.Watcher.CredentialFile); err != nil {
		t.Fatal(err)
	}
	if c := checkOf(t, f.run(t), "watcher"); c.Status != Fail || !strings.Contains(c.Detail, "not paired") {
		t.Fatalf("no file: %+v", c)
	}
}
