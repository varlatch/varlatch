// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica/test/fakecloud"
	"github.com/varlatch/varlatch/go/lib/watch"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/watcher"
)

// connecting is a server and the services it connects to.
type connecting struct {
	t     *testing.T
	in    install
	cloud *combinedHostedCloud
	watch *watchService
	run   *running
	dir   string // where the pairings' files are
	// shown is all the command printed.
	shown string
}

func newConnecting(t *testing.T, managed bool) *connecting {
	t.Helper()
	withFastReplicationTick(t)
	c := &connecting{t: t, cloud: newCombinedHostedCloud(t), watch: newWatchService(t), in: newInstall(t, bekConf(t, t.TempDir()))}
	c.dir = c.in.dir
	if managed {
		replication.TrustedUID = os.Geteuid
		c.dir = managedContainer(t, c.in)
	} else {
		old, oldUID := connectAsRoot, watcher.TrustedUID
		connectAsRoot, watcher.TrustedUID = func() bool { return true }, os.Geteuid
		t.Cleanup(func() { connectAsRoot, watcher.TrustedUID = old, oldUID })
	}
	c.run = start(t, c.in)
	return c
}

// connect runs the command with code on standard input.
func (c *connecting) connect(code string, args ...string) (status int, out, errOut string) {
	c.t.Helper()
	typeCode(c.t, code)
	status, out, errOut = runAdmin(c.t, append([]string{"cloud", "connect", "--endpoint", c.cloud.srv.URL, "--watcher-endpoint", c.watch.srv.URL, "--config", c.in.conf}, args...)...)
	c.shown += out + errOut
	return status, out, errOut
}

// sent are how many redemptions each service has received.
func (c *connecting) sent() (pairings, watches int) {
	c.cloud.mu.Lock()
	defer c.cloud.mu.Unlock()
	c.watch.mu.Lock()
	defer c.watch.mu.Unlock()
	return len(c.cloud.codes), len(c.watch.redemptions)
}

func (c *connecting) wantSent(pairings, watches int) {
	c.t.Helper()
	if p, w := c.sent(); p != pairings || w != watches {
		c.t.Fatalf("%d pairings and %d watcher pairings sent, want %d and %d", p, w, pairings, watches)
	}
}

// wantNowhere checks that no half of code is in what was printed or logged,
// or in a file.
func (c *connecting) wantNowhere(code string) {
	c.t.Helper()
	for _, half := range []string{code[5:48], code[48:]} {
		if strings.Contains(c.shown+c.run.stderr.String(), half) {
			c.t.Fatal("the code was printed or logged")
		}
		for _, dir := range []string{c.in.dir, c.dir} {
			if path := holds(c.t, dir, half); path != "" {
				c.t.Fatalf("the code is in %s", path)
			}
		}
	}
}

func connectCode(t *testing.T) string {
	return watchToken(t, "vlcc_") + watchToken(t, "")
}

// One code connects all three on a server that never had a pairing, while
// varlatchd runs, with no restart.
func TestCloudConnect(t *testing.T) {
	for name, managed := range map[string]bool{"native": false, "managed container": true} {
		t.Run(name, func(t *testing.T) {
			c := newConnecting(t, managed)
			code := connectCode(t)
			status, out, errOut := c.connect(code)
			if status != ExitOK || !strings.Contains(out, "This server is connected to Varlatch Cloud:\n  Backups             on\n  Replication         on\n  Offline monitoring  on\n  Backup              made; varlatchd is still sending it") ||
				!strings.Contains(out, "Check that both keys, the Root KEK and the backup key, are stored somewhere other than this server.") || strings.Contains(out+errOut, "restart") {
				t.Fatalf("%d %q %q", status, out, errOut)
			}
			c.wantSent(1, 1)
			if c.cloud.codes[0] != "vlbp_"+code[5:48] || c.watch.redemptions[0].PairingCode != "vlwp_"+code[48:] {
				t.Fatal("the halves sent are not the code's")
			}
			pollUntil(t, 20*time.Second, "a recorded replica base without a restart", func() bool { return readRepStatusJSON(t, c.in.conf).LastRecordedAt != "" })
			pollUntil(t, 20*time.Second, "a heartbeat", func() bool { return c.watch.count() > 0 })
			if info, err := os.Stat(filepath.Join(c.dir, connectRecordFile)); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("the record: %v %v", info, err)
			}

			// The same code again sends nothing.
			if status, out, _ := c.connect(code); status != ExitOK || !strings.Contains(out, "already connected") {
				t.Fatalf("again: %d %q", status, out)
			}
			c.wantSent(1, 1)
			c.wantNowhere(code)
		})
	}
}

// A connected server asks before another code connects it again; no one to
// ask, or a no, changes nothing.
func TestCloudConnectAgainAsks(t *testing.T) {
	c := newConnecting(t, false)
	if status, out, errOut := c.connect(connectCode(t)); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	other := connectCode(t)
	if status, _, errOut := c.connect(other); status != ExitFailure || !strings.Contains(errOut, "already connected to Varlatch Cloud: run sudo varlatch admin cloud connect in a terminal") {
		t.Fatalf("not a terminal: %d %q", status, errOut)
	}
	oldCode, oldYes := askCloudCode, askYes
	t.Cleanup(func() { askCloudCode, askYes = oldCode, oldYes })
	yes := false
	askCloudCode = func(io.Writer) ([]byte, bool, error) { return []byte(other), true, nil }
	askYes = func(io.Writer, string) bool { return yes }
	if status, _, errOut := c.connect(""); status != ExitFailure || !strings.Contains(errOut, "uploads the whole database again") || !strings.Contains(errOut, "nothing was changed") {
		t.Fatalf("no: %d %q", status, errOut)
	}
	c.wantSent(1, 1)
	// Refused half-way, the old pairing is not taken for the new code's.
	yes = true
	c.cloud.mu.Lock()
	c.cloud.refuse = "server_limit"
	c.cloud.mu.Unlock()
	if status, _, errOut := c.connect(""); status != ExitFailure || !strings.Contains(errOut, "backups are not connected") {
		t.Fatalf("refused: %d %q", status, errOut)
	}
	c.cloud.mu.Lock()
	c.cloud.refuse = ""
	c.cloud.mu.Unlock()
	c.wantSent(2, 1)
	if status, out, errOut := c.connect(""); status != ExitOK {
		t.Fatalf("yes: %d %q %q", status, out, errOut)
	}
	c.wantSent(3, 2)
	c.wantNowhere(other)
}

// A backup pairing with another code that stopped after its switch is not
// taken for this code's.
func TestCloudConnectFinishesAnotherCodesPairing(t *testing.T) {
	c := newConnecting(t, false)
	if status, out, errOut := c.connect(connectCode(t)); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	// As that code's pairing left it when it died before its last step.
	cfg, err := config.LoadHost(c.in.conf, config.HostEnv(os.Getenv, c.in.conf, false))
	if err != nil {
		t.Fatal(err)
	}
	host := newHostedHost(cfg, c.in.conf, io.Discard)
	e, err := host.Entry(defaultHostedName)
	if err != nil || e == nil {
		t.Fatal(e, err)
	}
	id, err := installationID(cfg, c.in.conf)
	if err != nil {
		t.Fatal(err)
	}
	next := e.CredentialPath(host.DestinationsFile())
	raw, err := os.ReadFile(next)
	var cred hosted.CredentialFile
	if err != nil || json.Unmarshal(raw, &cred) != nil {
		t.Fatal(err)
	}
	pending, _ := json.Marshal(hosted.Pending{Name: e.Name, Endpoint: e.Origin(), InstallationID: id, RedemptionID: cred.Pairing,
		CodeSHA256: strings.Repeat("0", 64), Attempt: 1, Next: next, NextGeneration: cred.Generation})
	if err := os.WriteFile(filepath.Join(c.dir, backup.PairingFile), pending, 0o600); err != nil {
		t.Fatal(err)
	}
	code := connectCode(t)
	oldCode, oldYes := askCloudCode, askYes
	t.Cleanup(func() { askCloudCode, askYes = oldCode, oldYes })
	askCloudCode = func(io.Writer) ([]byte, bool, error) { return []byte(code), true, nil }
	askYes = func(io.Writer, string) bool { return true }
	if status, out, errOut := c.connect(""); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	c.wantSent(2, 2)
	if c.cloud.codes[1] != "vlbp_"+code[5:48] {
		t.Fatal("backups are paired with another code")
	}
}

// Two connects at once: the second waits for no one and changes nothing.
func TestCloudConnectOneAtATime(t *testing.T) {
	c := newConnecting(t, false)
	unlock, err := watcher.LockFile(c.dir, connectLockFile, 0)
	if err != nil {
		t.Fatal(err)
	}
	code := connectCode(t)
	if status, _, errOut := c.connect(code); status != ExitFailure || !strings.Contains(errOut, "another cloud connect is running") {
		t.Fatalf("%d %q", status, errOut)
	}
	c.wantSent(0, 0)
	unlock()
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
}

// The code is held only once the process leaves no core dump.
func TestCloudConnectGuardsTheCode(t *testing.T) {
	c := newConnecting(t, false)
	old := guardSecretsHook
	t.Cleanup(func() { guardSecretsHook = old })
	guardSecretsHook = func() error { return os.ErrPermission }
	if status, _, errOut := c.connect(connectCode(t)); status != ExitFailure || !strings.Contains(errOut, "core dumps") {
		t.Fatalf("%d %q", status, errOut)
	}
	c.wantSent(0, 0)
}

// The same code after a connect that died before the end: what was saved is
// put to use again, replication another pairing turned on isn't taken for
// this one's, and the first backup is made.
func TestCloudConnectFinishes(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	path := filepath.Join(c.dir, connectRecordFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before := c.cloud.enrolCalls.Load()
	died := strings.NewReplacer(`,"replication":true`, "", `,"done":true`, "").Replace(string(raw))
	if died == string(raw) {
		t.Fatalf("the record: %s", raw)
	}
	if err := os.WriteFile(path, []byte(died), 0o600); err != nil {
		t.Fatal(err)
	}
	status, out, errOut := c.connect(code)
	if status != ExitOK || !strings.Contains(out, "  Replication         on\n  Offline monitoring  on\n  Backup              made") {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	after := c.cloud.enrolCalls.Load()
	if after != before+1 {
		t.Fatalf("%d enrolments, then %d", before, after)
	}
	c.wantSent(1, 1)
	// Died after replication, before the first backup was made.
	raw, _ = os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.NewReplacer(`,"backup":true`, "", `,"done":true`, "").Replace(string(raw))), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := c.connect(code); status != ExitOK || !strings.Contains(out, "  Backup              made; ") {
		t.Fatalf("the first backup: %d %q %q", status, out, errOut)
	}
}

// Monitoring refused: backups and replication stay connected, the command
// fails with the reason, and the same code goes on with what is left.
func TestCloudConnectStopsHalfway(t *testing.T) {
	c := newConnecting(t, false)
	refuse := true
	c.watch.set(func() {
		c.watch.refuse = func(watch.Redemption) (int, string) {
			if !refuse {
				return 0, ""
			}
			return 403, `{"error":{"code":"NOT_ENTITLED","message":"x","requestId":"r","details":{"reason":"no_verified_contact"}}}`
		}
	})
	code := connectCode(t)
	status, out, errOut := c.connect(code)
	if status != exitBackupsOnly || out != "" || !strings.Contains(errOut, "Not everything is connected:\n  Backups             on\n  Replication         on\n  Offline monitoring  not on: confirm your contact address first") ||
		!strings.Contains(errOut, c.cloud.srv.URL+"/portal/") {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	c.wantSent(1, 1)
	refuse = false
	// The first backup was made the first time.
	if status, out, errOut := c.connect(code); status != ExitOK || strings.Contains(errOut, "Making a backup") || !strings.Contains(out, "  Backup              made earlier") {
		t.Fatalf("the same code: %d %q %q", status, out, errOut)
	}
	c.wantSent(1, 2)
	c.wantNowhere(code)
}

// Replication refused, then taken with the same code.
func TestCloudConnectReplicationRefused(t *testing.T) {
	c := newConnecting(t, false)
	c.cloud.mu.Lock()
	c.cloud.enrolFail503 = true
	c.cloud.mu.Unlock()
	code := connectCode(t)
	if status, _, errOut := c.connect(code); status != exitBackupsOnly || !strings.Contains(errOut, "  Replication         not on: ") || !strings.Contains(errOut, "  Offline monitoring  on\n") {
		t.Fatalf("%d %q", status, errOut)
	}
	c.cloud.mu.Lock()
	c.cloud.enrolFail503 = false
	c.cloud.mu.Unlock()
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("the same code: %d %q %q", status, out, errOut)
	}
	if st := readRepStatusJSON(t, c.in.conf); !st.Enabled || st.Capture != "on" {
		t.Fatalf("replication is not on: %+v", st)
	}
	c.wantSent(1, 1)
}

// Each refusal of the backup half has its own words; nothing is connected,
// and the same code works once the account is put right.
func TestCloudConnectRefusals(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	for reason, want := range map[string]string{
		"trial_used":   "already had a free trial: subscribe",
		"server_limit": "all the servers in your plan are in use: add one",
		"not_entitled": "your account has no active plan: subscribe",
		"capacity":     "not taking new servers now",
	} {
		if reason != "capacity" {
			want += " in the portal, at " + c.cloud.srv.URL + "/portal/"
		}
		c.cloud.mu.Lock()
		c.cloud.refuse = reason
		c.cloud.mu.Unlock()
		if status, _, errOut := c.connect(code); status != ExitFailure || !strings.Contains(errOut, "backups are not connected: ") || !strings.Contains(errOut, want) || !strings.Contains(errOut, "they were not tried") {
			t.Fatalf("%s: %d %q", reason, status, errOut)
		}
		// backup pair says it too.
		withCode(t)
		if status, _, errOut := runAdmin(t, "backup", "pair", "--endpoint", c.cloud.srv.URL, "--config", c.in.conf); status != ExitFailure || !strings.Contains(errOut, want) {
			t.Fatalf("backup pair, %s: %d %q", reason, status, errOut)
		}
	}
	if _, watches := c.sent(); watches != 0 {
		t.Fatal("monitoring was paired without backups")
	}
	c.cloud.mu.Lock()
	c.cloud.refuse = ""
	c.cloud.mu.Unlock()
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
}

// A code refused while another is in use leaves that one's progress: it
// still finishes what it had left. A lost answer does not: the service may
// have switched.
func TestCloudConnectRefusedReplacementKeepsTheCodeInUse(t *testing.T) {
	c := newConnecting(t, false)
	monitoring := func(refuse bool) {
		c.watch.set(func() {
			c.watch.refuse = nil
			if refuse {
				c.watch.refuse = func(watch.Redemption) (int, string) {
					return 403, `{"error":{"code":"NOT_ENTITLED","message":"x","requestId":"r","details":{"reason":"no_verified_contact"}}}`
				}
			}
		})
	}
	refuse := func(reason string) {
		c.cloud.mu.Lock()
		c.cloud.refuse = reason
		c.cloud.mu.Unlock()
	}
	inUse, other := connectCode(t), connectCode(t)
	monitoring(true)
	if status, _, errOut := c.connect(inUse, "--no-backup"); status != exitBackupsOnly {
		t.Fatalf("%d %q", status, errOut)
	}
	oldCode, oldYes := askCloudCode, askYes
	t.Cleanup(func() { askCloudCode, askYes = oldCode, oldYes })
	refuse("server_limit")
	askCloudCode = func(io.Writer) ([]byte, bool, error) { return []byte(other), true, nil }
	askYes = func(io.Writer, string) bool { return true }
	if status, _, errOut := c.connect("", "--no-backup"); status != ExitFailure || !strings.Contains(errOut, "backups are not connected") {
		t.Fatalf("replacement: %d %q", status, errOut)
	}
	askCloudCode, askYes = oldCode, oldYes
	refuse("")
	monitoring(false)
	if status, out, errOut := c.connect(inUse, "--no-backup"); status != ExitOK {
		t.Fatalf("the code in use: %d %q %q", status, out, errOut)
	}
	c.wantSent(2, 2)

	sum := sha256.Sum256([]byte("vlbp_x"))
	raw, _ := json.Marshal(hosted.Pending{CodeSHA256: hex.EncodeToString(sum[:])})
	path := filepath.Join(c.dir, backup.PairingFile)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	undoRefused(c.dir, []byte("vlbp_x"), nil, io.ErrUnexpectedEOF)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a pairing with a lost answer was forgotten")
	}
	undoRefused(c.dir, []byte("vlbp_other"), nil, &hosted.Failure{Kind: hosted.KindError, Code: hosted.NotEntitled})
	if _, err := os.Stat(path); err != nil {
		t.Fatal("another code's pairing was forgotten")
	}
}

// A redemption whose answer was lost resumes with its own code, also after
// another code was refused in between.
func TestCloudConnectRefusedCodeKeepsALostAnswer(t *testing.T) {
	c := newConnecting(t, false)
	var ids []string
	lose, serve := false, c.cloud.srv.Config.Handler
	c.cloud.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/pairings/redeem" {
			serve.ServeHTTP(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body hosted.RedeemRequest
		_ = json.Unmarshal(raw, &body)
		ids = append(ids, body.RedemptionID)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if lose {
			serve.ServeHTTP(httptest.NewRecorder(), r)
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		serve.ServeHTTP(w, r)
	})
	oldCode, oldYes := askCloudCode, askYes
	t.Cleanup(func() { askCloudCode, askYes = oldCode, oldYes })
	askYes = func(io.Writer, string) bool { return true }
	connect := func(code string) (int, string) {
		askCloudCode = func(io.Writer) ([]byte, bool, error) { return []byte(code), true, nil }
		status, _, errOut := c.connect("", "--no-backup")
		return status, errOut
	}
	if status, errOut := connect(connectCode(t)); status != ExitOK {
		t.Fatalf("%d %q", status, errOut)
	}
	ids = nil
	lost := connectCode(t)
	lose = true
	if status, errOut := connect(lost); status != ExitFailure {
		t.Fatalf("a lost answer: %d %q", status, errOut)
	}
	lose = false
	c.cloud.mu.Lock()
	c.cloud.refuse = "server_limit"
	c.cloud.mu.Unlock()
	if status, errOut := connect(connectCode(t)); status != ExitFailure {
		t.Fatalf("refused: %d %q", status, errOut)
	}
	c.cloud.mu.Lock()
	c.cloud.refuse = ""
	c.cloud.mu.Unlock()
	if status, errOut := connect(lost); status != ExitOK {
		t.Fatalf("resumed: %d %q", status, errOut)
	}
	if first, last := ids[0], ids[len(ids)-1]; first != last {
		t.Fatalf("redemption %s was not resumed: %s", first, last)
	}
}

// Paired through another destinations file while the code was asked for: the
// server is connected, so connecting it again is still asked about.
func TestCloudConnectPairedAtThePrompt(t *testing.T) {
	c := newConnecting(t, false)
	oldCode, oldYes := askCloudCode, askYes
	t.Cleanup(func() { askCloudCode, askYes = oldCode, oldYes })
	askCloudCode = func(io.Writer) ([]byte, bool, error) {
		raw, err := os.ReadFile(c.in.conf)
		if err == nil {
			err = os.WriteFile(c.in.conf, append(raw, "backup_destinations_file = "+filepath.Join(t.TempDir(), "elsewhere.json")+"\n"...), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
		withCode(t)
		if status, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", c.cloud.srv.URL, "--config", c.in.conf); status != ExitOK {
			t.Fatalf("backup pair: %d %q %q", status, out, errOut)
		}
		return []byte(connectCode(t)), true, nil
	}
	asked := false
	askYes = func(io.Writer, string) bool { asked = true; return false }
	if status, _, errOut := c.connect(""); status != ExitFailure || !asked || !strings.Contains(errOut, "nothing was changed") {
		t.Fatalf("%d %q (asked %v)", status, errOut, asked)
	}
	c.wantSent(1, 0)
}

// Unpaired while the code was asked for: the code in use starts over.
func TestCloudConnectUnpairedAtThePrompt(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	if status, out, errOut := c.connect(code, "--no-backup"); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	old := askCloudCode
	t.Cleanup(func() { askCloudCode = old })
	askCloudCode = func(io.Writer) ([]byte, bool, error) {
		if status, _, errOut := runAdmin(t, "backup", "unpair", "--config", c.in.conf); status != ExitOK {
			t.Fatalf("unpair: %d %q", status, errOut)
		}
		return []byte(code), true, nil
	}
	if status, out, errOut := c.connect("", "--no-backup"); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	c.wantSent(2, 1)
}

// beatAnswer answers each beat with status and body.
type beatAnswer struct {
	base   http.RoundTripper
	status int
	body   string
}

func (r beatAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != "/watch/v1/beats" {
		return r.base.RoundTrip(req)
	}
	return &http.Response{StatusCode: r.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(r.body))}, nil
}

// Connected before, and since refused by its service: not said to be on.
func TestCloudConnectSaysWhatStopped(t *testing.T) {
	t.Run("monitoring", func(t *testing.T) {
		c := newConnecting(t, false)
		client := c.watch.srv.Client()
		client.Transport = beatAnswer{client.Transport, 401, `{"error":{"code":"CREDENTIAL_REVOKED","message":"x","requestId":"r"}}`}
		code := connectCode(t)
		c.connect(code, "--no-backup")
		pollUntil(t, 20*time.Second, "the watcher refusing its credential", func() bool {
			st, _ := watcherStatus(t, c.in.conf)
			return st.PairAgain == "CREDENTIAL_REVOKED"
		})
		if status, _, errOut := c.connect(code, "--no-backup"); status != exitBackupsOnly || !strings.Contains(errOut, "  Offline monitoring  not on: pair again") {
			t.Fatalf("%d %q", status, errOut)
		}
	})
	t.Run("monitoring suspended", func(t *testing.T) {
		c := newConnecting(t, false)
		client := c.watch.srv.Client()
		client.Transport = beatAnswer{client.Transport, 200, `{"next":300,"monitoring":"suspended","reason":"canaries","warning":""}`}
		code := connectCode(t)
		c.connect(code, "--no-backup")
		pollUntil(t, 20*time.Second, "monitoring suspended", func() bool {
			st, _ := watcherStatus(t, c.in.conf)
			return st.Coverage == watcher.CoverageSuspended
		})
		// Asking again does not make it forget.
		for range 2 {
			if status, _, errOut := c.connect(code, "--no-backup"); status != exitBackupsOnly || !strings.Contains(errOut, "  Offline monitoring  not on: the watcher service suspended monitoring") {
				t.Fatalf("%d %q", status, errOut)
			}
		}
	})
	t.Run("replication", func(t *testing.T) {
		c := newConnecting(t, false)
		c.cloud.mu.Lock()
		c.cloud.onEnrolAfter = func(int) {
			c.cloud.fc.SetConditions(fakecloud.Conditions{NotEntitled: true, NotEntitledReason: "replication_disabled"})
		}
		c.cloud.mu.Unlock()
		code := connectCode(t)
		c.connect(code, "--no-backup")
		pollUntil(t, 20*time.Second, "replication paused", func() bool {
			return readRepStatusJSON(t, c.in.conf).Reason == replication.ReasonReplicationDisabledCloud
		})
		if status, _, errOut := c.connect(code, "--no-backup"); status != exitBackupsOnly || !strings.Contains(errOut, "  Replication         not on: replication is turned off for this server") {
			t.Fatalf("%d %q", status, errOut)
		}
	})
}

// What can be refused is refused before anything is sent.
func TestCloudConnectRefusedBeforeTheCodeIsUsed(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	refused := func(want string) {
		t.Helper()
		if status, out, errOut := c.connect(code); status == ExitOK || !strings.Contains(errOut, want) || out != "" {
			t.Fatalf("%d %q %q, want %q", status, out, errOut, want)
		}
		c.wantSent(0, 0)
		if _, err := os.Stat(filepath.Join(c.dir, connectRecordFile)); !os.IsNotExist(err) {
			t.Fatal("a record was written")
		}
	}
	good := code
	for _, bad := range []string{"", "vlbp_" + good[5:48], "vlwp_" + good[48:], good[:len(good)-1], good + "x", strings.ToUpper(good[:4]) + good[4:]} {
		code = bad
		refused("paste the code from Add a server in the portal")
	}
	code = good
	if _, msg := cloudArgs([]string{"connect", "--endpoint", "https://backup.example.com"}); !strings.Contains(msg, "--watcher-endpoint") {
		t.Fatalf("another service without its watcher: %q", msg)
	}
	if status, _, errOut := c.connect("", good); status != 64 || strings.Contains(errOut, good[5:48]) {
		t.Fatalf("a code as an argument: %d %q", status, errOut)
	}
	c.run.stop(t)
	refused("varlatchd is not running")
	old := connectAsRoot
	connectAsRoot = func() bool { return false }
	refused("run it as root")
	t.Setenv("VARLATCH_IMAGE", "varlatchd")
	refused("not in managed mode")
	os.Unsetenv("VARLATCH_IMAGE")
	connectAsRoot = old
	c.in.write(t, "")
	refused("no backup key")
}

// A managed container whose read-only varlatchd.conf sets what connecting
// would change.
func TestCloudConnectRefusedByAReadOnlyConfiguration(t *testing.T) {
	c := newConnecting(t, true)
	raw, _ := os.ReadFile(c.in.conf)
	if err := os.WriteFile(c.in.conf, append(raw, "watcher = off\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _, errOut := c.connect(connectCode(t)); status != ExitFailure || !strings.Contains(errOut, "varlatchd.conf sets watcher") {
		t.Fatalf("%d %q", status, errOut)
	}
	c.wantSent(0, 0)
}

// A pairing made by hand between two tries of one code is not that code's.
func TestCloudConnectAnotherPairingBetween(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	refuse := func(reason string) {
		c.cloud.mu.Lock()
		c.cloud.refuse = reason
		c.cloud.mu.Unlock()
	}
	refuse("server_limit")
	if status, _, errOut := c.connect(code); status != ExitFailure || !strings.Contains(errOut, "backups are not connected") {
		t.Fatalf("%d %q", status, errOut)
	}
	refuse("")
	withCode(t)
	if status, out, errOut := runAdmin(t, "backup", "pair", "--endpoint", c.cloud.srv.URL, "--config", c.in.conf); status != ExitOK {
		t.Fatalf("backup pair: %d %q %q", status, out, errOut)
	}
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	c.wantSent(3, 1)
	if c.cloud.codes[2] != "vlbp_"+code[5:48] {
		t.Fatal("the pairing made by hand was taken for the code's")
	}
}

// Monitoring is this code's only once it was installed, and on only when
// varlatchd can use it.
func TestCloudConnectMonitoringNotInstalled(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	// As a connect that died before varlatchd.conf named the credential.
	path := filepath.Join(c.dir, connectRecordFile)
	rec, err := readConnectRecord(c.dir)
	if err != nil || rec.Monitoring == "" || rec.Backups == "" || !rec.Done {
		t.Fatalf("%+v %v", rec, err)
	}
	rec.Monitoring, rec.Done = "", false
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := c.connect(code); status != ExitOK {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	c.wantSent(1, 2)

	// A credential for another service.
	file := filepath.Join(c.dir, watcher.CredentialFileName)
	raw, err = os.ReadFile(file)
	var cred watcher.Credential
	if err != nil || json.Unmarshal(raw, &cred) != nil {
		t.Fatal(err)
	}
	cred.Endpoint = "https://other.example.com"
	if raw, err = json.Marshal(cred); err == nil {
		err = os.WriteFile(file, raw, 0o640)
	}
	if err != nil {
		t.Fatal(err)
	}
	if rec, err = readConnectRecord(c.dir); err != nil {
		t.Fatal(err)
	}
	rec.Done = false
	raw, _ = json.Marshal(rec)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if status, _, errOut := c.connect(code); status != exitBackupsOnly || !strings.Contains(errOut, "  Offline monitoring  not on: ") {
		t.Fatalf("%d %q", status, errOut)
	}
	c.wantSent(1, 2)
}

// varlatchd stopping half-way: nothing is said to be on that isn't.
func TestCloudConnectVarlatchdStops(t *testing.T) {
	c := newConnecting(t, false)
	serve, stop := c.cloud.srv.Config.Handler, sync.Once{}
	c.cloud.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "replica") {
			stop.Do(func() { c.run.stop(t) })
		}
		serve.ServeHTTP(w, r)
	})
	status, _, errOut := c.connect(connectCode(t))
	if status != exitBackupsOnly || !strings.Contains(errOut, "  Replication         not on: ") || strings.Contains(errOut, "  Offline monitoring  on") {
		t.Fatalf("%d %q", status, errOut)
	}
	if rec, err := readConnectRecord(c.dir); err != nil || rec.Replication {
		t.Fatalf("%+v %v", rec, err)
	}
}

// The first backup, left out, is made by the same code without --no-backup.
func TestCloudConnectBackupLater(t *testing.T) {
	c := newConnecting(t, false)
	code := connectCode(t)
	if status, out, errOut := c.connect(code, "--no-backup"); status != ExitOK || strings.Contains(out, "  Backup  ") {
		t.Fatalf("%d %q %q", status, out, errOut)
	}
	if status, out, errOut := c.connect(code, "--no-backup"); status != ExitOK || !strings.Contains(out, "already connected") {
		t.Fatalf("again: %d %q %q", status, out, errOut)
	}
	if status, out, errOut := c.connect(code); status != ExitOK || !strings.Contains(out, "  Backup              made") {
		t.Fatalf("with a backup: %d %q %q", status, out, errOut)
	}
	c.wantSent(1, 1)
}

// A reason not known is never shown: the service's text could be anything.
func TestCloudRefusalWords(t *testing.T) {
	err := &hosted.Failure{Kind: hosted.KindError, Route: hosted.RouteRedeem, Code: hosted.PairingInvalid, Message: "its own text"}
	if got := cloudRefusal(err, ""); !strings.Contains(got, "wrong, expired or used: get a new one from Add a server") || strings.Contains(got, "its own text") {
		t.Fatal(got)
	}
	if refusalWords("something else", "") != "" {
		t.Fatal("an unknown reason has words")
	}
}

// While there is no Varlatch Cloud, the default service that cannot be
// reached, or answers with something other than the service, is said to be
// not offered instead of in the network's words. Another service keeps them.
func TestCloudConnectNotOffered(t *testing.T) {
	c := newConnecting(t, false)
	old := notOfferedEndpoint
	t.Cleanup(func() { notOfferedEndpoint = old })
	serve := c.cloud.srv.Config.Handler
	answer := func(w http.ResponseWriter, r *http.Request) { serve.ServeHTTP(w, r) }
	c.cloud.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/pairings/redeem" {
			serve.ServeHTTP(w, r)
			return
		}
		answer(w, r)
	})
	placeholder := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<html>a page</html>")
	}
	lost := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}
	code := connectCode(t)
	for name, h := range map[string]http.HandlerFunc{"a placeholder page": placeholder, "no answer": lost} {
		answer = h
		notOfferedEndpoint = c.cloud.srv.URL
		status, out, errOut := c.connect(code)
		if status != ExitFailure || !strings.Contains(errOut, cloudNotOffered) || strings.Contains(errOut, "HTTP 404") || strings.Contains(errOut, "request (redemption) failed") {
			t.Fatalf("%s: %d %q %q", name, status, out, errOut)
		}
		if name == "no answer" && !strings.Contains(errOut, "(Details: ") {
			t.Fatalf("%s: the closed reason is missing: %q", name, errOut)
		}
		// Another service's failure keeps its own words.
		notOfferedEndpoint = old
		if status, _, errOut := c.connect(code); status != ExitFailure || strings.Contains(errOut, cloudNotOffered) || !strings.Contains(errOut, "failed") {
			t.Fatalf("%s, another service: %d %q", name, status, errOut)
		}
	}
	if _, watches := c.sent(); watches != 0 {
		t.Fatal("monitoring was paired without backups")
	}
	// A refusal from the service is not "not offered".
	notOfferedEndpoint = c.cloud.srv.URL
	answer = func(w http.ResponseWriter, r *http.Request) { serve.ServeHTTP(w, r) }
	c.cloud.mu.Lock()
	c.cloud.refuse = "server_limit"
	c.cloud.mu.Unlock()
	if status, _, errOut := c.connect(code); status != ExitFailure || strings.Contains(errOut, cloudNotOffered) || !strings.Contains(errOut, "all the servers in your plan are in use") {
		t.Fatalf("refused: %d %q", status, errOut)
	}
	c.cloud.mu.Lock()
	c.cloud.refuse = ""
	c.cloud.mu.Unlock()
	// And when it works, nothing changes.
	if status, out, errOut := c.connect(code); status != ExitOK || strings.Contains(out+errOut, cloudNotOffered) {
		t.Fatalf("connected: %d %q %q", status, out, errOut)
	}
}

func TestCloudNotOfferedFailures(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&hosted.Failure{Kind: hosted.KindRetry, Route: hosted.RouteRedeem, Reason: "host name not found"}, true},
		{&hosted.Failure{Kind: hosted.KindRetry, Route: hosted.RouteRedeem, Reason: "connection refused"}, true},
		{&hosted.Failure{Kind: hosted.KindRetry, Route: hosted.RouteRedeem, Status: 404, Reason: "an answer without the error envelope"}, true},
		{&hosted.Failure{Kind: hosted.KindMalformed, Route: hosted.RouteRedeem, Status: 200}, true},
		{&hosted.Failure{Kind: hosted.KindUnsupported, Route: hosted.RouteRedeem}, true},
		{fmt.Errorf("pairing: %w", &hosted.Failure{Kind: hosted.KindRetry, Route: hosted.RouteRedeem, Reason: "unreachable"}), true},
		{&hosted.Failure{Kind: hosted.KindRetry, Route: hosted.RouteRedeem, Reason: "cancelled"}, false},
		{&hosted.Failure{Kind: hosted.KindError, Route: hosted.RouteRedeem, Code: hosted.Maintenance, Status: 503}, false},
		{&hosted.Failure{Kind: hosted.KindError, Route: hosted.RouteRedeem, Code: hosted.PairingInvalid, Status: 400}, false},
		{errors.New("varlatchd is not running"), false},
	} {
		if got := cloudUnavailable(tc.err, notOfferedEndpoint); got != tc.want {
			t.Errorf("%v: %v", tc.err, got)
		}
		if cloudUnavailable(tc.err, "https://other.example") {
			t.Errorf("%v: not offered for another service", tc.err)
		}
	}
}
