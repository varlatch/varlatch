// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// The control socket hands the peer's uid, as SO_PEERCRED gave it, to the
// command: --request runs for a root peer, and is refused for the data
// directory's owner, through controlServer.handle itself (the uid faked, as a
// test cannot be root).
func TestTheControlSocketHandsThePeerToTheRequestRun(t *testing.T) {
	w := newSupplyWorld(t)
	id := "upr_" + strings.Repeat("p", 26)
	ident, err := w.env.backups.HostedOnlyIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w.take(t, id, upgraderequest.BackingUp)
	c, err := listenControl(w.env, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// The fake is set before the server starts and read atomically, and
	// restored only after the server closed (cleanups run last first).
	var fake atomic.Int32
	fake.Store(int32(os.Getuid()))
	peerOfConn = func(*net.UnixConn) (int, bool) { return int(fake.Load()), true }
	t.Cleanup(func() { peerOfConn = peerUID })
	go c.serve(context.Background())
	t.Cleanup(c.close)
	call := func() controlResponse {
		t.Helper()
		conn, err := net.Dial("unix", filepath.Join(w.in.data, ControlSocket))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		if err := json.NewEncoder(conn).Encode(controlRequest{Args: []string{"backup", "run", "--json", "--verify-remote", "--request", id}}); err != nil {
			t.Fatal(err)
		}
		var res controlResponse
		if err := json.NewDecoder(conn).Decode(&res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	held := w.stage(t, id, w.m.token, time.Now(), ident)
	// The owner's peer: refused, the credential still held.
	if res := call(); res.Status != ExitFailure || !strings.Contains(string(res.Stderr), "only root's host helper") {
		t.Fatalf("owner: %d %s", res.Status, res.Stderr)
	}
	if !w.env.staging.Held(id) {
		t.Fatal("a refused peer took the credential")
	}
	// Root's: the run claims it, checks the hosted copy and drops it.
	fake.Store(0)
	res := call()
	var out struct {
		HostedRemote *json.RawMessage `json:"hostedRemoteVerification"`
	}
	if res.Status != ExitOK || json.Unmarshal(res.Stdout, &out) != nil || out.HostedRemote == nil {
		t.Fatalf("root: %d %s %s", res.Status, res.Stdout, res.Stderr)
	}
	if w.env.staging.Held(id) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("the credential was kept, or not zeroed")
	}
}

// The parsed credential goes at its last use, the download, together with the
// held bytes: the restore check after it runs with neither.
func TestTheParsedCredentialIsClearedAtTheDownload(t *testing.T) {
	w := newSupplyWorld(t)
	id := "upr_" + strings.Repeat("q", 26)
	ident, err := w.env.backups.HostedOnlyIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w.take(t, id, upgraderequest.BackingUp)
	held := w.stage(t, id, w.m.token, time.Now(), ident)
	var parsed []byte
	lastUses := 0
	suppliedTestHooks.parsed = func(c *hosted.ReadCredential) { parsed = c.Token }
	suppliedTestHooks.lastUse = func(c *hosted.ReadCredential) {
		lastUses++
		if c.Token != nil || len(parsed) != len(w.m.token) || !bytes.Equal(parsed, make([]byte, len(parsed))) {
			t.Error("the parsed credential outlived its last use")
		}
		if w.env.staging.Held(id) || !bytes.Equal(held, make([]byte, len(held))) {
			t.Error("the held credential outlived its last use")
		}
	}
	t.Cleanup(func() { suppliedTestHooks.parsed, suppliedTestHooks.lastUse = nil, nil })
	if code, out, errOut := w.run(0, id); code != ExitOK {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if lastUses != 1 {
		t.Fatalf("the last use was seen %d times, want once, at the download", lastUses)
	}
}
