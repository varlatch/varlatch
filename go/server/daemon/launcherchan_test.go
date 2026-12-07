// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/server/db"
)

func TestLauncherChannelHeldStartOpenHealthAndStop(t *testing.T) {
	// Use a short /tmp path so the Unix control socket stays under Linux's
	// 107-byte sun_path limit even when TMPDIR is long.
	shortDir, err := os.MkdirTemp("/tmp", "vl-lc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	t.Setenv("TMPDIR", shortDir)
	in := newInstall(t, "backup_interval = off\n")
	launcherEnd, serverEnd := net.Pipe()
	t.Cleanup(func() {
		_ = launcherEnd.Close()
		_ = serverEnd.Close()
	})

	r := &running{signals: make(chan os.Signal, 1), done: make(chan int, 1), exited: make(chan struct{}), stderr: &syncBuffer{}}
	readyAddr := make(chan string, 1)
	go func() {
		defer close(r.exited)
		r.done <- serve(Options{
			ConfigPath: in.conf,
			Stderr:     r.stderr,
			Signals:    r.signals,
			Ready:      func(a net.Addr) { readyAddr <- a.String() },
		}, &hooks{launcherConn: serverEnd})
	}()
	r.stopOnCleanup(t)

	// 1. Server sends TypeReady over the private channel while held.
	_ = launcherEnd.SetReadDeadline(time.Now().Add(15 * time.Second))
	msg, err := launcherchan.ReadMessage(launcherEnd)
	if err != nil {
		t.Fatalf("reading ready message: %v\nstderr:\n%s", err, r.stderr.String())
	}
	if msg.Type != launcherchan.TypeReady || msg.Ready == nil {
		t.Fatalf("got %+v, want TypeReady", msg)
	}
	if msg.Ready.Version != buildinfo.Version || msg.Ready.SchemaVersion != db.SchemaVersion {
		t.Fatalf("ready version/schema = %q/%d, want %q/%d", msg.Ready.Version, msg.Ready.SchemaVersion, buildinfo.Version, db.SchemaVersion)
	}
	if !msg.Ready.Serving || !msg.Ready.Healthy || !msg.Ready.Checks.Schema || !msg.Ready.Checks.RootKEK || !msg.Ready.Checks.Installation {
		t.Fatalf("unexpected ready checks: %+v", msg.Ready)
	}

	var addr string
	select {
	case addr = <-readyAddr:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for listener addr")
	}
	base := "http://" + addr

	// 2. While held: /healthz answers 200, while /readyz and /v1/meta answer 503.
	checkHTTP := func(path string, want int) {
		t.Helper()
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET %s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
	checkHTTP("/healthz", http.StatusOK)
	checkHTTP("/readyz", http.StatusServiceUnavailable)
	checkHTTP("/v1/meta", http.StatusServiceUnavailable)

	// 3. Health query over the channel while held reports healthy=true, held=true.
	_ = launcherEnd.SetDeadline(time.Now().Add(5 * time.Second))
	if err := launcherchan.WriteMessage(launcherEnd, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeHealthReq,
	}); err != nil {
		t.Fatalf("write health req (held): %v", err)
	}
	hmsg, err := launcherchan.ReadMessage(launcherEnd)
	if err != nil || hmsg.Type != launcherchan.TypeHealthResp || hmsg.Health == nil {
		t.Fatalf("read health resp (held): msg=%+v err=%v", hmsg, err)
	}
	if !hmsg.Health.Healthy || !hmsg.Health.Held || !hmsg.Health.Serving {
		t.Fatalf("unexpected held health check: %+v", hmsg.Health)
	}

	// 4. Send TypeOpen: server lifts the hold and serves normally.
	if err := launcherchan.WriteMessage(launcherEnd, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeOpen,
	}); err != nil {
		t.Fatalf("write open: %v", err)
	}

	// Poll /readyz until 200 (hold lifted).
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz never reached 200 after open")
		}
		time.Sleep(20 * time.Millisecond)
	}
	checkHTTP("/healthz", http.StatusOK)
	checkHTTP("/v1/meta", http.StatusOK)

	// 5. Health query after open reports healthy=true, held=false.
	_ = launcherEnd.SetDeadline(time.Now().Add(5 * time.Second))
	if err := launcherchan.WriteMessage(launcherEnd, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeHealthReq,
	}); err != nil {
		t.Fatalf("write health req (open): %v", err)
	}
	hmsg, err = launcherchan.ReadMessage(launcherEnd)
	if err != nil || hmsg.Type != launcherchan.TypeHealthResp || hmsg.Health == nil {
		t.Fatalf("read health resp (open): msg=%+v err=%v", hmsg, err)
	}
	if !hmsg.Health.Healthy || hmsg.Health.Held || !hmsg.Health.Serving {
		t.Fatalf("unexpected open health check: %+v", hmsg.Health)
	}

	// 6. Send TypeStop over the channel: server shuts down cleanly with ExitOK.
	if err := launcherchan.WriteMessage(launcherEnd, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeStop,
	}); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	ack, err := launcherchan.ReadMessage(launcherEnd)
	if err != nil || ack.Type != launcherchan.TypeStopAck {
		t.Fatalf("read stop ack: msg=%+v err=%v", ack, err)
	}
	select {
	case code := <-r.done:
		if code != ExitOK {
			t.Fatalf("exit code after channel stop = %d, want %d\nstderr:\n%s", code, ExitOK, r.stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("varlatchd did not exit after channel stop")
	}
}

func TestInvalidLauncherFDRefusesStart(t *testing.T) {
	in := newInstall(t, "backup_interval = off\n")
	t.Setenv(launcherchan.EnvFD, "not-a-fd")
	var stderr syncBuffer
	code := Serve(Options{ConfigPath: in.conf, Stderr: &stderr})
	if code != ExitConfig {
		t.Fatalf("invalid VARLATCH_LAUNCHER_FD: exit %d, want %d (stderr=%s)", code, ExitConfig, stderr.String())
	}
	if got := stderr.String(); got == "" || fmt.Sprintf("%s", got) == "" {
		t.Fatalf("expected error on stderr")
	}
}
