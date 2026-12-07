// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/publictls"
	"github.com/varlatch/varlatch/go/server/servecli"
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

type countingCLISource struct {
	hits *atomic.Int32
}

func (s countingCLISource) Get(context.Context, string, int64) ([]byte, error) {
	s.hits.Add(1)
	return nil, errors.New("test stub source")
}

func TestLauncherChannelHoldGatesServeCLIAndPublicTLS(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "vl-lc-s4-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	t.Setenv("TMPDIR", shortDir)

	var acmeHits atomic.Int32
	acmeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acmeHits.Add(1)
		http.Error(w, "test acme stub", http.StatusServiceUnavailable)
	}))
	t.Cleanup(acmeSrv.Close)

	caRootPath := filepath.Join(shortDir, "acme-ca-root.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: acmeSrv.Certificate().Raw})
	if err := os.WriteFile(caRootPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Reserve a free loopback port for listen_https.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	var cliHits atomic.Int32
	prevHook := conformanceCLIRelease
	conformanceCLIRelease = func(o *servecli.Options, _ *slog.Logger) {
		o.Source = countingCLISource{hits: &cliHits}
	}
	t.Cleanup(func() { conformanceCLIRelease = prevHook })

	extra := fmt.Sprintf(
		"backup_interval = off\nserve_cli = on\npublic_url = https://held.varlatch.test\nlisten_https = %s\nlisten_http_redirect = off\nacme_ca = %s\nacme_ca_root = %s\n",
		httpsAddr, acmeSrv.URL, caRootPath,
	)
	in := newInstall(t, extra)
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
		}, &hooks{
			launcherConn: serverEnd,
			publicTLS: func(o *publictls.Options) {
				o.CheckInterval = 50 * time.Millisecond
				o.Backoff = []time.Duration{50 * time.Millisecond}
			},
		})
	}()
	r.stopOnCleanup(t)

	// Wait for TypeReady from the held server.
	_ = launcherEnd.SetReadDeadline(time.Now().Add(15 * time.Second))
	msg, err := launcherchan.ReadMessage(launcherEnd)
	if err != nil || msg.Type != launcherchan.TypeReady {
		t.Fatalf("reading ready: msg=%+v err=%v\nstderr:\n%s", msg, err, r.stderr.String())
	}
	var addr string
	select {
	case addr = <-readyAddr:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for listener")
	}

	// While held: /healthz answers 200, /readyz answers 503, and neither
	// serve_cli nor the public TLS renewal loop has started.
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz while held: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz while held: status %d, want 200", resp.StatusCode)
	}
	resp, err = http.Get("http://" + addr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz while held: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz while held: status %d, want 503", resp.StatusCode)
	}

	time.Sleep(250 * time.Millisecond)
	if got := cliHits.Load(); got != 0 {
		t.Fatalf("serve_cli started while held before open: %d source calls", got)
	}
	if got := acmeHits.Load(); got != 0 {
		t.Fatalf("public TLS renewal loop started while held before open: %d ACME calls", got)
	}

	// Send TypeOpen: both serve_cli and the public TLS renewal loop must now start.
	_ = launcherEnd.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := launcherchan.WriteMessage(launcherEnd, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeOpen,
	}); err != nil {
		t.Fatalf("write open: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cliHits.Load() > 0 && acmeHits.Load() > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cliHits.Load() == 0 {
		t.Fatal("serve_cli did not start after open")
	}
	if acmeHits.Load() == 0 {
		t.Fatal("public TLS renewal loop did not start after open")
	}

	// Cleanly stop over the private channel.
	_ = launcherEnd.SetDeadline(time.Now().Add(5 * time.Second))
	if err := launcherchan.WriteMessage(launcherEnd, launcherchan.Message{
		ProtocolVersion: launcherchan.ProtocolVersion,
		Type:            launcherchan.TypeStop,
	}); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	if ack, err := launcherchan.ReadMessage(launcherEnd); err != nil || ack.Type != launcherchan.TypeStopAck {
		t.Fatalf("read stop ack: msg=%+v err=%v", ack, err)
	}
	select {
	case code := <-r.done:
		if code != ExitOK {
			t.Fatalf("exit code = %d, want %d\nstderr:\n%s", code, ExitOK, r.stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("varlatchd did not exit after channel stop")
	}
}
