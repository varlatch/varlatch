// SPDX-License-Identifier: AGPL-3.0-or-later

package outbound

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
)

// closingServer answers its first request (keeping the connection open)
// and closes the connection on every later one without answering: what a
// server closing a reused connection looks like to the client. It counts
// connections and requests.
type closingServer struct {
	ln                    net.Listener
	mu                    sync.Mutex
	connections, requests int
}

func newClosingServer(t *testing.T) *closingServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &closingServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.connections++
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	return s
}

func (s *closingServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		io.Copy(io.Discard, req.Body)
		s.mu.Lock()
		s.requests++
		n := s.requests
		s.mu.Unlock()
		if n > 1 {
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok")
	}
}

func (s *closingServer) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connections, s.requests
}

// A single-request client's request reaches the server once: on a new
// connection each time, so a server closing it is an error, never a
// replay. The pooled client, on the same server, replays the request on
// a new connection (the case it guards against).
func TestASingleRequestIsNeverReplayed(t *testing.T) {
	dns := &fakeDNS{answers: map[string][]Answer{}, asked: map[string]int{}}
	p := policyOf(t, "127.0.0.1/32:*", dns, nil)
	for _, c := range []struct {
		name                  string
		client                *http.Client
		connections, requests int
	}{
		{"pooled", p.Client(SyncCheck), 2, 3},
		{"single request", p.SingleRequestClient(SyncCheck), 2, 2},
	} {
		srv := newClosingServer(t)
		url := "http://" + srv.ln.Addr().String() + "/api/v1/version"
		if body, err := get(c.client, url); err != nil || body != "ok" {
			t.Fatalf("%s: first request: %q %v", c.name, body, err)
		}
		if _, err := get(c.client, url); err == nil {
			t.Fatalf("%s: the second request was answered", c.name)
		}
		if conns, reqs := srv.counts(); conns != c.connections || reqs != c.requests {
			t.Fatalf("%s: %d connections, %d requests; want %d, %d", c.name, conns, reqs, c.connections, c.requests)
		}
	}
	if !SingleRequestTransport(p.SingleRequestClient(SyncCheck).Transport) || SingleRequestTransport(p.Client(SyncCheck).Transport) {
		t.Fatal("SingleRequestTransport")
	}
}
