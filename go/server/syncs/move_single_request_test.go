// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// A move's read goes through the outbound policy's single-request client:
// against a Coolify that answers GET /version and then closes the
// connection on every request without answering, each request it gets
// (the read's own retry included) follows a BeforeRead check; net/http
// sends none on its own.
func TestAMoveReadIsNeverReplayedPastItsCheck(t *testing.T) {
	defer func(d time.Duration) { vsync.MoveRetryDelay = d }(vsync.MoveRetryDelay)
	vsync.MoveRetryDelay = time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	requests := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(r)
					if err != nil {
						return
					}
					io.Copy(io.Discard, req.Body)
					mu.Lock()
					requests++
					first := requests == 1
					mu.Unlock()
					if !first {
						return
					}
					io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n\"4.7.10\"")
				}
			}(c)
		}
	}()
	entries, err := outbound.ParseAllow("127.0.0.1/32:*")
	if err != nil {
		t.Fatal(err)
	}
	policy := outbound.New(entries, outbound.Options{})
	defer policy.Close()
	s := &Service{Policy: policy}
	checks := 0
	_, err = vsync.ReadCoolifyMove(context.Background(), &vsync.Request{
		BaseIdentity: "http://" + ln.Addr().String(), Destination: vsync.Fields{{Key: "applicationUuid", Value: "app-uuid-1"}},
		Credential: "token", CredentialKind: vsync.Token, Client: s.singleRequestClientFor("org", "pcn", outbound.SyncCheck),
		BeforeRead: func(context.Context) error { checks++; return nil },
	}, true)
	if err == nil {
		t.Fatal("the read succeeded")
	}
	mu.Lock()
	defer mu.Unlock()
	// /version, the application, and its one retry: three checks, three
	// requests.
	if requests != 3 || checks != 3 {
		t.Fatalf("%d requests, %d checks", requests, checks)
	}
	if !outbound.SingleRequestTransport(policy.SingleRequestClient(outbound.SyncCheck).Transport) {
		t.Fatal("the policy's single-request transport reuses connections")
	}
}
