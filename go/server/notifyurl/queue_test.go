// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/outbound"
)

func alert(n int) Message {
	return RenewalMessage(fmt.Sprintf("laptop-%d", n), "2 hours", "alice@example.com", "https://varlatch.example.com", "https://varlatch.example.com/me/renewals/rnw_"+fmt.Sprint(n))
}

// One alert per request, as an ntfy topic takes it: a plain-text POST to
// the URL with its query (an auth parameter), the Title and Click headers.
// Enqueueing the same request again sends nothing more.
func TestDeliversOncePerRequest(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath + "?auth=QmVhcmVy")
	m := alert(1)
	k.svc.Enqueue(k.identity, "rnw_1", m)
	k.svc.Enqueue(k.identity, "rnw_1", m)
	if o := k.await("rnw_1"); o.result != "delivered" || o.status != 200 {
		t.Fatalf("%+v", o)
	}
	k.svc.Enqueue(k.identity, "rnw_1", m)
	// A later request is delivered too, so the queue is still working when
	// the repeats are checked.
	k.svc.Enqueue(k.identity, "rnw_2", alert(2))
	k.await("rnw_2")
	got := k.recv.requests()
	if len(got) != 2 {
		t.Fatalf("%d requests: %+v", len(got), got)
	}
	r := got[0]
	if r.Method != "POST" || r.Path != topicPath || r.RawQuery != "auth=QmVhcmVy" ||
		r.Header.Get("Content-Type") != "text/plain; charset=utf-8" ||
		r.Header.Get("Title") != "Renewal request: laptop-1" ||
		r.Header.Get("Click") != "https://varlatch.example.com/me/renewals/rnw_1" ||
		r.Body != "laptop-1 asks for about 2 hours more for alice@example.com on https://varlatch.example.com." {
		t.Fatalf("%+v", r)
	}
	// The policy's single-request client: a new connection per alert, the
	// dialer's checks, no redirects, no proxy.
	if c := k.svc.httpClient(); c.CheckRedirect == nil || !outbound.SingleRequestTransport(c.Transport) {
		t.Fatal("not the policy's single-request client")
	}
}

// The body and the title are cut to ntfy's limits, at a character
// boundary; a title that is not ASCII is RFC 2047 encoded; control
// characters never reach a header; a Click that is no http(s) URL is left
// out.
func TestMessageLimits(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath)
	long := strings.Repeat("é", 3000) // 6000 bytes
	k.svc.Enqueue(k.identity, "rnw_long", Message{Title: "Machine\r\nX-Injected: 1 ✓ " + strings.Repeat("t", 400), Body: long, Click: "javascript:alert(1)"})
	if o := k.await("rnw_long"); o.result != "delivered" {
		t.Fatalf("%+v", o)
	}
	r := k.recv.requests()[0]
	if len(r.Body) > maxBody || len(r.Body) < maxBody-1 || !strings.HasPrefix(long, r.Body) {
		t.Fatalf("body of %d bytes", len(r.Body))
	}
	if r.Header.Get("X-Injected") != "" || r.Header.Get("Click") != "" {
		t.Fatalf("headers %+v", r.Header)
	}
	title, err := new(mime.WordDecoder).DecodeHeader(r.Header.Get("Title"))
	if err != nil || !strings.HasPrefix(title, "Machine  X-Injected: 1 ✓ ttt") || len(title) > maxTitle {
		t.Fatalf("title %q %v", title, err)
	}
}

// A person without a URL gets nothing; neither does an empty id.
func TestNoURLNoDelivery(t *testing.T) {
	k := newKit(t)
	k.svc.Enqueue(k.identity, "rnw_1", alert(1))
	if o := k.await("rnw_1"); o.result != "none" {
		t.Fatalf("%+v", o)
	}
	k.svc.Enqueue("", "rnw_2", alert(2))
	k.svc.Enqueue(k.identity, "", alert(3))
	if len(k.recv.requests()) != 0 || k.tried("rnw_2") {
		t.Fatal("sent")
	}
}

// block makes the receiver hold every request until release is called,
// signalling entered as each request enters the handler and counting how
// many it holds at once.
func (k *kit) block() (entered <-chan struct{}, release func(), maxInFlight *int32) {
	gate := make(chan struct{})
	ch := make(chan struct{}, 64)
	var in, most int32
	k.recv.mu.Lock()
	k.recv.handle = func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&in, 1)
		for {
			m := atomic.LoadInt32(&most)
			if n <= m || atomic.CompareAndSwapInt32(&most, m, n) {
				break
			}
		}
		select {
		case ch <- struct{}{}:
		default:
		}
		// Held until released, whatever the client does: an answer
		// before release would race the test's Drop or URL change.
		select {
		case <-gate:
		case <-time.After(10 * time.Second):
		}
		atomic.AddInt32(&in, -1)
	}
	k.recv.mu.Unlock()
	var once sync.Once
	return ch, func() { once.Do(func() { close(gate) }) }, &most
}

// Drop: a waiting alert is removed and never sent, an alert being sent is
// cut short, and a dropped request is never sent later.
func TestDropOnClose(t *testing.T) {
	k := newKit(t)
	k.svc.Concurrency = 1
	k.mustSet("https://example.com" + topicPath)
	entered, release, _ := k.block()
	defer release()
	k.svc.Enqueue(k.identity, "rnw_flight", alert(1))
	<-entered // in flight, held by the receiver
	k.svc.Enqueue(k.identity, "rnw_waiting", alert(2))
	k.svc.Drop("rnw_waiting")
	k.svc.Drop("rnw_flight")
	if o := k.await("rnw_flight"); o.result != "dropped" {
		t.Fatalf("in flight: %+v", o)
	}
	release()
	k.svc.Enqueue(k.identity, "rnw_waiting", alert(2))
	k.svc.Enqueue(k.identity, "rnw_after", alert(3))
	k.await("rnw_after")
	if k.tried("rnw_waiting") {
		t.Fatal("a dropped request was tried")
	}
	for _, r := range k.recv.requests() {
		if strings.Contains(r.Body, "laptop-2") {
			t.Fatal("a dropped request was sent")
		}
	}
}

// Changing or clearing the URL drops what waits for it and cuts short
// what is being sent to it; alerts queued after the change go to the new
// URL.
func TestDropOnURLChange(t *testing.T) {
	k := newKit(t)
	k.svc.Concurrency = 1
	k.mustSet("https://example.com" + topicPath)
	entered, release, _ := k.block()
	defer release()
	k.svc.Enqueue(k.identity, "rnw_flight", alert(1))
	<-entered
	k.svc.Enqueue(k.identity, "rnw_waiting", alert(2))
	k.mustSet("https://example.com/vl-new-topic")
	if o := k.await("rnw_flight"); o.result != "dropped" {
		t.Fatalf("in flight: %+v", o)
	}
	release()
	k.svc.Enqueue(k.identity, "rnw_new", alert(3))
	if o := k.await("rnw_new"); o.result != "delivered" {
		t.Fatalf("%+v", o)
	}
	if k.tried("rnw_waiting") {
		t.Fatal("an alert for the old URL was tried")
	}
	got := k.recv.requests()
	if last := got[len(got)-1]; last.Path != "/vl-new-topic" {
		t.Fatalf("sent to %s", last.Path)
	}

	// Clearing drops too.
	entered2, release2, _ := k.block()
	defer release2()
	k.svc.Enqueue(k.identity, "rnw_c1", alert(4))
	<-entered2
	k.svc.Enqueue(k.identity, "rnw_c2", alert(5))
	if err := k.svc.Clear(k.ctx, k.identity, "req_clear"); err != nil {
		t.Fatal(err)
	}
	if o := k.await("rnw_c1"); o.result != "dropped" {
		t.Fatalf("%+v", o)
	}
	if k.tried("rnw_c2") {
		t.Fatal("an alert for a cleared URL was tried")
	}
}

// A receiver slower than the timeout is cut off; the queue goes on.
func TestTimeout(t *testing.T) {
	k := newKit(t)
	k.svc.Timeout = 300 * time.Millisecond
	k.mustSet("https://example.com" + topicPath)
	_, release, _ := k.block()
	start := time.Now()
	k.svc.Enqueue(k.identity, "rnw_slow", alert(1))
	if o := k.await("rnw_slow"); o.result != "timeout" {
		t.Fatalf("%+v", o)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %s", d)
	}
	release()
}

// At most Concurrency alerts are in flight; Enqueue never waits for them.
func TestConcurrencyCap(t *testing.T) {
	k := newKit(t)
	k.svc.Concurrency = 2
	k.mustSet("https://example.com" + topicPath)
	entered, release, most := k.block()
	start := time.Now()
	for i := range 6 {
		k.svc.Enqueue(k.identity, fmt.Sprintf("rnw_%d", i), alert(i))
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Enqueue blocked for %s", d)
	}
	<-entered
	<-entered
	select {
	case <-entered:
		t.Fatal("a third alert in flight")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	for i := range 6 {
		if o := k.await(fmt.Sprintf("rnw_%d", i)); o.result != "delivered" {
			t.Fatalf("%d: %+v", i, o)
		}
	}
	if atomic.LoadInt32(most) != 2 {
		t.Fatalf("at most %d in flight", *most)
	}
}

// A full queue drops the new alert, without blocking.
func TestQueueFull(t *testing.T) {
	k := newKit(t)
	k.svc.Concurrency, k.svc.QueueSize = 1, 1
	k.mustSet("https://example.com" + topicPath)
	entered, release, _ := k.block()
	k.svc.Enqueue(k.identity, "rnw_a", alert(1))
	<-entered
	k.svc.Enqueue(k.identity, "rnw_b", alert(2))
	k.svc.Enqueue(k.identity, "rnw_c", alert(3))
	release()
	k.await("rnw_b")
	time.Sleep(100 * time.Millisecond)
	if k.tried("rnw_c") || !strings.Contains(k.logs.String(), "notification queue full") {
		t.Fatal("not dropped")
	}
}

// The addresses are decided again at every connection: a name that now
// resolves to a private, loopback or link-local address is refused before
// anything is sent (no request reaches the receiver).
func TestRefusedAtDialTime(t *testing.T) {
	for addr, reason := range map[string]string{
		"10.0.0.7":        "private_address",
		"127.0.0.1":       "host_only_address",
		"169.254.169.254": "host_only_address",
		"fe80::1":         "host_only_address",
	} {
		t.Run(addr, func(t *testing.T) {
			k := newKit(t)
			k.mustSet("https://example.com" + topicPath)
			k.resolve("example.com", addr)
			k.svc.Enqueue(k.identity, "rnw_1", alert(1))
			if o := k.await("rnw_1"); o.result != "refused" || o.reason != reason {
				t.Fatalf("%+v", o)
			}
			if len(k.recv.requests()) != 0 {
				t.Fatal("sent")
			}
		})
	}
}

// A redirect is never followed.
func TestRedirectNotFollowed(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath)
	k.recv.mu.Lock()
	k.recv.handle = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/elsewhere", http.StatusTemporaryRedirect)
	}
	k.recv.mu.Unlock()
	k.svc.Enqueue(k.identity, "rnw_1", alert(1))
	if o := k.await("rnw_1"); o.result != "redirect" || o.status != http.StatusTemporaryRedirect {
		t.Fatalf("%+v", o)
	}
	time.Sleep(100 * time.Millisecond)
	if got := k.recv.requests(); len(got) != 1 || got[0].Path != topicPath {
		t.Fatalf("%+v", got)
	}
}

// What the receiver answers is never kept: an error status is logged as
// its code only.
func TestReceiverAnswerNotLogged(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath)
	const answer = "receiver-said-this-private-thing"
	k.recv.mu.Lock()
	k.recv.handle = func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, answer, http.StatusForbidden)
	}
	k.recv.mu.Unlock()
	k.svc.Enqueue(k.identity, "rnw_1", alert(1))
	if o := k.await("rnw_1"); o.result != "status" || o.status != 403 {
		t.Fatalf("%+v", o)
	}
	if logs := k.logs.String(); strings.Contains(logs, answer) || !strings.Contains(logs, "status=403") {
		t.Fatalf("logs: %s", logs)
	}
}

// Across set, delivery, every kind of failure and clear, no log line holds
// the URL's path or query.
func TestNoURLInLogs(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath + "?auth=QmVhcmVy")
	k.svc.Enqueue(k.identity, "rnw_ok", alert(1))
	k.await("rnw_ok")
	k.recv.mu.Lock()
	k.recv.handle = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }
	k.recv.mu.Unlock()
	k.svc.Enqueue(k.identity, "rnw_500", alert(2))
	k.await("rnw_500")
	k.resolve("example.com", "10.9.9.9")
	k.svc.Enqueue(k.identity, "rnw_refused", alert(3))
	k.await("rnw_refused")
	k.resolve("example.com")
	k.svc.Enqueue(k.identity, "rnw_dns", alert(4))
	if o := k.await("rnw_dns"); o.result != "failed" || o.reason != "dns" {
		t.Fatalf("%+v", o)
	}
	if err := k.svc.Clear(k.ctx, k.identity, "req"); err != nil {
		t.Fatal(err)
	}
	logs := k.logs.String()
	if strings.Contains(logs, topicPath) || strings.Contains(logs, "QmVhcmVy") {
		t.Fatalf("a log line holds the URL:\n%s", logs)
	}
	if !strings.Contains(logs, "requestId=rnw_refused") || !strings.Contains(logs, "reason=private_address") {
		t.Fatalf("logs:\n%s", logs)
	}
}

// A URL sealed under a Root KEK this server no longer has is unreadable:
// shown as such, never sent to, and can be set again.
func TestUnreadableURL(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath)
	k.exec("UPDATE notification_urls SET root_kek_version = 7")
	st, err := k.svc.Get(k.ctx, k.identity)
	if err != nil || !st.Configured || st.Readable || st.Host != "" {
		t.Fatalf("%+v %v", st, err)
	}
	k.svc.Enqueue(k.identity, "rnw_1", alert(1))
	if o := k.await("rnw_1"); o.result != "unreadable" {
		t.Fatalf("%+v", o)
	}
	if st := k.mustSet("https://example.com" + topicPath); !st.Readable {
		t.Fatalf("%+v", st)
	}
	rows := k.auditRows(EventChanged)
	if len(rows) != 1 || !strings.Contains(rows[0], `"previousHost":null`) {
		t.Fatalf("%q", rows)
	}
}

// Close cuts short what is in flight and stops the workers; Enqueue does
// nothing after it.
func TestClose(t *testing.T) {
	k := newKit(t)
	k.mustSet("https://example.com" + topicPath)
	entered, release, _ := k.block()
	defer release()
	k.svc.Enqueue(k.identity, "rnw_1", alert(1))
	<-entered
	done := make(chan struct{})
	go func() { k.svc.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return")
	}
	k.svc.Enqueue(k.identity, "rnw_2", alert(2))
	time.Sleep(100 * time.Millisecond)
	if k.tried("rnw_2") {
		t.Fatal("tried after Close")
	}
}
