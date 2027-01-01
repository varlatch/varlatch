// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// Delivery defaults.
const (
	// DefaultTimeout bounds one delivery: resolution, connection, TLS, the
	// request and its answer.
	DefaultTimeout = 10 * time.Second
	// DefaultConcurrency caps deliveries in flight.
	DefaultConcurrency = 4
	// DefaultQueueSize caps deliveries waiting.
	DefaultQueueSize = 256
	// seenFor is how long a request id is remembered, so it is delivered
	// at most once: well past a renewal request's 10 minutes.
	seenFor = time.Hour
)

// ntfy's limits (docs.ntfy.sh/publish): a message over 4,096 bytes is
// sent as an attachment instead, and a title over 1 KB is refused.
const (
	maxBody  = 4096
	maxTitle = 256
	maxClick = 2048
)

// Message is one alert, as an ntfy topic takes it: the body as plain text,
// the Title header, and the Click header (the page the notification opens).
type Message struct {
	Title string
	Body  string
	Click string
}

// RenewalMessage is a renewal request's alert (no token, no secret
// names, no Organization data): "<machine> asks for about <estimate> more
// for <email> on <dashboard address>.", opening the request's page.
func RenewalMessage(machine, estimate, email, dashboard, page string) Message {
	return Message{
		Title: "Renewal request: " + machine,
		Body:  machine + " asks for about " + estimate + " more for " + email + " on " + dashboard + ".",
		Click: page,
	}
}

// Notifier is what a renewal request calls after it commits: Enqueue for
// a new pending request, Drop when it closes (approved, denied, expired,
// cancelled, refused, capped or its chain ended). Neither blocks.
type Notifier interface {
	Enqueue(identityID, requestID string, m Message)
	Drop(requestID string)
}

var _ Notifier = (*Service)(nil)

type job struct {
	identityID, requestID string
	gen                   uint64
	msg                   Message
	cancel                context.CancelFunc // set once in flight
}

type queueState struct {
	ctx     context.Context
	stop    context.CancelFunc
	closed  bool
	gens    map[string]uint64    // per identity: bumped when the URL changes
	pending []*job               // waiting, oldest first
	active  map[string]*job      // by request id: waiting or in flight
	seen    map[string]time.Time // request ids enqueued or dropped
	workers int
	done    chan struct{} // closed when workers reaches 0 after Close
}

// queue is the queue's state, made on first use; s.mu is held.
func (s *Service) queue() *queueState {
	if s.q == nil {
		ctx, stop := context.WithCancel(context.Background())
		s.q = &queueState{ctx: ctx, stop: stop, gens: map[string]uint64{}, active: map[string]*job{}, seen: map[string]time.Time{}}
	}
	return s.q
}

func positive[T int | time.Duration](v, def T) T {
	if v > 0 {
		return v
	}
	return def
}

// Enqueue queues an alert of a renewal request to identityID's
// notification URL, after the request committed. At most once per
// request: a request id already enqueued or dropped is ignored. It never
// blocks: a full queue drops the alert. A person without a URL gets
// nothing.
func (s *Service) Enqueue(identityID, requestID string, m Message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.queue()
	if q.closed || identityID == "" || requestID == "" {
		return
	}
	now := s.now()
	for id, at := range q.seen {
		if now.Sub(at) > seenFor {
			delete(q.seen, id)
		}
	}
	if _, ok := q.seen[requestID]; ok {
		return
	}
	q.seen[requestID] = now
	if len(q.pending) >= positive(s.QueueSize, DefaultQueueSize) {
		s.log().Warn("varlatchd: notification queue full; alert dropped", "requestId", requestID, "identityId", identityID)
		return
	}
	j := &job{identityID: identityID, requestID: requestID, gen: q.gens[identityID], msg: m}
	q.pending = append(q.pending, j)
	q.active[requestID] = j
	if q.workers < positive(s.Concurrency, DefaultConcurrency) {
		q.workers++
		go s.work(q)
	}
}

// Drop forgets a request's alert: removed if it waits, cut short if it is
// being sent, and never sent later. For a request that closed.
func (s *Service) Drop(requestID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.queue()
	q.seen[requestID] = s.now()
	if j := q.active[requestID]; j != nil {
		s.forget(q, j)
	}
}

// urlChanged drops every alert waiting for or being sent to identityID's
// URL: it was set, changed or cleared.
func (s *Service) urlChanged(identityID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.queue()
	q.gens[identityID]++
	for _, j := range q.active {
		if j.identityID == identityID {
			s.forget(q, j)
		}
	}
}

// forget removes j from the queue, cancelling it if in flight; s.mu is
// held.
func (s *Service) forget(q *queueState, j *job) {
	delete(q.active, j.requestID)
	if j.cancel != nil {
		j.cancel()
		return
	}
	for i, p := range q.pending {
		if p == j {
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			break
		}
	}
}

// Close drops what waits, cuts short what is being sent and waits for the
// workers to stop. Enqueue does nothing after it.
func (s *Service) Close() {
	s.mu.Lock()
	q := s.queue()
	if q.closed {
		s.mu.Unlock()
		return
	}
	q.closed = true
	q.stop()
	for _, j := range q.active {
		s.forget(q, j)
	}
	var done chan struct{}
	if q.workers > 0 {
		done = make(chan struct{})
		q.done = done
	}
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

// work sends waiting alerts, one at a time, until none waits.
func (s *Service) work(q *queueState) {
	for {
		s.mu.Lock()
		if len(q.pending) == 0 || q.closed {
			q.workers--
			if q.workers == 0 && q.done != nil {
				close(q.done)
			}
			s.mu.Unlock()
			return
		}
		j := q.pending[0]
		q.pending = q.pending[1:]
		ctx, cancel := context.WithTimeout(q.ctx, positive(s.Timeout, DefaultTimeout))
		j.cancel = cancel
		s.mu.Unlock()

		send := s.deliver
		if s.send != nil {
			send = s.send
		}
		outcome := send(ctx, j)
		cancel()
		s.mu.Lock()
		if q.active[j.requestID] == j {
			delete(q.active, j.requestID)
		}
		s.mu.Unlock()
		outcome.log(s, j)
		if s.delivered != nil {
			s.delivered(j.requestID, outcome)
		}
	}
}

// outcome is a delivery's result, as logged: never the URL, never what
// the receiver answered beyond its status code.
type outcome struct {
	result string // delivered, status, refused, redirect, timeout, dropped, failed, unreadable, none
	reason string
	status int
}

func (o outcome) log(s *Service, j *job) {
	attrs := []any{"requestId", j.requestID, "identityId", j.identityID, "result", o.result}
	if o.reason != "" {
		attrs = append(attrs, "reason", o.reason)
	}
	if o.status != 0 {
		attrs = append(attrs, "status", o.status)
	}
	switch o.result {
	case "delivered", "dropped", "none":
		s.log().Info("varlatchd: notification alert", attrs...)
	default:
		s.log().Warn("varlatchd: notification alert not delivered", attrs...)
	}
}

// deliver sends one alert, if its URL is still the one it was queued for.
func (s *Service) deliver(ctx context.Context, j *job) outcome {
	s.mu.Lock()
	current := s.q.gens[j.identityID] == j.gen
	s.mu.Unlock()
	if !current || ctx.Err() != nil {
		return outcome{result: "dropped"}
	}
	row, err := query.New(s.store().Reader()).NotificationURLOf(ctx, j.identityID)
	if errors.Is(err, sql.ErrNoRows) {
		return outcome{result: "none"}
	}
	if err != nil {
		return outcome{result: "failed", reason: "storage"}
	}
	raw, ok := s.open(row)
	if !ok {
		return outcome{result: "unreadable"}
	}
	target, err := url.Parse(raw)
	if err != nil || target.Scheme != "https" || target.User != nil || target.Host == "" {
		return outcome{result: "refused", reason: string(outbound.Scheme)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), strings.NewReader(clip(j.msg.Body, maxBody)))
	if err != nil {
		return outcome{result: "failed", reason: "request"}
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if t := headerText(j.msg.Title, maxTitle); t != "" {
		req.Header.Set("Title", t)
	}
	if c := clickURL(j.msg.Click); c != "" {
		req.Header.Set("Click", c)
	}
	resp, err := s.httpClient().Do(req)
	if resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
	if err != nil {
		return classify(ctx, err, resp)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
			return outcome{result: "redirect", status: resp.StatusCode}
		}
		return outcome{result: "status", status: resp.StatusCode}
	}
	return outcome{result: "delivered", status: resp.StatusCode}
}

// httpClient is the policy's single-request client: each alert on a new
// connection, sent at most once, checked as it connects; no redirects, no
// proxy.
func (s *Service) httpClient() *http.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		s.client = s.Policy.SingleRequestClient(outbound.NotificationURL)
	}
	return s.client
}

// classify is a failed request's outcome. err's text names the URL
// (*url.Error), so it is never kept.
func classify(ctx context.Context, err error, resp *http.Response) outcome {
	if r := outbound.RefusalOf(err); r != nil {
		return outcome{result: "refused", reason: string(r.Reason)}
	}
	if resp != nil && resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return outcome{result: "redirect", status: resp.StatusCode}
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return outcome{result: "timeout"}
	case ctx.Err() != nil:
		return outcome{result: "dropped"}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return outcome{result: "failed", reason: "dns"}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return outcome{result: "timeout"}
	}
	return outcome{result: "failed", reason: "connection"}
}

// clip cuts s to at most n bytes, at a character boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// headerText is one line of text for a header: control characters become
// spaces, at most n bytes, and RFC 2047 encoded when not ASCII (ntfy
// decodes it; not every client sends raw UTF-8 in headers).
func headerText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(clip(s, n))
	for _, r := range s {
		if r > 0x7e {
			return mime.BEncoding.Encode("utf-8", s)
		}
	}
	return s
}

// clickURL is the Click header: an absolute http or https URL, else none.
func clickURL(s string) string {
	if s == "" || len(s) > maxClick || strings.ContainsAny(s, "\r\n\t ") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.String()
}
