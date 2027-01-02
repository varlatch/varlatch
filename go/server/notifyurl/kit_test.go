// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/auth/authtest"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// The test kit: an installation in a temporary database with one person
// enrolled by a software authenticator (a trusted passkey) and signed in
// to the dashboard, the outbound policy of notification URLs with a
// resolver the test answers for, and a local TLS receiver standing in for
// every public address the resolver gives. Nothing leaves the machine:
// the policy's Dial connects only to the receiver.

const origin = "https://varlatch.example.com"

// publicAddress is what the fake resolver answers for a public name; the
// policy decides it as it decides any public address, then Dial connects
// to the local receiver instead.
const publicAddress = "93.184.216.34"

// topicPath is a topic path that must never appear in a log line, an
// audit event, an answer or an error.
const topicPath = "/vl-alerts-only-alice-knows"

const browserCSRF = "csrf-token-of-the-browser-under-test-0123456789"

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// receiver is the local ntfy stand-in.
type receiver struct {
	srv     *httptest.Server
	mu      sync.Mutex
	got     []received
	handle  func(w http.ResponseWriter, r *http.Request)
	arrived chan received
}

type received struct {
	Method, Path, RawQuery, Body string
	Header                       http.Header
}

func (r *receiver) requests() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received(nil), r.got...)
}

type kit struct {
	t        *testing.T
	ctx      context.Context
	store    *storage.DB
	auth     *auth.Service
	ring     *envelope.KeyRing
	key      []byte
	svc      *Service
	logs     *logBuffer
	recv     *receiver
	identity string
	session  string
	token    string
	passkey  *authtest.Key

	mu        sync.Mutex
	answers   map[string][]outbound.Answer
	outcomes  map[string]outcome
	outcomeCh chan string
}

func newKit(t *testing.T) *kit {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: filepath.Join(t.TempDir(), "varlatch.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := db.Init(ctx, store, "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		return query.New(tx).CreateInstallation(ctx, query.CreateInstallationParams{ID: "inst_test", KekCanary: "{}"})
	}); err != nil {
		t.Fatal(err)
	}
	k := &kit{t: t, ctx: ctx, store: store, key: envelope.GenerateKey(), logs: &logBuffer{},
		answers: map[string][]outbound.Answer{}, outcomes: map[string]outcome{}, outcomeCh: make(chan string, 64)}
	k.ring = envelope.NewKeyRing(1, k.key)
	u, _ := url.Parse(origin)
	k.auth = auth.New(store, auth.Options{PublicURL: u, RootKeys: k.ring})

	k.recv = &receiver{arrived: make(chan received, 64)}
	k.recv.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got := received{Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Body: string(body), Header: r.Header.Clone()}
		k.recv.mu.Lock()
		k.recv.got = append(k.recv.got, got)
		handle := k.recv.handle
		k.recv.mu.Unlock()
		k.recv.arrived <- got
		if handle != nil {
			handle(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"abc","event":"message"}`)
	}))
	t.Cleanup(k.recv.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(k.recv.srv.Certificate())
	receiverAddr := k.recv.srv.Listener.Addr().String()

	policy := outbound.New(nil, outbound.Options{
		Log: slog.New(slog.NewTextHandler(k.logs, nil)),
		TLS: &tls.Config{RootCAs: pool},
		Resolve: func(_ context.Context, name string) ([]outbound.Answer, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			if a, ok := k.answers[name]; ok {
				return a, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The policy decided address first; only the public stand-in
			// reaches the receiver, anything else would be a test bug.
			if address != net.JoinHostPort(publicAddress, "443") {
				return nil, errors.New("kit: a dial to an address other than the public stand-in")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, receiverAddr)
		},
		ConnectTimeout: 2 * time.Second,
		LookupTimeout:  2 * time.Second,
	})
	t.Cleanup(policy.Close)
	k.svc = &Service{Auth: k.auth, RootKeys: k.ring, Policy: policy, Log: slog.New(slog.NewTextHandler(k.logs, nil)), Timeout: 2 * time.Second}
	k.svc.delivered = func(requestID string, o outcome) {
		k.mu.Lock()
		k.outcomes[requestID] = o
		k.mu.Unlock()
		k.outcomeCh <- requestID
	}
	t.Cleanup(k.svc.Close)
	// The receiver's certificate names example.com: the public name every
	// test URL uses.
	k.resolve("example.com", publicAddress)

	k.passkey = authtest.New(t)
	reg := k.enroll(k.passkey)
	k.identity, k.session, k.token = reg.IdentityID, reg.Session.SessionID, reg.Session.SessionToken
	return k
}

func (k *kit) sessionToken() string { return k.token }

func browserBinding() string { return auth.CSRFBinding(browserCSRF) }

// exec runs one statement in a write job.
func (k *kit) exec(q string, args ...any) {
	k.t.Helper()
	if err := k.store.Write(k.ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(k.ctx, q, args...)
		return err
	}); err != nil {
		k.t.Fatal(err)
	}
}

// resolve makes name resolve to addresses (empty: does not resolve).
func (k *kit) resolve(name string, addresses ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(addresses) == 0 {
		delete(k.answers, name)
		return
	}
	var a []outbound.Answer
	for _, addr := range addresses {
		fam := 4
		if strings.Contains(addr, ":") {
			fam = 6
		}
		a = append(a, outbound.Answer{Address: addr, Family: fam})
	}
	k.answers[name] = a
}

// enroll is a person enrolled with a bootstrap grant in a browser: a
// trusted passkey and a dashboard session.
func (k *kit) enroll(key *authtest.Key) auth.Registration {
	k.t.Helper()
	// A second person enrolls the same way: the test reopens bootstrap.
	k.exec("UPDATE installation SET bootstrapped_at = NULL")
	g, err := k.auth.IssueBootstrapGrant(k.ctx)
	if err != nil {
		k.t.Fatal(err)
	}
	binding := auth.CSRFBinding(browserCSRF)
	o, err := k.auth.RegistrationOptions(k.ctx, binding, g.Token, nil)
	if err != nil {
		k.t.Fatal(err)
	}
	reg, err := k.auth.Register(k.ctx, binding, nil, key.Register(k.t, o, origin), "Phone", "192.0.2.1", "test")
	if err != nil {
		k.t.Fatal(err)
	}
	return reg
}

// set runs the whole ceremony: options for raw, an assertion with key,
// the change.
func (k *kit) set(raw string) (State, error) {
	k.t.Helper()
	o, err := k.svc.StartChange(k.ctx, k.identity, k.session, raw)
	if err != nil {
		return State{}, err
	}
	return k.svc.Change(k.ctx, k.identity, k.session, raw, k.passkey.Assert(k.t, o, origin), "req_set")
}

func (k *kit) mustSet(raw string) State {
	k.t.Helper()
	st, err := k.set(raw)
	if err != nil {
		k.t.Fatalf("set: %v", err)
	}
	return st
}

// await is the outcome of requestID's alert, once it was tried.
func (k *kit) await(requestID string) outcome {
	k.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		k.mu.Lock()
		o, ok := k.outcomes[requestID]
		k.mu.Unlock()
		if ok {
			return o
		}
		select {
		case <-k.outcomeCh:
		case <-deadline:
			k.t.Fatalf("no outcome for %s", requestID)
		}
	}
}

func (k *kit) tried(requestID string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.outcomes[requestID]
	return ok
}

// auditRows are the audit events of the given types, as stored (JSON
// columns as text).
func (k *kit) auditRows(types ...string) []string {
	k.t.Helper()
	rows, err := k.store.Reader().QueryContext(k.ctx, "SELECT event_type, resource, metadata FROM audit_events WHERE event_type IN ('"+strings.Join(types, "','")+"') ORDER BY event_order")
	if err != nil {
		k.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var typ, res, meta string
		if err := rows.Scan(&typ, &res, &meta); err != nil {
			k.t.Fatal(err)
		}
		out = append(out, typ+" "+res+" "+meta)
	}
	return out
}

func codeOf(err error) string {
	var de *domainerr.Error
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

func reasonOf(err error) string {
	var de *domainerr.Error
	if !errors.As(err, &de) {
		return ""
	}
	r, _ := de.Details.Get("reason")
	s, _ := r.(string)
	return s
}
