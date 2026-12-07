// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
)

// Remote renewal's alerts end to end: the real auth service and this
// queue, wired as the daemon wires them, a machine enrolled and asking,
// the local receiver standing in for the person's ntfy topic.

// renewingMachine is an enrolled CLI session of the kit's person.
type renewingMachine struct {
	token string
	key   ed25519.PrivateKey
}

func (k *kit) machineCall(m *renewingMachine, operation, method, path, op string, body []byte) auth.MachineCall {
	p := auth.Proof{Operation: operation, Method: method, Path: path, OperationID: op, Body: body, Timestamp: time.Now().Unix()}
	p.Signature = ed25519.Sign(m.key, auth.ProofMessage("inst_test", auth.HashToken(m.token), p))
	return auth.MachineCall{Token: m.token, Proof: p, Peer: "192.0.2.50", RequestID: "req_machine"}
}

func randomID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// enrollMachine issues the person a CLI credential named build-box and
// enrolls it for remote renewal with their passkey.
func (k *kit) enrollMachine() *renewingMachine {
	t := k.t
	t.Helper()
	exp := time.Now().Add(2 * time.Hour).UnixMicro()
	name := "build-box"
	var issued auth.Issued
	if err := k.store.Write(k.ctx, func(tx *storage.Tx) error {
		var err error
		issued, err = auth.IssueCredential(k.ctx, tx, time.Now().UnixMicro(), auth.Issue{IdentityID: k.identity, Kind: auth.KindCLI, ExpiresAt: &exp, Name: &name})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &renewingMachine{token: issued.Token, key: priv}
	pk := base64.RawURLEncoding.EncodeToString(pub)
	op := randomID(t)
	body := fmt.Appendf(nil, `{"operation_id":%q,"public_key":%q}`, op, pk)
	en, _, err := k.auth.CreateEnrollment(k.ctx, k.machineCall(m, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", op, body), pk)
	if err != nil {
		t.Fatal(err)
	}
	o, err := k.auth.EnrollmentChallenge(k.ctx, en.ID, k.identity, k.session)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.auth.ConfirmEnrollment(k.ctx, en.ID, k.identity, k.session, k.passkey.Assert(t, o, origin), "req_confirm"); err != nil {
		t.Fatal(err)
	}
	return m
}

// ask makes a renewal request (op names it: the same op is a retry) with
// candidate's hash.
func (k *kit) ask(m *renewingMachine, op, candidate string) (auth.RenewalState, bool) {
	k.t.Helper()
	h := auth.HashToken(candidate)
	body := fmt.Appendf(nil, `{"operation_id":%q,"candidate_hash":%q}`, op, h)
	st, created, err := k.auth.CreateRenewal(k.ctx, k.machineCall(m, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, body), h)
	if err != nil {
		k.t.Fatal(err)
	}
	return st, created
}

func (k *kit) cancelRenewal(m *renewingMachine, id string) {
	k.t.Helper()
	if _, err := k.auth.CancelRenewal(k.ctx, k.machineCall(m, auth.ProofRenewalCancel, "DELETE", "/v1/auth/renewals/"+id, randomID(k.t), nil), id); err != nil {
		k.t.Fatal(err)
	}
}

// A person without a URL gets nothing; with one, a request's alert
// arrives once (its retry adds none) with the machine, the request's page
// and no secret; a request that closes while its alert is being sent is
// cut short, and nothing names the URL.
func TestRenewalAlertsEndToEnd(t *testing.T) {
	k := newKit(t)
	k.svc.Concurrency = 1
	k.auth.SetRenewalNotifier(k.svc)
	m := k.enrollMachine()

	// No URL: tried, nothing sent.
	a, created := k.ask(m, randomID(t), auth.GenerateToken(auth.KindCLI))
	if !created {
		t.Fatal("not created")
	}
	if o := k.await(a.RequestID); o.result != "none" {
		t.Fatalf("without a URL: %+v", o)
	}
	k.cancelRenewal(m, a.RequestID)

	// A URL: delivered once.
	k.mustSet("https://example.com" + topicPath)
	op := randomID(t)
	candidate := auth.GenerateToken(auth.KindCLI)
	b, _ := k.ask(m, op, candidate)
	if o := k.await(b.RequestID); o.result != "delivered" {
		t.Fatalf("%+v", o)
	}
	<-k.recv.arrived
	if again, created := k.ask(m, op, candidate); created || again.RequestID != b.RequestID {
		t.Fatalf("retry %+v %v", again, created)
	}
	got := k.recv.requests()
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	r := got[0]
	page := origin + "/me/renewals/" + b.RequestID
	if r.Method != "POST" || r.Path != topicPath || r.Header.Get("Title") != "Renewal request: build-box" || r.Header.Get("Click") != page ||
		!strings.HasPrefix(r.Body, "build-box asks for about 2 hours more for ") || !strings.HasSuffix(r.Body, " on "+origin+".") {
		t.Fatalf("%+v", r)
	}
	for _, secret := range []string{candidate, auth.HashToken(candidate), m.token, auth.HashToken(m.token), op} {
		if strings.Contains(r.Body+fmt.Sprint(r.Header), secret) {
			t.Fatal("the alert carries a token, a hash or the operation id")
		}
	}
	k.cancelRenewal(m, b.RequestID)

	// Closed while being sent: the receiver holds the alert until the
	// machine cancels the request; the delivery is cut short. Wait on a
	// handler-local channel (not k.recv.arrived, which still holds request
	// b's earlier delivery) so cancellation runs only once c is in flight.
	release := make(chan struct{})
	entered := make(chan struct{})
	var enterOnce sync.Once
	k.recv.mu.Lock()
	k.recv.handle = func(w http.ResponseWriter, r *http.Request) {
		enterOnce.Do(func() { close(entered) })
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	k.recv.mu.Unlock()
	defer close(release)
	c, _ := k.ask(m, randomID(t), auth.GenerateToken(auth.KindCLI))
	<-entered
	k.cancelRenewal(m, c.RequestID)
	if o := k.await(c.RequestID); o.result != "dropped" {
		t.Fatalf("closed while sending: %+v", o)
	}

	if strings.Contains(k.logs.String(), topicPath) {
		t.Fatal("the URL reached a log line")
	}
	for _, row := range k.auditRows("authentication.renewal_requested", "authentication.renewal_cancelled") {
		if strings.Contains(row, topicPath) || strings.Contains(row, "example.com") {
			t.Fatalf("the URL reached an audit event: %s", row)
		}
	}
}

func TestAbout(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                            "1 minute",
		40 * time.Second:             "1 minute",
		10 * time.Minute:             "10 minutes",
		89 * time.Minute:             "89 minutes",
		90 * time.Minute:             "2 hours",
		2*time.Hour - 29*time.Second: "2 hours",
		3*time.Hour + 30*time.Minute: "4 hours",
		47 * time.Hour:               "47 hours",
		48 * time.Hour:               "2 days",
		7*24*time.Hour - 3*time.Hour: "7 days",
		-time.Hour:                   "1 minute",
	} {
		if got := about(d); got != want {
			t.Errorf("about(%v) = %q, want %q", d, got, want)
		}
	}
}
