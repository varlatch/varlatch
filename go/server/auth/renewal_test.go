// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
)

// Remote renewal (ADR-0074 slice 1a): enrollment, the machine's request,
// its status, approval, activation and the chain's end, through the
// service with a clock the tests move, a software passkey and Ed25519
// machine keys made at run time.

const testInstallation = "inst_test"

// machine is an enrolled CLI session: its bearer, credential and key.
type machine struct {
	token, id string
	key       ed25519.PrivateKey
	pub       string
}

func machineKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.RawURLEncoding.EncodeToString(pub)
}

func newOperationID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if err := e.store.Write(e.ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(e.ctx, sql, args...)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) micros() int64 { return e.clock.now().UnixMicro() }

// cliToken issues a person's CLI credential expiring after ttl.
func (e *env) cliToken(identityID string, ttl time.Duration) (string, string) {
	e.t.Helper()
	exp := e.clock.now().Add(ttl).UnixMicro()
	name := "build-box"
	var issued auth.Issued
	if err := e.store.Write(e.ctx, func(tx *storage.Tx) error {
		var err error
		issued, err = auth.IssueCredential(e.ctx, tx, e.micros(), auth.Issue{IdentityID: identityID, Kind: auth.KindCLI, ExpiresAt: &exp, Name: &name})
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return issued.Token, issued.CredentialID
}

// signed is a machine call signed with key at the clock's time plus skew.
func (e *env) signed(key ed25519.PrivateKey, token, operation, method, path, operationID string, body []byte, skew time.Duration) auth.MachineCall {
	p := auth.Proof{Operation: operation, Method: method, Path: path, OperationID: operationID, Body: body, Timestamp: e.clock.now().Add(skew).Unix()}
	p.Signature = ed25519.Sign(key, auth.ProofMessage(testInstallation, auth.HashToken(token), p))
	ua := "varlatch-cli/0.58.0 (linux; x64)"
	return auth.MachineCall{Token: token, Proof: p, Peer: "192.0.2.50", UserAgent: &ua, RequestID: "req_machine"}
}

func enrollBody(op, pub string) []byte {
	return fmt.Appendf(nil, `{"operation_id":%q,"public_key":%q}`, op, pub)
}

func renewBody(op, candidate string) []byte {
	return fmt.Appendf(nil, `{"operation_id":%q,"candidate_hash":%q}`, op, candidate)
}

// stage proposes a key for a fresh CLI credential: the enrollment pending.
func (e *env) stage(t *testing.T, identityID string) (*machine, auth.RenewalEnrollment) {
	t.Helper()
	m := &machine{}
	m.token, m.id = e.cliToken(identityID, 2*time.Hour)
	m.key, m.pub = machineKey(t)
	op := newOperationID(t)
	en, created, err := e.svc.CreateEnrollment(e.ctx, e.signed(m.key, m.token, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", op, enrollBody(op, m.pub), 0), auth.MachineKey{Ed25519: m.pub}, "")
	if err != nil || !created || en.Status != auth.EnrollmentPending {
		t.Fatalf("enrollment %+v %v %v", en, created, err)
	}
	return m, en
}

// enrollMachine stages and confirms with the person's trusted passkey.
func (e *env) enrollMachine(t *testing.T, me signedIn, k *softKey) *machine {
	t.Helper()
	m, en := e.stage(t, me.identityID)
	o, err := e.svc.EnrollmentChallenge(e.ctx, en.ID, me.identityID, me.session.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := e.svc.ConfirmEnrollment(e.ctx, en.ID, me.identityID, me.session.ID, k.Assert(t, o, origin), nil, false, "req_confirm")
	if err != nil || confirmed.Status != auth.EnrollmentConfirmed || confirmed.ChainID == nil {
		t.Fatalf("confirm %+v %v", confirmed, err)
	}
	return m
}

// ask makes a renewal request with a fresh candidate, returning the
// candidate token too.
func (e *env) ask(t *testing.T, m *machine) (auth.RenewalState, string, string, error) {
	t.Helper()
	candidate := auth.GenerateToken(auth.KindCLI)
	op := newOperationID(t)
	st, _, err := e.askWith(m, op, auth.HashToken(candidate))
	return st, candidate, op, err
}

func (e *env) askWith(m *machine, op, candidateHash string) (auth.RenewalState, bool, error) {
	return e.svc.CreateRenewal(e.ctx, e.signed(m.key, m.token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, renewBody(op, candidateHash), 0), candidateHash)
}

func (e *env) status(m *machine, token, op string) (auth.RenewalState, error) {
	return e.svc.RenewalStatus(e.ctx, e.signed(m.key, token, auth.ProofRenewalStatus, "GET", "/v1/auth/renewals", op, nil, 0))
}

func (e *env) cancel(m *machine, token, requestID string) (auth.RenewalState, error) {
	op := newOperationID(e.t)
	return e.svc.CancelRenewal(e.ctx, e.signed(m.key, token, auth.ProofRenewalCancel, "DELETE", "/v1/auth/renewals/"+requestID, op, nil, 0), requestID)
}

// challenge renders the page and starts approving at its quote.
func (e *env) challenge(t *testing.T, me signedIn, requestID string) auth.RequestOptions {
	t.Helper()
	page, err := e.svc.GetRenewalPage(e.ctx, requestID, me.identityID)
	if err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.RenewalChallenge(e.ctx, requestID, me.identityID, me.session.ID, page.QuotedExpiresAt, page.SettingsVersion)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func (e *env) approve(t *testing.T, me signedIn, k *softKey, requestID string) (auth.RenewalPage, error) {
	t.Helper()
	o := e.challenge(t, me, requestID)
	return e.svc.ApproveRenewal(e.ctx, requestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req_approve")
}

func (e *env) events(typ string) int {
	return e.count(`SELECT count(*) FROM audit_events WHERE event_type = ?`, typ)
}

func ruleOf(err error) (string, *auth.RenewalRefusal) {
	var r *auth.RenewalRefusal
	if errors.As(err, &r) {
		return r.Rule, r
	}
	return "", nil
}

// otherPerson is a second, invited person (no Installation Admin) signed
// in to the dashboard.
func (e *env) otherPerson(t *testing.T, owner string) signedIn {
	t.Helper()
	token := "vlt_invite_" + strings.Repeat("x", 44)
	e.exec(`INSERT INTO organizations (id, slug, name, wrapped_org_kek) VALUES ('org_other', 'other', 'Other', '{}')`)
	e.exec(`INSERT INTO setup_grants (id, kind, token_hash, expires_at, invite_organization_id, invite_role, invite_name, created_by, created_at)
	        VALUES ('sgr_other', 'invite', ?, ?, 'org_other', 'member', 'Dana', ?, ?)`,
		auth.HashToken(token), e.clock.now().Add(time.Hour).UnixMicro(), owner, e.micros())
	reg := e.enrollWith(newSoftKey(t), "another-browser-csrf-token-0123456789abcdef", token)
	s := e.session(reg.Session.SessionToken)
	b, err := e.svc.MintBearer(e.ctx, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ := e.svc.Authenticate(e.ctx, b.Token)
	return signedIn{identityID: reg.IdentityID, session: s, principal: p}
}

// The model's main trace through the service: enroll, renew, approve,
// install (first use activates), with the source's expiry capped to the
// renewal's and the source superseded once the renewal is used.
func TestRemoteRenewalMainTrace(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	// A 30-minute renewal length, so approval lowers the source's expiry.
	if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, 1800, 7*86400, auth.RememberedChange{}, nil, "req_set"); err != nil {
		t.Fatal(err)
	}
	m := e.enrollMachine(t, me, k)
	if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND renewal_key = ? AND chain_id IS NOT NULL AND chain_started_at IS NOT NULL`, m.id, m.pub); n != 1 {
		t.Fatal("enrollment did not start the chain")
	}
	e.clock.add(30 * time.Minute)
	st, candidate, op, err := e.ask(t, m)
	if err != nil || st.Status != auth.RenewalPending || st.EstimateExpiresAt == 0 {
		t.Fatalf("request %+v %v", st, err)
	}
	if got, err := e.status(m, m.token, op); err != nil || got.Status != auth.RenewalPending || got.RequestID != st.RequestID {
		t.Fatalf("status %+v %v", got, err)
	}
	list, err := e.svc.ListPendingRenewals(e.ctx, me.identityID)
	if err != nil || len(list) != 1 || list[0].ID != st.RequestID || list[0].Machine != "build-box" {
		t.Fatalf("pending list %+v %v", list, err)
	}
	page, err := e.svc.GetRenewalPage(e.ctx, st.RequestID, me.identityID)
	if err != nil || page.Email == nil || page.DashboardURL == nil || *page.DashboardURL != origin+"/" || !page.ShortensSource || page.Capped {
		t.Fatalf("page %+v %v", page, err)
	}
	if page.QuotedExpiresAt%60_000_000 != 0 || page.QuotedExpiresAt > e.micros()+1800_000_000 || page.QuotedExpiresAt <= e.micros()+1740_000_000 {
		t.Fatalf("quote %d at %d", page.QuotedExpiresAt, e.micros())
	}
	approved, err := e.approve(t, me, k, st.RequestID)
	if err != nil || approved.State.Status != auth.RenewalApproved || approved.State.Credential == nil {
		t.Fatalf("approval %+v %v", approved, err)
	}
	newID := approved.State.Credential.ID
	if approved.State.Credential.ExpiresAt != page.QuotedExpiresAt || approved.State.Credential.Activated {
		t.Fatalf("new credential %+v", approved.State.Credential)
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND expires_at = ?`, m.id, page.QuotedExpiresAt); n != 1 {
		t.Fatal("source expiry not lowered to the renewal's")
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND token_hash = ? AND renewed_from = ? AND renewal_key = ? AND name = 'build-box'
	                 AND evidence_user_verified = 1 AND chain_id = (SELECT chain_id FROM credentials WHERE id = ?)`,
		newID, auth.HashToken(candidate), m.id, m.pub, m.id); n != 1 {
		t.Fatal("new credential row")
	}
	// Installed: the machine reads approved, then uses the new token once.
	if got, _ := e.status(m, m.token, op); got.Status != auth.RenewalApproved || got.Credential.Activated {
		t.Fatalf("status after approval %+v", got)
	}
	p, reason, err := e.svc.Authenticate(e.ctx, candidate)
	if err != nil || p == nil || p.Credential.ID != newID {
		t.Fatalf("first use %v %q %v", p, reason, err)
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND activated_at IS NOT NULL`, newID); n != 1 {
		t.Fatal("not activated")
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND superseded_at IS NOT NULL AND revoked_at IS NULL`, m.id); n != 1 {
		t.Fatal("source not superseded (or revoked)")
	}
	if got, err := e.status(m, candidate, op); err != nil || got.Status != auth.RenewalApproved || !got.Credential.Activated {
		t.Fatalf("status by the new credential %+v %v", got, err)
	}
	if p, reason, _ := e.svc.Authenticate(e.ctx, m.token); p != nil || reason != auth.ReasonSuperseded {
		t.Fatalf("superseded source authenticated: %v %q", p, reason)
	}
	// The renewed credential asks for the next renewal.
	next := &machine{token: candidate, id: newID, key: m.key, pub: m.pub}
	e.clock.add(5 * time.Minute)
	if st, _, _, err := e.ask(t, next); err != nil || st.Status != auth.RenewalPending {
		t.Fatalf("next renewal %+v %v", st, err)
	}
	for _, typ := range []string{
		"installation.remote_renewal_changed", "authentication.renewal_enrollment_requested", "authentication.renewal_enrollment_confirmed",
		"authentication.renewal_requested", "authentication.renewal_approved", "credential.issued", "credential.expiry_capped",
		"credential.activated", "credential.superseded",
	} {
		if e.events(typ) < 1 {
			t.Errorf("no %s", typ)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'authentication.renewal_approved'
	                 AND json_extract(metadata, '$.userVerified') = 1 AND json_extract(metadata, '$.passkeyId') IS NOT NULL
	                 AND json_extract(resource, '$.renewalRequestId') = ?`, st.RequestID); n != 1 {
		t.Error("approval event without its passkey evidence")
	}
}

// Every admission rule, in the ADR's order: each case breaks one rule;
// the last breaks two and gets the earlier one.
func TestRenewalAdmissionRules(t *testing.T) {
	type setup func(t *testing.T, e *env, me signedIn, k *softKey, m *machine)
	cases := []struct {
		name  string
		setup setup
		rule  string
		code  string
	}{
		{"not-renewable", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET max_uses = 5 WHERE id = ?`, m.id)
		}, auth.RuleNotRenewable, "PERMISSION_DENIED"},
		{"disabled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET renewal_disabled_at = ? WHERE id = ?`, e.micros(), m.id)
		}, auth.RuleDisabled, "PERMISSION_DENIED"},
		{"not-activated", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET renewed_from = ? WHERE id = ?`, me.principal.Credential.ID, m.id)
		}, auth.RuleNotActivated, "PERMISSION_DENIED"},
		{"revoked", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET revoked_at = ? WHERE id = ?`, e.micros(), m.id)
		}, auth.RuleSignInAgain, "PERMISSION_DENIED"},
		{"superseded", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET superseded_at = ? WHERE id = ?`, e.micros(), m.id)
		}, auth.RuleSuperseded, "PERMISSION_DENIED"},
		{"past the grace window", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.clock.add(2*time.Hour + auth.RenewalGrace + time.Minute)
		}, auth.RuleSignInAgain, "PERMISSION_DENIED"},
		{"identity disabled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE identities SET disabled = 1 WHERE id = ?`, me.identityID)
		}, auth.RuleIdentityDisabled, "PERMISSION_DENIED"},
		{"blocked", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalBlocked, 7200, 7*86400, auth.RememberedChange{}, nil, "req"); err != nil {
				t.Fatal(err)
			}
		}, auth.RuleBlocked, "PERMISSION_DENIED"},
		{"chain cap", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET chain_started_at = ? WHERE id = ?`, e.clock.now().Add(-7*24*time.Hour+20*time.Minute).UnixMicro(), m.id)
		}, auth.RuleChainCap, "PERMISSION_DENIED"},
		{"pending", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			if _, _, _, err := e.ask(t, m); err != nil {
				t.Fatal(err)
			}
		}, auth.RulePending, "PERMISSION_DENIED"},
		{"already renewed", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			st, _, _, err := e.ask(t, m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.approve(t, me, k, st.RequestID); err != nil {
				t.Fatal(err)
			}
		}, auth.RuleAlreadyRenewed, "PERMISSION_DENIED"},
		{"cooldown", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			st, _, _, err := e.ask(t, m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.DenyRenewal(e.ctx, st.RequestID, me.identityID, "req_deny"); err != nil {
				t.Fatal(err)
			}
		}, auth.RuleCooldown, "RATE_LIMITED"},
		{"pending quota", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			for range 20 {
				if _, _, _, err := e.ask(t, e.enrollMachine(t, me, k)); err != nil {
					t.Fatal(err)
				}
			}
		}, auth.RulePendingQuota, "RATE_LIMITED"},
		{"daily quota of all machines", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			for range 10 {
				other := e.enrollMachine(t, me, k)
				for range 10 {
					st, _, _, err := e.ask(t, other)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := e.cancel(other, other.token, st.RequestID); err != nil {
						t.Fatal(err)
					}
				}
			}
		}, auth.RuleDailyQuota, "RATE_LIMITED"},
		{"daily quota of the machine", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			for range 10 {
				st, _, _, err := e.ask(t, m)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := e.cancel(m, m.token, st.RequestID); err != nil || got.Status != auth.RenewalCancelled {
					t.Fatalf("cancel %+v %v", got, err)
				}
			}
		}, auth.RuleDailyQuota, "RATE_LIMITED"},
		{"disabled before revoked", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine) {
			e.exec(`UPDATE credentials SET renewal_disabled_at = ?, revoked_at = ? WHERE id = ?`, e.micros(), e.micros(), m.id)
		}, auth.RuleDisabled, "PERMISSION_DENIED"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k := newSoftKey(t)
			me := e.dashboard(k)
			m := e.enrollMachine(t, me, k)
			c.setup(t, e, me, k, m)
			before := e.count(`SELECT count(*) FROM renewal_requests`)
			_, _, _, err := e.ask(t, m)
			rule, refusal := ruleOf(err)
			if rule != c.rule || codeOf(err) != c.code {
				t.Fatalf("got %q (%v), want %q %s", rule, err, c.rule, c.code)
			}
			if c.code == "RATE_LIMITED" && refusal.RetryAfter <= e.micros() {
				t.Errorf("retryAfter %d not after now", refusal.RetryAfter)
			}
			if c.rule == auth.RuleChainCap && refusal.ChainEndsAt == 0 {
				t.Error("chain cap without chainEndsAt")
			}
			if n := e.count(`SELECT count(*) FROM renewal_requests`); n != before {
				t.Error("a refused request was stored")
			}
			if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'authentication.renewal_refused' AND json_extract(metadata, '$.rule') = ?`, c.rule); n != 1 {
				t.Errorf("renewal_refused events with rule %s: %d", c.rule, n)
			}
		})
	}
	t.Run("not enrolled", func(t *testing.T) {
		e := newEnv(t)
		me := e.dashboard(newSoftKey(t))
		m := &machine{}
		m.token, m.id = e.cliToken(me.identityID, time.Hour)
		m.key, m.pub = machineKey(t)
		if _, _, _, err := e.ask(t, m); func() string { r, _ := ruleOf(err); return r }() != auth.RuleNotEnrolled {
			t.Fatalf("%v", err)
		}
	})
	t.Run("candidate in use", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		// The source's own token hash is in use.
		if _, _, err := e.askWith(m, newOperationID(t), auth.HashToken(m.token)); codeOf(err) != "VALIDATION_FAILED" || reasonOf(err) != "candidate-used" {
			t.Fatalf("%v", err)
		}
		if _, _, err := e.askWith(m, newOperationID(t), "NOT-HEX"); codeOf(err) != "VALIDATION_FAILED" {
			t.Fatalf("%v", err)
		}
	})
}

// Proof failures: a skewed clock, another key, a proof of another
// operation or path; an unknown bearer gets the generic refusal. None
// touches last_used_at.
func TestRenewalProofFailures(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollMachine(t, me, k)
	lastUsed := func() int {
		return e.count(`SELECT count(*) FROM credentials WHERE id = ? AND last_used_at IS NOT NULL`, m.id)
	}
	used := lastUsed()
	op := newOperationID(t)
	cand := auth.HashToken(auth.GenerateToken(auth.KindCLI))
	body := renewBody(op, cand)
	other, _ := machineKey(t)

	skewed := e.signed(m.key, m.token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, body, 6*time.Minute)
	wrongKey := e.signed(other, m.token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, body, 0)
	otherOp := e.signed(m.key, m.token, auth.ProofRenewalStatus, "POST", "/v1/auth/renewals", op, body, 0)
	otherOp.Proof.Operation = auth.ProofRenewalCreate
	otherBody := e.signed(m.key, m.token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, renewBody(op, strings.Repeat("0", 64)), 0)
	otherBody.Proof.Body = body
	unknown := e.signed(m.key, auth.GenerateToken(auth.KindCLI), auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, body, 0)
	for _, c := range []struct {
		name  string
		call  auth.MachineCall
		proof string
		code  string
	}{
		{"skew", skewed, auth.ProofBadTimestamp, "PERMISSION_DENIED"},
		{"wrong key", wrongKey, auth.ProofBadSignature, "PERMISSION_DENIED"},
		{"another operation's proof", otherOp, auth.ProofBadSignature, "PERMISSION_DENIED"},
		{"another body", otherBody, auth.ProofBadSignature, "PERMISSION_DENIED"},
		{"unknown bearer", unknown, "", "INVALID_CREDENTIAL"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := e.svc.CreateRenewal(e.ctx, c.call, cand)
			if codeOf(err) != c.code {
				t.Fatalf("%v", err)
			}
			if c.proof != "" {
				if reasonOf(err) != "bad-proof" {
					t.Fatalf("%v", err)
				}
				if p, _ := domainErr(err).Details.Get("proof"); p != c.proof {
					t.Fatalf("proof %v", p)
				}
			}
		})
	}
	// A cancel proof is for its own request's path only.
	a, _, _, err := e.ask(t, m)
	if err != nil {
		t.Fatal(err)
	}
	signedForB := e.signed(m.key, m.token, auth.ProofRenewalCancel, "DELETE", "/v1/auth/renewals/rnr_other", newOperationID(t), nil, 0)
	signedForB.Proof.Path = "/v1/auth/renewals/" + a.RequestID
	if _, err := e.svc.CancelRenewal(e.ctx, signedForB, a.RequestID); reasonOf(err) != "bad-proof" {
		t.Fatalf("cancel with another path's proof: %v", err)
	}
	// The status read refuses a skewed proof too, and changes nothing.
	if _, err := e.svc.RenewalStatus(e.ctx, e.signed(m.key, m.token, auth.ProofRenewalStatus, "GET", "/v1/auth/renewals", op, nil, -6*time.Minute)); reasonOf(err) != "bad-proof" {
		t.Fatalf("status: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM renewal_requests WHERE status = 'pending'`); n != 1 {
		t.Fatalf("pending requests %d", n)
	}
	if lastUsed() != used {
		t.Fatal("a machine route touched last_used_at")
	}
}

// A machine enrolled with an ML-DSA-65 key too signs everything with both
// keys, for the rest of its chain: a proof without the second signature,
// or with one of another key or context, is refused.
func TestRenewalMLDSA65Key(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := &machine{}
	m.token, m.id = e.cliToken(me.identityID, 2*time.Hour)
	m.key, m.pub = machineKey(t)
	newKey := func() *mldsa.PrivateKey {
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return sk
	}
	pq := newKey()
	both := func(sk *mldsa.PrivateKey, context string, call auth.MachineCall) auth.MachineCall {
		sig, err := sk.Sign(nil, auth.ProofMessage(testInstallation, auth.HashToken(call.Token), call.Proof), &mldsa.Options{Context: context})
		if err != nil {
			t.Fatal(err)
		}
		call.Proof.SignatureMLDSA65 = sig
		return call
	}
	refused := func(what string, err error) {
		t.Helper()
		if reasonOf(err) != "bad-proof" {
			t.Fatalf("%s: %v", what, err)
		}
	}

	op := newOperationID(t)
	proposed := auth.MachineKey{Ed25519: m.pub, MLDSA65: base64.RawURLEncoding.EncodeToString(pq.PublicKey().Bytes())}
	create := e.signed(m.key, m.token, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", op, enrollBody(op, m.pub), 0)
	_, _, err := e.svc.CreateEnrollment(e.ctx, create, proposed, "")
	refused("enrolling without the ML-DSA-65 signature", err)
	if _, _, err := e.svc.CreateEnrollment(e.ctx, create, auth.MachineKey{Ed25519: m.pub, MLDSA65: "AAAA"}, ""); codeOf(err) != "VALIDATION_FAILED" {
		t.Fatalf("a short ML-DSA-65 key: %v", err)
	}
	en, _, err := e.svc.CreateEnrollment(e.ctx, both(pq, auth.ProofMLDSAContext, create), proposed, "")
	if err != nil {
		t.Fatal(err)
	}
	status := e.signed(m.key, m.token, auth.ProofEnrollmentStatus, "GET", "/v1/auth/renewal-enrollments", op, nil, 0)
	_, err = e.svc.EnrollmentStatus(e.ctx, status)
	refused("the enrollment's status without it", err)
	o, err := e.svc.EnrollmentChallenge(e.ctx, en.ID, me.identityID, me.session.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ConfirmEnrollment(e.ctx, en.ID, me.identityID, me.session.ID, k.Assert(t, o, origin), nil, false, "req_confirm"); err != nil {
		t.Fatal(err)
	}

	// The chain's requests, on the source credential and its successor.
	token := m.token
	for i := range 2 {
		candidate := auth.GenerateToken(auth.KindCLI)
		op := newOperationID(t)
		renew := e.signed(m.key, token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, renewBody(op, auth.HashToken(candidate)), 0)
		_, _, err := e.svc.CreateRenewal(e.ctx, renew, auth.HashToken(candidate))
		refused("no ML-DSA-65 signature", err)
		if i == 0 {
			_, _, err = e.svc.CreateRenewal(e.ctx, both(newKey(), auth.ProofMLDSAContext, renew), auth.HashToken(candidate))
			refused("another key's ML-DSA-65 signature", err)
			_, _, err = e.svc.CreateRenewal(e.ctx, both(pq, "", renew), auth.HashToken(candidate))
			refused("another context", err)
			other, _ := machineKey(t)
			_, _, err = e.svc.CreateRenewal(e.ctx, both(pq, auth.ProofMLDSAContext, e.signed(other, token, auth.ProofRenewalCreate, "POST", "/v1/auth/renewals", op, renew.Proof.Body, 0)), auth.HashToken(candidate))
			refused("another Ed25519 key", err)
		}
		st, _, err := e.svc.CreateRenewal(e.ctx, both(pq, auth.ProofMLDSAContext, renew), auth.HashToken(candidate))
		if err != nil || st.Status != auth.RenewalPending {
			t.Fatalf("request %d: %+v %v", i, st, err)
		}
		if i == 1 {
			break
		}
		if _, err := e.approve(t, me, k, st.RequestID); err != nil {
			t.Fatal(err)
		}
		if p, _, err := e.svc.Authenticate(e.ctx, candidate); err != nil || p == nil {
			t.Fatalf("the renewed credential: %v", err)
		}
		token = candidate
	}
}

// Retries come first: the same operation id and body returns the request
// whatever its state; another body is refused. Enrollments likewise.
func TestRenewalRetries(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollMachine(t, me, k)
	op := newOperationID(t)
	cand := auth.HashToken(auth.GenerateToken(auth.KindCLI))
	first, created, err := e.askWith(m, op, cand)
	if err != nil || !created {
		t.Fatal(err)
	}
	again, created, err := e.askWith(m, op, cand)
	if err != nil || created || again.RequestID != first.RequestID {
		t.Fatalf("retry %+v %v %v", again, created, err)
	}
	if _, _, err := e.askWith(m, op, auth.HashToken(auth.GenerateToken(auth.KindCLI))); codeOf(err) != "IDEMPOTENCY_CONFLICT" {
		t.Fatalf("another body: %v", err)
	}
	// Closed, the retry still returns it (not admission's pending rule).
	if _, err := e.svc.DenyRenewal(e.ctx, first.RequestID, me.identityID, "req"); err != nil {
		t.Fatal(err)
	}
	if again, _, err := e.askWith(m, op, cand); err != nil || again.Status != auth.RenewalDenied {
		t.Fatalf("retry after denial %+v %v", again, err)
	}

	// Enrollment: the same proposal returns the same enrollment.
	token, _ := e.cliToken(me.identityID, time.Hour)
	key, pub := machineKey(t)
	eop := newOperationID(t)
	call := e.signed(key, token, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", eop, enrollBody(eop, pub), 0)
	en, created, err := e.svc.CreateEnrollment(e.ctx, call, auth.MachineKey{Ed25519: pub}, "")
	if err != nil || !created {
		t.Fatal(err)
	}
	e.clock.add(time.Minute)
	call = e.signed(key, token, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", eop, enrollBody(eop, pub), 0)
	if en2, created, err := e.svc.CreateEnrollment(e.ctx, call, auth.MachineKey{Ed25519: pub}, ""); err != nil || created || en2.ID != en.ID {
		t.Fatalf("enrollment retry %+v %v %v", en2, created, err)
	}
	key2, pub2 := machineKey(t)
	call = e.signed(key2, token, auth.ProofEnrollmentCreate, "POST", "/v1/auth/renewal-enrollments", eop, enrollBody(eop, pub2), 0)
	if _, _, err := e.svc.CreateEnrollment(e.ctx, call, auth.MachineKey{Ed25519: pub2}, ""); codeOf(err) != "IDEMPOTENCY_CONFLICT" {
		t.Fatalf("enrollment with another key: %v", err)
	}
	// Its status and cancel, signed with the staged key.
	st, err := e.svc.EnrollmentStatus(e.ctx, e.signed(key, token, auth.ProofEnrollmentStatus, "GET", "/v1/auth/renewal-enrollments", eop, nil, 0))
	if err != nil || st.Status != auth.EnrollmentPending {
		t.Fatalf("enrollment status %+v %v", st, err)
	}
	cop := e.signed(key, token, auth.ProofEnrollmentCancel, "POST", "/v1/auth/renewal-enrollments/cancel", eop, fmt.Appendf(nil, `{"operation_id":%q}`, eop), 0)
	if st, err := e.svc.CancelEnrollment(e.ctx, cop); err != nil || st.Status != auth.EnrollmentCancelled {
		t.Fatalf("enrollment cancel %+v %v", st, err)
	}
	// A cancelled enrollment cannot be confirmed.
	if o, err := e.svc.EnrollmentChallenge(e.ctx, en.ID, me.identityID, me.session.ID, false); codeOf(err) != "STATE_CHANGED" {
		t.Fatalf("challenge for a cancelled enrollment: %+v %v", o, err)
	}
	if st, err := e.svc.EnrollmentStatus(e.ctx, e.signed(key, token, auth.ProofEnrollmentStatus, "GET", "/v1/auth/renewal-enrollments", newOperationID(t), nil, 0)); err != nil || st.Status != auth.EnrollmentUnknown {
		t.Fatalf("unknown enrollment %+v %v", st, err)
	}
}

// Every status answer, chain-ended checked first, and lapsed recorded once.
func TestRenewalStatusAnswers(t *testing.T) {
	type outcome struct {
		status    string
		activated bool
	}
	cases := []struct {
		name string
		// act runs after the request is made; it returns the bearer that
		// reads the status.
		act  func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, candidate string) string
		want outcome
	}{
		{"pending", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			return m.token
		}, outcome{status: auth.RenewalPending}},
		{"expired", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			e.clock.add(11 * time.Minute)
			return m.token
		}, outcome{status: auth.RenewalExpired}},
		{"denied", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			if _, err := e.svc.DenyRenewal(e.ctx, st.RequestID, me.identityID, "req"); err != nil {
				t.Fatal(err)
			}
			return m.token
		}, outcome{status: auth.RenewalDenied}},
		{"cancelled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			if _, err := e.cancel(m, m.token, st.RequestID); err != nil {
				t.Fatal(err)
			}
			return m.token
		}, outcome{status: auth.RenewalCancelled}},
		{"turned off reads cancelled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			if err := e.svc.DisableRemoteRenewal(e.ctx, me.principal, m.id, "req"); err != nil {
				t.Fatal(err)
			}
			return m.token
		}, outcome{status: auth.RenewalCancelled}},
		{"capped", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			o := e.challenge(t, me, st.RequestID)
			e.exec(`UPDATE credentials SET chain_started_at = ? WHERE id = ?`, e.clock.now().Add(-7*24*time.Hour+5*time.Minute).UnixMicro(), m.id)
			if p, _ := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); p.State.Status != auth.RenewalCapped {
				t.Fatalf("not capped: %+v", p.State)
			}
			return m.token
		}, outcome{status: auth.RenewalCapped}},
		{"refused", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			o := e.challenge(t, me, st.RequestID)
			e.exec(`UPDATE identities SET disabled = 1 WHERE id = ?`, me.identityID)
			if p, _ := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); p.State.Status != auth.RenewalRefused {
				t.Fatalf("not refused: %+v", p.State)
			}
			return m.token
		}, outcome{status: auth.RenewalRefused}},
		{"approved", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			if _, err := e.approve(t, me, k, st.RequestID); err != nil {
				t.Fatal(err)
			}
			return m.token
		}, outcome{status: auth.RenewalApproved}},
		{"approved and activated, read by the new credential", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			if _, err := e.approve(t, me, k, st.RequestID); err != nil {
				t.Fatal(err)
			}
			if p, _, _ := e.svc.Authenticate(e.ctx, c); p == nil {
				t.Fatal("not installed")
			}
			return c
		}, outcome{status: auth.RenewalApproved, activated: true}},
		{"chain-ended before approval", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			e.exec(`UPDATE credentials SET revoked_at = ? WHERE id = ?`, e.micros(), m.id)
			return m.token
		}, outcome{status: auth.RenewalChainEnded}},
		{"chain-ended first, over approved", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			p, err := e.approve(t, me, k, st.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			e.exec(`UPDATE credentials SET revoked_at = ? WHERE id = ?`, e.micros(), p.State.Credential.ID)
			return m.token
		}, outcome{status: auth.RenewalChainEnded}},
		{"lapsed", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, st auth.RenewalState, c string) string {
			if _, err := e.approve(t, me, k, st.RequestID); err != nil {
				t.Fatal(err)
			}
			e.clock.add(3 * time.Hour)
			return m.token
		}, outcome{status: auth.RenewalLapsed}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k := newSoftKey(t)
			me := e.dashboard(k)
			m := e.enrollMachine(t, me, k)
			st, candidate, op, err := e.ask(t, m)
			if err != nil {
				t.Fatal(err)
			}
			bearer := c.act(t, e, me, k, m, st, candidate)
			got, err := e.status(m, bearer, op)
			if err != nil || got.Status != c.want.status {
				t.Fatalf("status %+v %v, want %s", got, err, c.want.status)
			}
			if c.want.status == auth.RenewalApproved && (got.Credential == nil || got.Credential.Activated != c.want.activated) {
				t.Fatalf("credential %+v", got.Credential)
			}
			if c.want.status != auth.RenewalApproved && got.Credential != nil {
				t.Fatalf("a credential reported for %s", got.Status)
			}
			if c.want.status == auth.RenewalLapsed {
				if _, err := e.status(m, bearer, op); err != nil {
					t.Fatal(err)
				}
				if n := e.events("authentication.renewal_lapsed"); n != 1 {
					t.Fatalf("lapse recorded %d times", n)
				}
			}
		})
	}
	t.Run("unknown says whether the source can ask", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		got, err := e.status(m, m.token, newOperationID(t))
		if err != nil || got.Status != auth.RenewalUnknown || got.CanAsk == nil || !*got.CanAsk {
			t.Fatalf("%+v %v", got, err)
		}
		e.clock.add(2*time.Hour + auth.RenewalGrace + time.Minute)
		got, err = e.status(m, m.token, newOperationID(t))
		if err != nil || got.Status != auth.RenewalUnknown || got.CanAsk == nil || *got.CanAsk {
			t.Fatalf("past grace %+v %v", got, err)
		}
	})
}

// Approval's close reasons, in order; a stale quote reloads; the passkey
// must be trusted, verify the person and answer this request's challenge.
func TestRenewalApprovalCloses(t *testing.T) {
	type act func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, requestID string)
	cases := []struct {
		name   string
		act    act
		status string
		rule   string
		code   string
		reason string
	}{
		{"no longer pending", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if _, err := e.cancel(m, m.token, id); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalCancelled, "cancelled", "", ""},
		{"expired during the prompt", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.clock.add(11 * time.Minute)
		}, auth.RenewalExpired, "", "", ""},
		{"source revoked", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE credentials SET revoked_at = ? WHERE id = ?`, e.micros(), m.id)
		}, auth.RenewalChainEnded, "", "", ""},
		{"chain disabled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE credentials SET renewal_disabled_at = ? WHERE id = ?`, e.micros(), m.id)
		}, auth.RenewalCancelled, auth.RuleDisabled, "", ""},
		{"past the grace window", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE credentials SET expires_at = ? WHERE id = ?`, e.clock.now().Add(-auth.RenewalGrace-time.Minute).UnixMicro(), m.id)
		}, auth.RenewalRefused, auth.RuleSignInAgain, "", ""},
		{"blocked", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE installation SET remote_renewal = 'blocked'`)
		}, auth.RenewalRefused, auth.RuleBlocked, "", ""},
		{"identity disabled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE identities SET disabled = 1 WHERE id = ?`, me.identityID)
		}, auth.RenewalRefused, auth.RuleIdentityDisabled, "", ""},
		{"capped", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE credentials SET chain_started_at = ? WHERE id = ?`, e.clock.now().Add(-7*24*time.Hour+9*time.Minute).UnixMicro(), m.id)
		}, auth.RenewalCapped, auth.RuleChainCap, "", ""},
		{"revoked before disabled", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.exec(`UPDATE credentials SET revoked_at = ?, renewal_disabled_at = ? WHERE id = ?`, e.micros(), e.micros(), m.id)
		}, auth.RenewalChainEnded, "", "", ""},
		{"settings changed: stale quote", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, 3600, 7*86400, auth.RememberedChange{}, nil, "req"); err != nil {
				t.Fatal(err)
			}
		}, auth.RenewalPending, "", "STATE_CHANGED", "quote-stale"},
		{"length lowered since the quote", func(t *testing.T, e *env, me signedIn, k *softKey, m *machine, id string) {
			e.clock.add(4 * time.Minute)
			e.exec(`UPDATE installation SET remote_renewal_length = 1800`)
		}, auth.RenewalPending, "", "STATE_CHANGED", "quote-stale"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k := newSoftKey(t)
			me := e.dashboard(k)
			m := e.enrollMachine(t, me, k)
			st, _, _, err := e.ask(t, m)
			if err != nil {
				t.Fatal(err)
			}
			o := e.challenge(t, me, st.RequestID)
			c.act(t, e, me, k, m, st.RequestID)
			page, err := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
			if c.code != "" {
				if codeOf(err) != c.code || reasonOf(err) != c.reason {
					t.Fatalf("got %v, want %s %s", err, c.code, c.reason)
				}
			} else if err != nil || page.State.Status != c.status || page.State.Rule != c.rule {
				t.Fatalf("got %+v %v, want %s %q", page.State, err, c.status, c.rule)
			}
			want := c.status
			if c.code != "" {
				want = auth.RenewalPending
			}
			if n := e.count(`SELECT count(*) FROM renewal_requests WHERE id = ? AND status = ?`, st.RequestID, want); n != 1 {
				t.Fatalf("stored state is not %s", want)
			}
			if n := e.count(`SELECT count(*) FROM credentials WHERE renewed_from = ?`, m.id); n != 0 {
				t.Fatal("a credential was made")
			}
		})
	}
	t.Run("capped closes with its event", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, _, _, _ := e.ask(t, m)
		o := e.challenge(t, me, st.RequestID)
		e.exec(`UPDATE credentials SET chain_started_at = ? WHERE id = ?`, e.clock.now().Add(-7*24*time.Hour+9*time.Minute).UnixMicro(), m.id)
		page, err := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
		if err != nil || page.State.Status != auth.RenewalCapped || !page.Capped || e.events("authentication.renewal_capped") != 1 {
			t.Fatalf("%+v %v", page, err)
		}
	})
	t.Run("passkey without user verification", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, _, _, _ := e.ask(t, m)
		o := e.challenge(t, me, st.RequestID)
		k.NoUV = true
		_, err := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req")
		k.NoUV = false
		if codeOf(err) != "PERMISSION_DENIED" || reasonOf(err) != "user-verification-required" {
			t.Fatalf("%v", err)
		}
		// The challenge is spent; the request stays pending; it is audited.
		if _, err := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); reasonOf(err) != "challenge" {
			t.Fatalf("reused challenge: %v", err)
		}
		if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'authentication.failed' AND json_extract(metadata, '$.method') = 'renewal-approval'`); n != 2 {
			t.Fatalf("refusals audited %d", n)
		}
		if p, err := e.approve(t, me, k, st.RequestID); err != nil || p.State.Status != auth.RenewalApproved {
			t.Fatalf("approval after a refusal %+v %v", p.State, err)
		}
	})
	t.Run("another session's challenge", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, _, _, _ := e.ask(t, m)
		o := e.challenge(t, me, st.RequestID)
		if _, err := e.svc.ApproveRenewal(e.ctx, st.RequestID, me.identityID, "ses_other", k.Assert(t, o, origin), "req"); reasonOf(err) != "challenge" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("another request's challenge", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		a, _, _, _ := e.ask(t, e.enrollMachine(t, me, k))
		b, _, _, _ := e.ask(t, e.enrollMachine(t, me, k))
		o := e.challenge(t, me, a.RequestID)
		if _, err := e.svc.ApproveRenewal(e.ctx, b.RequestID, me.identityID, me.session.ID, k.Assert(t, o, origin), "req"); reasonOf(err) != "challenge" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("an untrusted passkey", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, _, _, _ := e.ask(t, m)
		e.exec(`UPDATE passkey_provenance SET trust = 'unconfirmed', trusted_via = NULL, trusted_at = NULL, setup_grant_kind = NULL`)
		page, _ := e.svc.GetRenewalPage(e.ctx, st.RequestID, me.identityID)
		if _, err := e.svc.RenewalChallenge(e.ctx, st.RequestID, me.identityID, me.session.ID, page.QuotedExpiresAt, page.SettingsVersion); reasonOf(err) != "no-trusted-passkey" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a quote the page never showed", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, _, _, _ := e.ask(t, m)
		page, _ := e.svc.GetRenewalPage(e.ctx, st.RequestID, me.identityID)
		later := page.QuotedExpiresAt + 24*time.Hour.Microseconds()
		if _, err := e.svc.RenewalChallenge(e.ctx, st.RequestID, me.identityID, me.session.ID, later, page.SettingsVersion); reasonOf(err) != "quote-stale" {
			t.Fatalf("%v", err)
		}
	})
}

// Only the source's own person opens, approves or denies; anyone else gets
// the generic other-account answer, whether the request exists or not.
func TestRenewalOwnership(t *testing.T) {
	e := newEnv(t)
	k := newSoftKey(t)
	me := e.dashboard(k)
	m := e.enrollMachine(t, me, k)
	st, _, _, _ := e.ask(t, m)
	_, staged := e.stage(t, me.identityID)
	other := e.otherPerson(t, me.identityID)
	isOther := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, auth.ErrOtherAccount) || codeOf(err) != "RESOURCE_NOT_FOUND" || !strings.Contains(err.Error(), "another account") {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := e.svc.GetRenewalPage(e.ctx, st.RequestID, other.identityID)
	isOther("page", err)
	_, err = e.svc.GetRenewalPage(e.ctx, "rnr_missing", other.identityID)
	isOther("page of none", err)
	_, err = e.svc.RenewalChallenge(e.ctx, st.RequestID, other.identityID, other.session.ID, 1, 1)
	isOther("challenge", err)
	_, err = e.svc.ApproveRenewal(e.ctx, st.RequestID, other.identityID, other.session.ID, []byte(`{}`), "req")
	isOther("approve", err)
	_, err = e.svc.DenyRenewal(e.ctx, st.RequestID, other.identityID, "req")
	isOther("deny", err)
	_, err = e.svc.GetEnrollmentPage(e.ctx, staged.ID, other.identityID)
	isOther("enrollment page", err)
	_, err = e.svc.EnrollmentChallenge(e.ctx, staged.ID, other.identityID, other.session.ID, false)
	isOther("enrollment challenge", err)
	_, err = e.svc.ConfirmEnrollment(e.ctx, staged.ID, other.identityID, other.session.ID, []byte(`{}`), nil, false, "req")
	isOther("enrollment confirm", err)
	if err := e.svc.DisableRemoteRenewal(e.ctx, other.principal, m.id, "req"); codeOf(err) != "RESOURCE_NOT_FOUND" {
		t.Errorf("disable: %v", err)
	}
	if list, _ := e.svc.ListPendingRenewals(e.ctx, other.identityID); len(list) != 0 {
		t.Errorf("other's list %+v", list)
	}
	// Another machine cannot cancel this one's request.
	m2 := e.enrollMachine(t, me, k)
	_, err = e.cancel(m2, m2.token, st.RequestID)
	isOther("cancel by another machine", err)
	if n := e.count(`SELECT count(*) FROM renewal_requests WHERE id = ? AND status = 'pending'`, st.RequestID); n != 1 {
		t.Fatal("another account changed the request")
	}
	// Settings: Installation Admin only.
	if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, other.principal, auth.RemoteRenewalBlocked, 7200, 86400, auth.RememberedChange{}, nil, "req"); codeOf(err) != "PERMISSION_DENIED" {
		t.Errorf("settings by a member: %v", err)
	}
}

// The end route: only the tip ends the chain; an older member revokes only
// itself (self_ended); unknown bearers answer unknown; repeating is
// harmless. Revoking from the dashboard ends the whole chain.
func TestRenewalChainEnd(t *testing.T) {
	setup := func(t *testing.T) (*env, signedIn, *machine, string, string) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, candidate, _, err := e.ask(t, m)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.approve(t, me, k, st.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		return e, me, m, candidate, p.State.Credential.ID
	}
	end := func(e *env, tokens ...string) string {
		e.t.Helper()
		answer, _, err := e.svc.EndRenewalChains(e.ctx, tokens, "req_end")
		if err != nil {
			e.t.Fatal(err)
		}
		return answer
	}
	t.Run("the tip ends the chain", func(t *testing.T) {
		e, _, m, candidate, newID := setup(t)
		if got := end(e, candidate); got != auth.ChainEndEnded {
			t.Fatalf("%s", got)
		}
		if n := e.count(`SELECT count(*) FROM credentials WHERE id IN (?, ?) AND revoked_at IS NOT NULL`, m.id, newID); n != 2 {
			t.Fatal("chain not ended")
		}
		if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'credential.revoked' AND json_extract(metadata, '$.reason') = 'chain_ended'`); n != 2 {
			t.Fatalf("chain_ended events %d", n)
		}
		if got := end(e, candidate, m.token); got != auth.ChainEndEnded {
			t.Fatalf("repeat: %s", got)
		}
	})
	t.Run("an older member revokes only itself", func(t *testing.T) {
		e, _, m, _, newID := setup(t)
		if got := end(e, m.token); got != auth.ChainEndNotTip {
			t.Fatalf("%s", got)
		}
		if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND revoked_at IS NOT NULL`, m.id); n != 1 {
			t.Fatal("source not revoked")
		}
		if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND revoked_at IS NULL`, newID); n != 1 {
			t.Fatal("an older member ended the tip")
		}
		if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'credential.revoked' AND json_extract(metadata, '$.reason') = 'self_ended'`); n != 1 {
			t.Fatal("no self_ended event")
		}
	})
	t.Run("unknown bearers", func(t *testing.T) {
		e, _, _, _, _ := setup(t)
		if got := end(e, auth.GenerateToken(auth.KindCLI), auth.GenerateToken(auth.KindCLI)); got != auth.ChainEndUnknown {
			t.Fatalf("%s", got)
		}
	})
	t.Run("a staged enrollment is its own tip", func(t *testing.T) {
		e := newEnv(t)
		me := e.dashboard(newSoftKey(t))
		m, en := e.stage(t, me.identityID)
		if got := end(e, m.token); got != auth.ChainEndEnded {
			t.Fatalf("%s", got)
		}
		if n := e.count(`SELECT count(*) FROM renewal_enrollments WHERE id = ? AND status = 'cancelled'`, en.ID); n != 1 {
			t.Fatal("staged enrollment not cancelled")
		}
		// A late confirmation finds the credential revoked.
		if _, err := e.svc.EnrollmentChallenge(e.ctx, en.ID, me.identityID, me.session.ID, false); codeOf(err) != "STATE_CHANGED" {
			t.Fatalf("%v", err)
		}
	})
	t.Run("pending requests close as chain-ended", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, _, op, _ := e.ask(t, m)
		if got := end(e, m.token); got != auth.ChainEndEnded {
			t.Fatalf("%s", got)
		}
		if n := e.count(`SELECT count(*) FROM renewal_requests WHERE id = ? AND status = 'chain-ended'`, st.RequestID); n != 1 {
			t.Fatal("pending request not closed")
		}
		if got, err := e.status(m, m.token, op); err != nil || got.Status != auth.RenewalChainEnded {
			t.Fatalf("status of a revoked source %+v %v", got, err)
		}
	})
	t.Run("revoking from the dashboard ends the whole chain", func(t *testing.T) {
		e, me, m, _, newID := setup(t)
		if err := e.svc.RevokeOwnCredential(e.ctx, me.principal, m.id); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM credentials WHERE id IN (?, ?) AND revoked_at IS NOT NULL`, m.id, newID); n != 2 {
			t.Fatal("revoking a member left the chain")
		}
		// Every member, the one clicked included, is revoked as chain_ended
		// (Decision 10), and no plain revocation is recorded.
		for _, id := range []string{m.id, newID} {
			if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'credential.revoked' AND credential_id = ? AND json_extract(metadata, '$.reason') = 'chain_ended'`, id); n != 1 {
				t.Fatalf("%s: chain_ended events %d", id, n)
			}
			if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'credential.revoked' AND credential_id = ? AND json_extract(metadata, '$.reason') IS NULL`, id); n != 0 {
				t.Fatalf("%s: plain revocation events %d", id, n)
			}
		}
	})
	t.Run("revoking a credential without a chain is a plain revocation", func(t *testing.T) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		_, id := e.cliToken(me.identityID, time.Hour)
		if err := e.svc.RevokeOwnCredential(e.ctx, me.principal, id); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM audit_events WHERE event_type = 'credential.revoked' AND credential_id = ? AND json_extract(metadata, '$.reason') IS NULL`, id); n != 1 {
			t.Fatalf("plain revocation events %d", n)
		}
	})
}

// Activation: a concurrent first use activates and supersedes once; a
// source that revoked itself is superseded all the same; a revoked or
// expired renewal is refused.
func TestRenewalActivation(t *testing.T) {
	approved := func(t *testing.T) (*env, *machine, string, string) {
		e := newEnv(t)
		k := newSoftKey(t)
		me := e.dashboard(k)
		m := e.enrollMachine(t, me, k)
		st, candidate, _, _ := e.ask(t, m)
		p, err := e.approve(t, me, k, st.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		return e, m, candidate, p.State.Credential.ID
	}
	t.Run("concurrent first use", func(t *testing.T) {
		e, m, candidate, newID := approved(t)
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if p, _, err := e.svc.Authenticate(e.ctx, candidate); err == nil && p != nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if ok != 8 {
			t.Fatalf("%d of 8 first uses authenticated", ok)
		}
		if e.events("credential.activated") != 1 || e.events("credential.superseded") != 1 {
			t.Fatalf("activated %d superseded %d", e.events("credential.activated"), e.events("credential.superseded"))
		}
		if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND superseded_at IS NOT NULL`, m.id); n != 1 {
			t.Fatal("source not superseded")
		}
		_ = newID
	})
	t.Run("a source that revoked itself", func(t *testing.T) {
		e, m, candidate, _ := approved(t)
		if answer, _, _ := e.svc.EndRenewalChains(e.ctx, []string{m.token}, "req"); answer != auth.ChainEndNotTip {
			t.Fatalf("%s", answer)
		}
		revoked := e.events("credential.revoked")
		if p, _, err := e.svc.Authenticate(e.ctx, candidate); err != nil || p == nil {
			t.Fatalf("first use after the source revoked itself: %v", err)
		}
		if n := e.count(`SELECT count(*) FROM credentials WHERE id = ? AND superseded_at IS NOT NULL AND revoked_at IS NOT NULL`, m.id); n != 1 {
			t.Fatal("self-revoked source not superseded")
		}
		if e.events("credential.revoked") != revoked {
			t.Fatal("supersession recorded a revocation")
		}
	})
	t.Run("a revoked renewal is refused", func(t *testing.T) {
		e, _, candidate, newID := approved(t)
		e.exec(`UPDATE credentials SET revoked_at = ? WHERE id = ?`, e.micros(), newID)
		if p, reason, _ := e.svc.Authenticate(e.ctx, candidate); p != nil || reason != auth.ReasonRevoked {
			t.Fatalf("%v %q", p, reason)
		}
		if e.events("credential.activated") != 0 {
			t.Fatal("activated")
		}
	})
	t.Run("an expired renewal is refused", func(t *testing.T) {
		e, _, candidate, _ := approved(t)
		e.clock.add(3 * time.Hour)
		if p, reason, _ := e.svc.Authenticate(e.ctx, candidate); p != nil || reason != auth.ReasonExpired {
			t.Fatalf("%v %q", p, reason)
		}
	})
}

// The installation settings: validation, the version check, the event.
func TestRemoteRenewalSettings(t *testing.T) {
	e := newEnv(t)
	me := e.dashboard(newSoftKey(t))
	st, err := e.svc.RemoteRenewalSettings(e.ctx)
	if err != nil || st.Mode != auth.RemoteRenewalAllowed || st.LengthSeconds != 7200 || st.ChainMaxAgeSeconds != 604800 || st.Version != 1 {
		t.Fatalf("defaults %+v %v", st, err)
	}
	for _, bad := range [][3]int64{{1799, 604800}, {86401, 604800}, {7200, 86399}, {7200, 2592001}} {
		if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, bad[0], bad[1], auth.RememberedChange{}, nil, "req"); codeOf(err) != "VALIDATION_FAILED" {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, "sometimes", 7200, 604800, auth.RememberedChange{}, nil, "req"); codeOf(err) != "VALIDATION_FAILED" {
		t.Errorf("mode: %v", err)
	}
	v := int64(1)
	st, err = e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalBlocked, 1800, 86400, auth.RememberedChange{}, &v, "req")
	if err != nil || st.Version != 2 || st.Mode != auth.RemoteRenewalBlocked {
		t.Fatalf("%+v %v", st, err)
	}
	if _, err := e.svc.ChangeRemoteRenewalSettings(e.ctx, me.principal, auth.RemoteRenewalAllowed, 1800, 86400, auth.RememberedChange{}, &v, "req"); codeOf(err) != "VERSION_CONFLICT" {
		t.Fatalf("stale version: %v", err)
	}
	if e.events("installation.remote_renewal_changed") != 1 {
		t.Fatal("no event")
	}
}
