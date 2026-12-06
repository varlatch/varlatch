// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Remote renewal turned off for the chain (Decision 1: disable here, or
// the dashboard's switch, which the machine learns from the server's rule
// disabled): recorded on the key, reported by status, and enable and new
// requests refuse without contacting the server.

// offServer is the fake server with the chain's remote renewal turned off
// when off is set: a create is refused with the rule disabled, and a
// pending request reads as cancelled with that rule (as varlatchd closes
// the chain's pending requests).
type offServer struct {
	*fake
	off bool
}

func (o *offServer) CreateRenewal(ctx context.Context, bearer string, key ed25519.PrivateKey, op string, body []byte) (*State, error) {
	if o.off {
		if err := o.hook("create"); err != nil {
			return nil, err
		}
		return nil, &CallError{Kind: KindRefused, Rule: RuleDisabled}
	}
	return o.fake.CreateRenewal(ctx, bearer, key, op, body)
}

func (o *offServer) RenewalStatus(ctx context.Context, bearer string, key ed25519.PrivateKey, op string) (*State, error) {
	st, err := o.fake.RenewalStatus(ctx, bearer, key, op)
	if err == nil && o.off && st.Status == StatusPending {
		return &State{Status: StatusCancelled, ID: st.ID, Rule: RuleDisabled}, nil
	}
	return st, err
}

func offHarness(t *testing.T) (*harness, *offServer) {
	h := newHarness(t)
	o := &offServer{fake: h.f}
	h.m.API = o
	return h, o
}

func statusOf(t *testing.T, h *harness) Status {
	t.Helper()
	return must[Status](t)(ReadStatus(h.env, h.server, mustEntry(t, h)))
}

// After a successful disable: recorded on the key, status says disabled
// (still enrolled), and enable and a new request refuse with nothing sent.
func TestDisabledAfterDisable(t *testing.T) {
	h := newHarness(t)
	if st := statusOf(t, h); !st.Enrolled || st.Disabled {
		t.Fatalf("before: %+v", st)
	}
	if marked := must[bool](t)(h.m.MarkDisabled("cred_S")); !marked || keyOf(t, h).DisabledAt == "" {
		t.Fatalf("not recorded: %v %+v", marked, keyOf(t, h))
	}
	if st := statusOf(t, h); !st.Enrolled || !st.Disabled {
		t.Fatalf("after: %+v", st)
	}
	if _, err := h.m.Start(ctx()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("start: %v", err)
	}
	var refusal *EnableRefusal
	if _, err := h.m.Enable(ctx()); !errors.As(err, &refusal) || refusal.Reason != RefuseDisabled ||
		refusal.Message != "Remote renewal was turned off for this session; sign in again, then turn it on." {
		t.Fatalf("enable: %v", err)
	}
	if len(h.f.calls) != 0 || journal(t, h).Renewal != nil {
		t.Fatalf("calls %v", h.f.calls)
	}
}

// A disable of a credential this machine holds no key for records nothing.
func TestMarkDisabledOtherCredential(t *testing.T) {
	h := newHarness(t)
	if marked := must[bool](t)(h.m.MarkDisabled("cred_other")); marked || keyOf(t, h).DisabledAt != "" {
		t.Fatalf("recorded for another credential: %v", marked)
	}
}

// The dashboard's switch, learned from a create refused with the rule
// disabled: recorded, and the next request is refused locally.
func TestCreateRefusedDisabledIsRecorded(t *testing.T) {
	h, o := offHarness(t)
	o.off = true
	res := must[Result](t)(h.m.Start(ctx()))
	if res.Outcome != OutcomeRefused || res.Rule != RuleDisabled || keyOf(t, h).DisabledAt == "" {
		t.Fatalf("start: %+v key %+v", res, keyOf(t, h))
	}
	if st := statusOf(t, h); !st.Disabled || st.LastOutcome != OutcomeRefused {
		t.Fatalf("status: %+v", st)
	}
	creates := slices.Clone(h.f.calls)
	if _, err := h.m.Start(ctx()); !errors.Is(err, ErrDisabled) || !slices.Equal(h.f.calls, creates) {
		t.Fatalf("second start: %v, calls %v", err, h.f.calls)
	}
}

// The dashboard's switch closing a pending request (cancelled, rule
// disabled): recorded too.
func TestPendingClosedByDisableIsRecorded(t *testing.T) {
	h, o := offHarness(t)
	startPending(t, h)
	o.off = true
	res := contact(t, h)
	if res.Outcome != OutcomeCancelled || res.Rule != RuleDisabled || keyOf(t, h).DisabledAt == "" {
		t.Fatalf("%+v", res)
	}
	if st := statusOf(t, h); !st.Disabled || st.LastOutcome != OutcomeCancelled || st.Pending != nil {
		t.Fatalf("status: %+v", st)
	}
}

// Other rules record nothing.
func TestOtherRefusalsAreNotDisabled(t *testing.T) {
	h := newHarness(t)
	h.f.env("dashboard revoke")
	res := must[Result](t)(h.m.Start(ctx()))
	if res.Outcome == OutcomeRefused && res.Rule == RuleDisabled || keyOf(t, h) != nil && keyOf(t, h).DisabledAt != "" {
		t.Fatalf("%+v", res)
	}
}

// Turning it off keeps installing an approval that came before (the key
// stays for that), and the chain's next credential stays disabled.
func TestDisabledStillInstallsAnApproval(t *testing.T) {
	h := newHarness(t)
	r := startPending(t, h)
	h.f.env("approve")
	if !must[bool](t)(h.m.MarkDisabled("cred_S")) {
		t.Fatal("not recorded")
	}
	if res := contact(t, h); res.Outcome != OutcomeApproved || h.storeToken() != r.Candidate {
		t.Fatalf("%+v", res)
	}
	if k := keyOf(t, h); k.CredentialID != "cred_C" || k.DisabledAt == "" {
		t.Fatalf("key %+v", k)
	}
	if st := statusOf(t, h); !st.Enrolled || !st.Disabled {
		t.Fatalf("status: %+v", st)
	}
}

// A new sign-in ends the chain and its key goes: nothing disabled is left.
func TestNewSignInClearsDisabled(t *testing.T) {
	h := newHarness(t)
	if !must[bool](t)(h.m.MarkDisabled("cred_S")) {
		t.Fatal("not recorded")
	}
	if _, err := h.m.Replace(jsjson.Object{
		{Key: "token", Value: newToken(t)}, {Key: "credentialId", Value: "cred_N"}, {Key: "signInMethod", Value: SignInBrowser},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.RetryChainEnds(ctx()); err != nil {
		t.Fatal(err)
	}
	if k := keyOf(t, h); k != nil {
		t.Fatalf("the ended chain's key is left: %+v", k)
	}
	if st := statusOf(t, h); st.Enrolled || st.Disabled {
		t.Fatalf("status: %+v", st)
	}
}

// enrollServer confirms every enrollment at once with a new chain.
type enrollServer struct{ *fake }

func (enrollServer) CreateEnrollment(context.Context, string, ed25519.PrivateKey, string, []byte) (*Enrollment, error) {
	return &Enrollment{Status: EnrollmentConfirmed, ChainID: "chain_2", CredentialID: "cred_N"}, nil
}

// A disabled key left from an earlier chain (another credential) does not
// block enabling the new session: a new key is staged and confirmed
// without disabledAt.
func TestLeftoverDisabledKeyDoesNotBlockEnable(t *testing.T) {
	h := newHarness(t)
	if !must[bool](t)(h.m.MarkDisabled("cred_S")) {
		t.Fatal("not recorded")
	}
	// A new sign-in stored without ending the old chain's key (as a crash
	// between the two leaves it).
	if err := clientctx.SaveCredential(h.server, jsjson.Object{
		{Key: "token", Value: newToken(t)}, {Key: "credentialId", Value: "cred_N"}, {Key: "signInMethod", Value: SignInBrowser},
	}, h.env); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, h); st.Enrolled || st.Disabled {
		t.Fatalf("status before: %+v", st)
	}
	h.m.API = enrollServer{h.f}
	res, err := h.m.Enable(ctx())
	if err != nil || res.Status != EnrollmentConfirmed || res.ChainID != "chain_2" {
		t.Fatalf("enable: %+v %v", res, err)
	}
	k := keyOf(t, h)
	if k.CredentialID != "cred_N" || k.ChainID != "chain_2" || k.DisabledAt != "" {
		t.Fatalf("key %+v", k)
	}
	if st := statusOf(t, h); !st.Enrolled || st.Disabled {
		t.Fatalf("status after: %+v", st)
	}
}
