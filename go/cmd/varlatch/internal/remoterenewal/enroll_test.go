// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// enrollFake is the server's enrollment: created on the first create,
// confirmed or cancelled by the test.
type enrollFake struct {
	*fake
	op, status, body string
	creates, reads   int
	key              ed25519.PublicKey
}

func (e *enrollFake) CreateEnrollment(_ context.Context, bearer string, key ed25519.PrivateKey, op string, body []byte) (*Enrollment, error) {
	e.creates++
	if bearer != e.sToken {
		return nil, &CallError{Kind: KindGeneric}
	}
	if e.op != "" {
		if op != e.op || string(body) != e.body {
			return nil, &CallError{Kind: KindConflict}
		}
	} else {
		var b struct {
			PublicKey string `json:"public_key"`
		}
		_ = json.Unmarshal(body, &b)
		e.op, e.body, e.status, e.key = op, string(body), "pending", key.Public().(ed25519.PublicKey)
	}
	return &Enrollment{Status: e.status, ConfirmURL: "https://varlatch.example/me/renewal-enrollments/re_1", ChainID: e.chain()}, nil
}

func (e *enrollFake) chain() string {
	if e.status == "confirmed" {
		return "chain_9"
	}
	return ""
}

func (e *enrollFake) EnrollmentStatus(_ context.Context, bearer string, key ed25519.PrivateKey, op string) (*Enrollment, error) {
	e.reads++
	if op != e.op {
		return &Enrollment{Status: "unknown"}, nil
	}
	if !key.Public().(ed25519.PublicKey).Equal(e.key) {
		return nil, &CallError{Kind: KindBadProof}
	}
	return &Enrollment{Status: e.status, ChainID: e.chain()}, nil
}

// newUnenrolled is a signed-in machine without a key.
func newUnenrolled(t *testing.T, method any) (*harness, *enrollFake) {
	h := newHarness(t)
	if err := FilesOf(h.env, h.server).DeleteAllKeys(); err != nil {
		t.Fatal(err)
	}
	entry := jsjson.Object{{Key: "token", Value: h.f.sToken}, {Key: "credentialId", Value: "cred_S"}}
	if method != nil {
		entry = append(entry, jsjson.Member{Key: "signInMethod", Value: method})
	}
	if err := clientctx.SaveCredential(h.server, entry, h.env); err != nil {
		t.Fatal(err)
	}
	e := &enrollFake{fake: h.f}
	h.m.API = e
	return h, e
}

func TestEnableRefusals(t *testing.T) {
	for _, tc := range []struct {
		method any
		reason string
	}{{nil, RefuseNoSignInMethod}, {SignInToken, RefuseTokenEntry}, {SignInOIDC, RefuseTokenEntry}} {
		h, e := newUnenrolled(t, tc.method)
		_, err := h.m.Enable(ctx())
		var refusal *EnableRefusal
		if !errors.As(err, &refusal) || refusal.Reason != tc.reason || e.creates != 0 {
			t.Fatalf("%v: %v", tc.method, err)
		}
		if k := must[*Key](t)(FilesOf(h.env, h.server).Staged()); k != nil {
			t.Fatal("a key was staged")
		}
	}
	// Already enrolled.
	h := newHarness(t)
	var refusal *EnableRefusal
	if _, err := h.m.Enable(ctx()); !errors.As(err, &refusal) || refusal.Reason != RefuseAlreadyEnrolled {
		t.Fatalf("enrolled: %v", err)
	}
	// A chain end pending.
	h, _ = newUnenrolled(t, SignInBrowser)
	if err := FilesOf(h.env, h.server).WriteJournal(&Journal{ChainEnds: []ChainEnd{{ChainID: "chain_0", Bearers: []string{newToken(t)}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Enable(ctx()); !errors.As(err, &refusal) || refusal.Reason != RefuseChainEndPending {
		t.Fatalf("chain end: %v", err)
	}
}

// A crash after staging resumes the same key and body; confirmation
// renames the staged key over the key file with its chain id.
func TestEnableStagesResumesAndConfirms(t *testing.T) {
	h, e := newUnenrolled(t, SignInBrowser)
	h.m.Crash = func(p string) error {
		if p == CrashAfterStagedWritten {
			return errCrash
		}
		return nil
	}
	if _, err := h.m.Enable(ctx()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	staged := must[*Key](t)(FilesOf(h.env, h.server).Staged())
	if staged == nil || e.creates != 0 {
		t.Fatal("not staged before sending")
	}
	h.m.Crash = nil
	res := must[EnrollResult](t)(h.m.Enable(ctx()))
	if res.Status != "pending" || !res.Resumed || res.ConfirmURL == "" || e.body != staged.EnrollmentBody {
		t.Fatalf("%+v", res)
	}
	// Resent unchanged until it has a final answer.
	if res := must[EnrollResult](t)(h.m.PollEnrollment(ctx())); res.Status != "pending" {
		t.Fatalf("%+v", res)
	}
	// Signed out meanwhile: logout treats a staged enrollment as a chain.
	if has := must[bool](t)(h.m.HasChain()); !has {
		t.Fatal("a staged enrollment is not a chain")
	}
	e.status = "confirmed"
	if res := must[EnrollResult](t)(h.m.PollEnrollment(ctx())); res.Status != "confirmed" || res.ChainID != "chain_9" {
		t.Fatalf("%+v", res)
	}
	f := FilesOf(h.env, h.server)
	k := must[*Key](t)(f.Key())
	if k == nil || k.ChainID != "chain_9" || k.Fingerprint != Fingerprint(staged.PublicKey) || k.PrivateKey != staged.PrivateKey {
		t.Fatalf("%+v", k)
	}
	if s := must[*Key](t)(f.Staged()); s != nil {
		t.Fatal("the staged file stayed")
	}
	st := must[Status](t)(ReadStatus(h.env, h.server, mustEntry(t, h)))
	if !st.Enrolled {
		t.Fatalf("%+v", st)
	}
}

// A cancelled or expired enrollment deletes the staged key; a refused
// create (nothing made) too.
func TestEnableCancelledAndRefused(t *testing.T) {
	h, e := newUnenrolled(t, SignInDevice)
	must[EnrollResult](t)(h.m.Enable(ctx()))
	e.status = "expired"
	if res := must[EnrollResult](t)(h.m.PollEnrollment(ctx())); res.Status != "expired" {
		t.Fatalf("%+v", res)
	}
	if s := must[*Key](t)(FilesOf(h.env, h.server).Staged()); s != nil {
		t.Fatal("the staged key stayed")
	}
	h, _ = newUnenrolled(t, SignInBrowser)
	h.f.sToken = newToken(t) // the server does not know the bearer
	res := must[EnrollResult](t)(h.m.Enable(ctx()))
	if res.Status != "refused" {
		t.Fatalf("%+v", res)
	}
	if s := must[*Key](t)(FilesOf(h.env, h.server).Staged()); s != nil {
		t.Fatal("the staged key stayed")
	}
}

// Logout with a staged enrollment writes a chain end naming it.
func TestLogoutWithStagedEnrollment(t *testing.T) {
	h, _ := newUnenrolled(t, SignInBrowser)
	must[EnrollResult](t)(h.m.Enable(ctx()))
	staged := must[*Key](t)(FilesOf(h.env, h.server).Staged())
	out := must[Signed](t)(h.m.Logout(h.f.sToken))
	if !out.Recorded {
		t.Fatalf("%+v", out)
	}
	j := journal(t, h)
	if len(j.ChainEnds) != 1 || j.ChainEnds[0].EnrollmentOperationID != staged.EnrollmentOperationID {
		t.Fatalf("%+v", j)
	}
	ends := must[[]EndResult](t)(h.m.RetryChainEnds(ctx()))
	if len(ends) != 1 || ends[0].Answer != EndEnded {
		t.Fatalf("%+v", ends)
	}
	if s := must[*Key](t)(FilesOf(h.env, h.server).Staged()); s != nil {
		t.Fatal("the staged key stayed")
	}
}
