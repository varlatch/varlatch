// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// A chain that is over (chain-ended or lapsed) clears the renewal durably
// before its key goes (review round 1, S2): a crash in between leaves at
// most a key no entry or renewal uses, which blocks nothing; a crash before
// the journal write leaves the renewal and its key, which the next contact
// finishes.

func crashAt(h *harness, point string) {
	h.m.Crash = func(p string) error {
		if p == point {
			return errCrash
		}
		return nil
	}
}

func keyOf(t *testing.T, h *harness) *Key {
	t.Helper()
	return must[*Key](t)(FilesOf(h.env, h.server).Key())
}

// lapseAtStep6 is an approved renewal whose successor expired unused: the
// next contact reads lapsed (step 6).
func lapseAtStep6(t *testing.T, h *harness) {
	t.Helper()
	startPending(t, h)
	h.f.env("approve")
	h.f.env("successor expires")
}

// lapseAtStep5 is the same after the install: the 401 path (step 5).
func lapseAtStep5(t *testing.T, h *harness) {
	t.Helper()
	startPending(t, h)
	h.f.env("approve")
	crashAt(h, CrashAfterInstall)
	if _, _, err := h.m.Contact(ctx()); !errors.Is(err, errCrash) {
		t.Fatalf("contact: %v", err)
	}
	h.m.Crash = nil
	h.f.env("successor expires")
}

func TestCrashBeforeChainOverKeepsTheKey(t *testing.T) {
	for name, setup := range map[string]func(*testing.T, *harness){"step 6": lapseAtStep6, "step 5": lapseAtStep5} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			setup(t, h)
			crashAt(h, CrashBeforeChainOver)
			if _, _, err := h.m.Contact(ctx()); !errors.Is(err, errCrash) {
				t.Fatalf("contact: %v", err)
			}
			h.m.Crash = nil
			if keyOf(t, h) == nil || journal(t, h).Renewal == nil {
				t.Fatalf("after the crash: key kept %v, renewal kept %v", keyOf(t, h) != nil, journal(t, h).Renewal != nil)
			}
			if res := contact(t, h); res.Outcome != OutcomeLapsed {
				t.Fatalf("next contact: %+v", res)
			}
			if keyOf(t, h) != nil || journal(t, h).Renewal != nil {
				t.Fatal("the key or the renewal stayed")
			}
		})
	}
}

// failingAPI refuses enrollments as unreachable, to see whether Enable
// gets as far as sending.
type failingAPI struct{ *fake }

func (failingAPI) CreateEnrollment(context.Context, string, ed25519.PrivateKey, string, []byte) (*Enrollment, error) {
	return nil, &CallError{Kind: KindUnreachable}
}

func TestCrashAfterChainOverLeavesAKeyThatBlocksNothing(t *testing.T) {
	for name, setup := range map[string]func(*testing.T, *harness){"step 6": lapseAtStep6, "step 5": lapseAtStep5} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			setup(t, h)
			crashAt(h, CrashAfterChainOver)
			if _, _, err := h.m.Contact(ctx()); !errors.Is(err, errCrash) {
				t.Fatalf("contact: %v", err)
			}
			h.m.Crash = nil
			if journal(t, h).Renewal != nil {
				t.Fatal("the renewal stayed")
			}
			// Whatever is left, the next contact has nothing to do.
			if res := contact(t, h); res.Outcome != OutcomeNone {
				t.Fatalf("next contact: %+v", res)
			}
			// A new sign-in: not enrolled, renew refuses before sending,
			// enable stages a new key.
			if err := clientctx.SaveCredential(h.server, jsjson.Object{
				{Key: "token", Value: newToken(t)}, {Key: "credentialId", Value: "cred_N"}, {Key: "signInMethod", Value: SignInBrowser},
			}, h.env); err != nil {
				t.Fatal(err)
			}
			st := must[Status](t)(ReadStatus(h.env, h.server, mustEntry(t, h)))
			if st.Enrolled {
				t.Fatalf("status: %+v", st)
			}
			if _, err := h.m.Start(ctx()); !errors.Is(err, ErrNotEnrolled) {
				t.Fatalf("start: %v", err)
			}
			h.m.API = failingAPI{h.f}
			res, err := h.m.Enable(ctx())
			if err != nil || res.Status != OutcomeUnreachable {
				t.Fatalf("enable: %+v %v", res, err)
			}
			if staged := must[*Key](t)(FilesOf(h.env, h.server).Staged()); staged == nil || staged.CredentialID != "cred_N" {
				t.Fatalf("staged: %+v", staged)
			}
		})
	}
}

// A key left from an earlier session's chain (a crash after the chain was
// over) does not make a new session enrolled: renew refuses before sending.
func TestStartWithAnotherSessionsKey(t *testing.T) {
	h := newHarness(t)
	if err := clientctx.SaveCredential(h.server, jsjson.Object{
		{Key: "token", Value: newToken(t)}, {Key: "credentialId", Value: "cred_N"}, {Key: "signInMethod", Value: SignInBrowser},
	}, h.env); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Start(ctx()); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("start: %v", err)
	}
	if journal(t, h).Renewal != nil {
		t.Fatal("a renewal was journalled")
	}
}

// An outstanding renewal whose key is gone (removed by hand, or a crash
// on an earlier order of writes) cannot be signed for: one contact clears
// it as sign-in-again instead of failing on every run.
func TestResumeWithoutTheKey(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	key, err := path(h.env, h.server, ".key")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if res := contact(t, h); res.Outcome != OutcomeSignInAgain {
		t.Fatalf("contact: %+v", res)
	}
	j := journal(t, h)
	if j.Renewal != nil || j.History["cred_S"].Outcome != OutcomeSignInAgain {
		t.Fatalf("journal: %+v", j)
	}
	if res := contact(t, h); res.Outcome != OutcomeNone {
		t.Fatalf("second contact: %+v", res)
	}
}
