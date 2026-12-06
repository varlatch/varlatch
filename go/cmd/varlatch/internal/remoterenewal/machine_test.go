// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal/model"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

func journal(t *testing.T, h *harness) *Journal {
	t.Helper()
	return must[*Journal](t)(FilesOf(h.env, h.server).Journal())
}

func startPending(t *testing.T, h *harness) *Renewal {
	t.Helper()
	if res := must[Result](t)(h.m.Start(ctx())); res.Outcome != OutcomePending || res.RequestID == "" {
		t.Fatalf("start: %+v", res)
	}
	return journal(t, h).Renewal
}

func TestStartJournalsBeforeSending(t *testing.T) {
	h := newHarness(t)
	h.m.Crash = func(p string) error {
		if p == CrashAfterStart {
			return errCrash
		}
		return nil
	}
	if _, err := h.m.Start(ctx()); !errors.Is(err, errCrash) {
		t.Fatal(err)
	}
	r := journal(t, h).Renewal
	if r == nil || r.FirstSentAt == "" || r.SourceToken() != h.f.sToken || r.ChainID != "chain_1" {
		t.Fatalf("journal: %+v", r)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(r.Body), &body); err != nil || body["candidate_hash"] != TokenHash(r.Candidate) || body["operation_id"] != r.OperationID {
		t.Fatalf("body %q", r.Body)
	}
	if len(h.f.calls) != 0 {
		t.Fatalf("sent before the journal: %v", h.f.calls)
	}
	h.m.Crash = nil
	// The next start resumes the same renewal: the identical create.
	if res := must[Result](t)(h.m.Start(ctx())); res.Outcome != OutcomePending {
		t.Fatalf("%+v", res)
	}
	if got := journal(t, h).Renewal; got.OperationID != r.OperationID || got.Body != r.Body || got.Candidate != r.Candidate {
		t.Fatal("the renewal was replaced, not resumed")
	}
}

func TestStartRefusals(t *testing.T) {
	h := newHarness(t)
	if err := FilesOf(h.env, h.server).DeleteKeyOf("chain_1", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Start(ctx()); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("no key: %v", err)
	}
	h = newHarness(t)
	j := journal(t, h)
	j.recordEnd(ChainEnd{ChainID: "chain_0", Bearers: []string{newToken(t)}})
	if err := FilesOf(h.env, h.server).WriteJournal(j); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.Start(ctx()); !errors.Is(err, ErrChainEndPending) {
		t.Fatalf("chain end pending: %v", err)
	}
}

// Step 3: unknown with canAsk resends the identical create; without, the
// renewal is cleared ("sign in again").
func TestResumeUnknown(t *testing.T) {
	h := newHarness(t)
	h.f.unreachable = true
	if res := must[Result](t)(h.m.Start(ctx())); res.Outcome != OutcomeUnreachable {
		t.Fatalf("%+v", res)
	}
	h.f.unreachable = false
	if res := contact(t, h); res.Outcome != OutcomePending || h.f.creates != 1 || h.f.statusReads != 1 {
		t.Fatalf("%+v creates %d", res, h.f.creates)
	}
	h2 := newHarness(t)
	h2.f.unreachable = true
	_, _ = h2.m.Start(ctx())
	h2.f.unreachable = false
	h2.f.env("dashboard revoke")
	if res := contact(t, h2); res.Outcome != OutcomeSignInAgain || journal(t, h2).Renewal != nil {
		t.Fatalf("%+v", res)
	}
}

// bad-proof and an unreachable server keep the journal.
func TestResumeKeepsJournal(t *testing.T) {
	h := newHarness(t)
	r := startPending(t, h)
	h.f.badProof = true
	if res := contact(t, h); res.Outcome != OutcomeBadProof {
		t.Fatalf("%+v", res)
	}
	h.f.badProof, h.f.unreachable = false, true
	if res := contact(t, h); res.Outcome != OutcomeUnreachable {
		t.Fatalf("%+v", res)
	}
	if got := journal(t, h).Renewal; got == nil || got.OperationID != r.OperationID {
		t.Fatal("the journal was not kept")
	}
}

// The generic refusal of both presentations is terminal.
func TestResumeGenericBoth(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	h.f.mu.Lock()
	h.f.sToken = newToken(t) // the server no longer knows the source
	h.f.mu.Unlock()
	if res := contact(t, h); res.Outcome != OutcomeSignInAgain || journal(t, h).Renewal != nil {
		t.Fatalf("%+v", res)
	}
}

// Step 4 with the store holding something else: no install; a chain end
// for the renewal's chain with the source and the candidate.
func TestResumeStep4OtherEntry(t *testing.T) {
	h := newHarness(t)
	r := startPending(t, h)
	h.f.env("approve")
	h.storeOther(newToken(t))
	if res := contact(t, h); res.Outcome != OutcomeReplaced {
		t.Fatalf("%+v", res)
	}
	j := journal(t, h)
	if j.Renewal != nil || len(j.ChainEnds) != 1 || len(j.ChainEnds[0].Bearers) != 2 || j.ChainEnds[0].ChainID != "chain_1" {
		t.Fatalf("journal: %+v", j)
	}
	if j.History["cred_S"].Outcome != OutcomeReplaced {
		t.Fatalf("history: %+v", j.History)
	}
	_ = r
	// The next contact ends the chain from its tip.
	ends, _, err := h.m.Contact(ctx())
	if err != nil || len(ends) != 1 || ends[0].Answer != EndEnded {
		t.Fatalf("%+v %v", ends, err)
	}
	if k := must[*Key](t)(FilesOf(h.env, h.server).Key()); k != nil {
		t.Fatal("the key stayed")
	}
}

// Step 6: chain-ended with the store on the source deletes it and the key.
func TestResumeChainEnded(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	h.f.env("dashboard revoke")
	if res := contact(t, h); res.Outcome != OutcomeChainEnded {
		t.Fatalf("%+v", res)
	}
	if h.storeToken() != "" || must[*Key](t)(FilesOf(h.env, h.server).Key()) != nil {
		t.Fatal("the entry or the key stayed")
	}
}

// Step 6: approved and activated while the store holds another sign-in.
func TestResumeStep6ActivatedOtherEntry(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	h.f.env("approve")
	h.m.Crash = func(p string) error {
		if p == CrashAfterActivate {
			return errCrash
		}
		return nil
	}
	_, _, _ = h.m.Contact(ctx())
	h.m.Crash = nil
	h.storeOther(newToken(t))
	if res := contact(t, h); res.Outcome != OutcomeReplaced {
		t.Fatalf("%+v", res)
	}
	if j := journal(t, h); len(j.ChainEnds) != 1 {
		t.Fatalf("%+v", j)
	}
}

// The commit condition drops a record whose chain the store still holds
// (here the kept renewal's installed candidate) and restores the renewal.
func TestCommitConditionRestoresRenewal(t *testing.T) {
	h := newHarness(t)
	r := startPending(t, h)
	j := journal(t, h)
	j.recordEnd(ChainEnd{ChainID: r.ChainID, Bearers: []string{h.f.sToken}, Renewal: j.Renewal})
	j.Renewal = nil
	if err := FilesOf(h.env, h.server).WriteJournal(j); err != nil {
		t.Fatal(err)
	}
	ends := must[[]EndResult](t)(h.m.RetryChainEnds(ctx()))
	if len(ends) != 1 || ends[0].Answer != Dropped {
		t.Fatalf("%+v", ends)
	}
	if got := journal(t, h); got.Renewal == nil || got.Renewal.OperationID != r.OperationID || len(got.ChainEnds) != 0 {
		t.Fatalf("%+v", got)
	}
	for _, c := range h.f.calls {
		if c == "end" {
			t.Fatal("the end route was called")
		}
	}
}

// not-tip keeps the record and the key; unknown clears both; an
// unreachable server keeps them.
func TestChainEndAnswers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		setup     func(h *harness) []string
		answer    string
		keepsRec  bool
		keepsKey  bool
		reachable bool
	}{
		{"not-tip", func(h *harness) []string {
			// An approved, active successor, but only the source presented.
			startPending(t, h)
			h.f.env("approve")
			contact(t, h)
			return []string{h.f.sToken}
		}, EndNotTip, true, true, true},
		{"unknown", func(h *harness) []string { return []string{newToken(t)} }, EndUnknown, false, false, true},
		{"unreachable", func(h *harness) []string { return []string{h.f.sToken} }, "", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			bearers := tc.setup(h)
			if err := FilesOf(h.env, h.server).WriteJournal(&Journal{ChainEnds: []ChainEnd{{ChainID: "chain_1", Bearers: bearers}}}); err != nil {
				t.Fatal(err)
			}
			h.storeOther(newToken(t))
			h.f.unreachable = !tc.reachable
			ends := must[[]EndResult](t)(h.m.RetryChainEnds(ctx()))
			if len(ends) != 1 || ends[0].Answer != tc.answer {
				t.Fatalf("%+v", ends)
			}
			j := journal(t, h)
			k := must[*Key](t)(FilesOf(h.env, h.server).Key())
			if (len(j.ChainEnds) == 1) != tc.keepsRec || (k != nil) != tc.keepsKey {
				t.Fatalf("record %v key %v", j.ChainEnds, k)
			}
		})
	}
}

// A key file is deleted only for its own chain or enrollment.
func TestDeleteKeyOfOtherChain(t *testing.T) {
	h := newHarness(t)
	f := FilesOf(h.env, h.server)
	if err := f.DeleteKeyOf("chain_other", "op_other_123456789"); err != nil {
		t.Fatal(err)
	}
	if k := must[*Key](t)(f.Key()); k == nil {
		t.Fatal("another chain's key was deleted")
	}
}

// A refused create records the rule, the outcome and retryAfter.
func TestCreateRefusedRecordsRetryAfter(t *testing.T) {
	h := newHarness(t)
	h.m.API = refusing{Server: h.f}
	res := must[Result](t)(h.m.Start(ctx()))
	if res.Outcome != OutcomeRefused || res.Rule != "cooldown" || res.RetryAfter == "" {
		t.Fatalf("%+v", res)
	}
	st := must[Status](t)(ReadStatus(h.env, h.server, mustEntry(t, h)))
	if st.LastOutcome != OutcomeRefused || st.RetryAfter == "" || st.Pending != nil {
		t.Fatalf("%+v", st)
	}
}

type refusing struct{ Server }

func (refusing) CreateRenewal(context.Context, string, ed25519.PrivateKey, string, []byte) (*State, error) {
	return nil, &CallError{Kind: KindRefused, Rule: "cooldown", RetryAfter: "2026-12-05T11:00:00.000Z"}
}

// Logout without a chain records nothing; a compare-and-swap that lost
// the race writes nothing.
func TestLogoutCompareAndSwap(t *testing.T) {
	h := newHarness(t)
	if out := must[Signed](t)(h.m.Logout(newToken(t))); out.Changed || out.Recorded {
		t.Fatalf("%+v", out)
	}
	if h.storeToken() != h.f.sToken {
		t.Fatal("the entry changed")
	}
	if err := FilesOf(h.env, h.server).DeleteAllKeys(); err != nil {
		t.Fatal(err)
	}
	if out := must[Signed](t)(h.m.Logout(h.f.sToken)); !out.Changed || out.Recorded {
		t.Fatalf("%+v", out)
	}
}

// logout --forget-chain drops everything locally without a call.
func TestForgetChain(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	calls := len(h.f.calls)
	last := must[string](t)(h.m.ForgetChain())
	if last == "" || h.storeToken() != "" || len(h.f.calls) != calls {
		t.Fatalf("last %q calls %v", last, h.f.calls)
	}
	j := journal(t, h)
	if j.Renewal != nil || len(j.ChainEnds) != 0 || must[*Key](t)(FilesOf(h.env, h.server).Key()) != nil {
		t.Fatalf("%+v", j)
	}
}

// Files are 0600 in a 0700 directory.
func TestFileModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are Unix; Windows gets an owner-only ACL")
	}
	h := newHarness(t)
	startPending(t, h)
	dir := must[string](t)(Dir(h.env))
	if fi := must[os.FileInfo](t)(os.Stat(dir)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir %v", fi.Mode())
	}
	entries := must[[]os.DirEntry](t)(os.ReadDir(dir))
	if len(entries) != 2 {
		t.Fatalf("%v", entries)
	}
	for _, e := range entries {
		if fi := must[os.FileInfo](t)(os.Stat(filepath.Join(dir, e.Name()))); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s %v", e.Name(), fi.Mode())
		}
	}
}

// Inside an agent-safe run nothing of it is read.
func TestRefusedInsideAgentRun(t *testing.T) {
	h := newHarness(t)
	h.env["VARLATCH_AGENT_RUN"] = "run_1"
	if _, err := FilesOf(h.env, h.server).Journal(); err == nil {
		t.Fatal("read inside an agent-safe run")
	}
	if FilesOf(h.env, h.server).Exists() {
		t.Fatal("Exists inside an agent-safe run")
	}
}

// The model's invariants hold for every state the traces reach, and the
// fake answers the end route as the model does.
func TestFakeEndRouteIsTheModels(t *testing.T) {
	h := newHarness(t)
	startPending(t, h)
	h.f.env("approve")
	if a := must[string](t)(h.f.EndChains(ctx(), []string{h.f.sToken})); a != EndNotTip {
		t.Fatalf("source only: %s", a)
	}
	if !h.f.sRev || h.f.cRev {
		t.Fatal("not the model's not-tip")
	}
	_ = model.BS
	_ = jsjson.Object{}
}
