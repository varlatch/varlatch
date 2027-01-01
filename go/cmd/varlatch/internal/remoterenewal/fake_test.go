// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/remoterenewal/model"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// The fake server is the model's server for one chain with a source S and
// one candidate C, answering as varlatchd's routes do (requestState,
// EndRenewalChains, activation in AuthenticateExercise).

type mapEnv map[string]string

func (e mapEnv) LookupEnv(k string) (string, bool) { v, ok := e[k]; return v, ok }

// newToken is a token made at runtime (no token-shaped literal).
func newToken(t *testing.T) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "vlt_cli_" + base64.RawURLEncoding.EncodeToString(b)
}

type fake struct {
	mu sync.Mutex
	t  *testing.T

	// The source credential and its chain key.
	sToken   string
	chainKey ed25519.PublicKey
	// takesMLDSA65: the server takes an ML-DSA-65 key too.
	takesMLDSA65 bool
	// takesMachineName: the server takes a machine's name.
	takesMachineName bool

	// The request (model.Req) and the candidate's hash.
	req           model.Req
	opID          string
	candidateHash string
	cToken        string // known once a status presented it, for EndChains matching by hash

	cAct, cExp, cRev               bool
	sExp, sGrace, sSup, sRev       bool
	cancelled                      bool              // the closed request was cancelled, not denied
	unreachable                    bool              // every call fails as unreachable
	badProof                       bool              // every proofed call answers bad-proof
	before                         func(call string) // runs before each call is answered
	calls                          []string
	endAnswers                     []string
	lastStatusPresentedCandidate   bool
	statusReads, creates, activate int
}

func (f *fake) hook(call string) error {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	before := f.before
	f.mu.Unlock()
	if before != nil {
		before(call)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unreachable {
		return &CallError{Kind: KindUnreachable, Message: "unreachable (fake)"}
	}
	return nil
}

func (f *fake) sCanAsk() bool { return !f.sRev && !f.sSup && !f.sGrace }

// presented: 'S', 'C' (approved candidate) or 0 for the generic refusal.
func (f *fake) presented(bearer string) byte {
	switch {
	case bearer == f.sToken:
		return 'S'
	case f.req == model.ReqApproved && TokenHash(bearer) == f.candidateHash:
		return 'C'
	}
	return 0
}

func (f *fake) proved(key Signer) error {
	if f.badProof || !key.Ed25519.Public().(ed25519.PublicKey).Equal(f.chainKey) {
		return &CallError{Kind: KindBadProof, Proof: "signature", Message: "bad proof (fake)"}
	}
	return nil
}

func (f *fake) state() *State {
	switch f.req {
	case model.ReqNone:
		canAsk := f.sCanAsk()
		return &State{Status: StatusUnknown, CanAsk: &canAsk}
	case model.ReqPending:
		return &State{Status: StatusPending, ID: "rr_1", RequestedAt: "2026-12-05T10:00:00.000Z", ExpiresAt: "2026-12-05T10:10:00.000Z"}
	case model.ReqClosed:
		if f.sRev {
			return &State{Status: StatusChainEnded, ID: "rr_1"}
		}
		if f.cancelled {
			return &State{Status: StatusCancelled, ID: "rr_1"}
		}
		return &State{Status: StatusDenied, ID: "rr_1"}
	}
	switch {
	case f.cRev:
		return &State{Status: StatusChainEnded, ID: "rr_1"}
	case !f.cAct && f.cExp:
		return &State{Status: StatusLapsed, ID: "rr_1"}
	}
	return &State{Status: StatusApproved, ID: "rr_1", Credential: &Credential{
		ID: "cred_C", IssuedAt: "2026-12-05T10:05:00.000Z", ExpiresAt: "2026-12-05T12:05:00.000Z", Activated: f.cAct, Expired: f.cAct && f.cExp,
	}}
}

func (f *fake) TakesMLDSA65(context.Context) (bool, error) { return f.takesMLDSA65, nil }

func (f *fake) TakesMachineName(context.Context) (bool, error) { return f.takesMachineName, nil }

func (f *fake) CreateEnrollment(context.Context, string, Signer, string, []byte) (*Enrollment, error) {
	panic("not in the model")
}

func (f *fake) EnrollmentStatus(context.Context, string, Signer, string) (*Enrollment, error) {
	panic("not in the model")
}

func (f *fake) CreateRenewal(_ context.Context, bearer string, key Signer, op string, body []byte) (*State, error) {
	if err := f.hook("create"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	if f.presented(bearer) != 'S' {
		return nil, &CallError{Kind: KindGeneric, Status: 401}
	}
	if err := f.proved(key); err != nil {
		return nil, err
	}
	var b struct {
		CandidateHash string `json:"candidate_hash"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		f.t.Fatal(err)
	}
	if f.req != model.ReqNone {
		if op != f.opID {
			return nil, &CallError{Kind: KindRefused, Rule: "already-renewed"}
		}
		return f.state(), nil
	}
	if !f.sCanAsk() {
		return nil, &CallError{Kind: KindRefused, Rule: "sign-in-again"}
	}
	f.req, f.opID, f.candidateHash = model.ReqPending, op, b.CandidateHash
	return f.state(), nil
}

func (f *fake) RenewalStatus(_ context.Context, bearer string, key Signer, op string) (*State, error) {
	if err := f.hook("status"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusReads++
	who := f.presented(bearer)
	if who == 0 {
		return nil, &CallError{Kind: KindGeneric, Status: 401}
	}
	if err := f.proved(key); err != nil {
		return nil, err
	}
	if who == 'C' {
		f.cToken = bearer
	}
	if f.req != model.ReqNone && op != f.opID {
		no := false
		return &State{Status: StatusUnknown, CanAsk: &no}, nil
	}
	return f.state(), nil
}

// CancelRenewal is the cancel route (outside the model, whose closed
// request covers a cancellation): a pending request closes as cancelled, a
// closed or approved one answers its state.
func (f *fake) CancelRenewal(_ context.Context, bearer string, key Signer, op, id string) (*State, error) {
	if err := f.hook("cancel"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.presented(bearer) == 0 {
		return nil, &CallError{Kind: KindGeneric, Status: 401}
	}
	if err := f.proved(key); err != nil {
		return nil, err
	}
	if f.req == model.ReqNone || op != f.opID || id != "rr_1" {
		return nil, &CallError{Kind: KindGeneric, Status: 404}
	}
	if f.req == model.ReqPending {
		f.req, f.cancelled = model.ReqClosed, true
	}
	return f.state(), nil
}

// EndChains is the model's endRoute.
func (f *fake) EndChains(_ context.Context, bearers []string) (string, string, error) {
	if err := f.hook("end"); err != nil {
		return "", "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var bits uint8
	for _, b := range bearers {
		switch {
		case b == f.sToken:
			bits |= model.BS
		case f.candidateHash != "" && TokenHash(b) == f.candidateHash:
			bits |= model.BC
		}
	}
	s := f.modelServer()
	answer := (&s).EndRoute(bits)
	f.fromModelServer(s)
	f.endAnswers = append(f.endAnswers, answer)
	return answer, "", nil
}

func (f *fake) Activate(_ context.Context, bearer string) error {
	if err := f.hook("activate"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activate++
	if f.req == model.ReqApproved && TokenHash(bearer) == f.candidateHash && !f.cRev && !f.cExp {
		f.cAct, f.sSup = true, true
		return nil
	}
	return &CallError{Kind: KindGeneric, Status: 401}
}

func (f *fake) DisableChain(context.Context, string, string) error { panic("not in the model") }

// modelServer is the fake's server bits as a model state.
func (f *fake) modelServer() model.State {
	return model.State{Req: f.req, CAct: f.cAct, CExp: f.cExp, CRev: f.cRev, SExp: f.sExp, SGrace: f.sGrace, SSup: f.sSup, SRev: f.sRev}
}

func (f *fake) fromModelServer(s model.State) {
	f.req, f.cAct, f.cExp, f.cRev, f.sExp, f.sGrace, f.sSup, f.sRev = s.Req, s.CAct, s.CExp, s.CRev, s.SExp, s.SGrace, s.SSup, s.SRev
}

// env applies one of the model's environment events to the fake server.
func (f *fake) env(label string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, err := model.Apply(f.modelServer(), model.Options{}, label)
	if err != nil {
		f.t.Fatal(err)
	}
	f.fromModelServer(s)
}

// harness is one machine (a configuration directory) against the fake.
type harness struct {
	t      *testing.T
	f      *fake
	env    mapEnv
	server string
	dir    string
	m      *Machine
}

const testServer = "https://varlatch.example"

// newHarness is the model's initial state: an enrolled machine on S.
func newHarness(t *testing.T) *harness {
	dir := t.TempDir()
	env := mapEnv{"VARLATCH_CONFIG_DIR": dir}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{t: t, sToken: newToken(t), chainKey: pub}
	h := &harness{t: t, f: f, env: env, server: testServer, dir: dir}
	h.m = &Machine{Env: env, Server: testServer, API: f}
	if err := clientctx.SaveCredential(testServer, jsjson.Object{
		{Key: "token", Value: f.sToken}, {Key: "issuedAt", Value: "2026-12-05T08:00:00.000Z"}, {Key: "expiresAt", Value: "2026-12-05T16:00:00.000Z"},
		{Key: "credentialId", Value: "cred_S"}, {Key: "signInMethod", Value: SignInBrowser},
	}, env); err != nil {
		t.Fatal(err)
	}
	if err := FilesOf(env, testServer).WriteKey(&Key{
		CredentialID: "cred_S", EnrollmentOperationID: "enrollment-operation-1", PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Seed()), ChainID: "chain_1", CreatedAt: "2026-12-05T08:00:00.000Z",
	}); err != nil {
		t.Fatal(err)
	}
	if protectedHarness {
		if err := clientctx.EnableProtection(env); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// protectedHarness seals every new harness's files (TestTracesProtected).
var protectedHarness bool

// second is another CLI process on the same configuration directory (the
// desktop app's `session cleanup`).
func (h *harness) second() *Machine { return &Machine{Env: h.env, Server: h.server, API: h.f} }

// storeToken is the store's token.
func (h *harness) storeToken() string {
	e, err := clientctx.LoadCredential(h.server, h.env)
	if err != nil {
		h.t.Fatal(err)
	}
	return clientctx.EntryToken(e)
}

// olderWriter overwrites the store's entry with S as a CLI without the
// lock does (Decision 5, "Older writers"): a plain rewrite of the file.
func (h *harness) olderWriter() {
	path := filepath.Join(h.dir, "credentials.json")
	data, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	var file map[string]map[string]map[string]any
	if err := json.Unmarshal(data, &file); err != nil {
		h.t.Fatal(err)
	}
	entry := file["servers"][h.server]
	entry["token"] = h.f.sToken
	entry["credentialId"] = "cred_S"
	out, _ := json.MarshalIndent(file, "", "  ")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// signInOther is an unrelated newer sign-in written by an older CLI.
func (h *harness) storeOther(token string) {
	if err := clientctx.SaveCredential(h.server, jsjson.Object{{Key: "token", Value: token}, {Key: "signInMethod", Value: SignInBrowser}}, h.env); err != nil {
		h.t.Fatal(err)
	}
}

// abstract is the real state as a model state (PC idle).
func (h *harness) abstract() model.State {
	h.f.mu.Lock()
	s := h.f.modelServer()
	cHash := h.f.candidateHash
	sTok := h.f.sToken
	h.f.mu.Unlock()
	tok := h.storeToken()
	switch {
	case tok == "":
		s.Store = model.TokNone
	case tok == sTok:
		s.Store = model.TokS
	case cHash != "" && TokenHash(tok) == cHash:
		s.Store = model.TokC
	default:
		s.Store = model.TokO
	}
	files := FilesOf(h.env, h.server)
	j, err := files.Journal()
	if err != nil {
		h.t.Fatal(err)
	}
	s.JR = j.Renewal != nil
	if len(j.ChainEnds) > 1 {
		h.t.Fatalf("%d chain end records; the model has one chain", len(j.ChainEnds))
	}
	if len(j.ChainEnds) == 1 {
		c := j.ChainEnds[0]
		s.Rec = true
		s.RecRenew = c.Renewal != nil
		for _, b := range c.Bearers {
			switch {
			case b == sTok:
				s.RecBearer |= model.BS
			case cHash != "" && TokenHash(b) == cHash:
				s.RecBearer |= model.BC
			}
		}
	}
	k, err := files.Key()
	if err != nil {
		h.t.Fatal(err)
	}
	s.Key = k != nil
	return s
}

// check compares the real state with the model's and checks the model's
// invariants on it.
func (h *harness) check(want model.State) {
	h.t.Helper()
	got := h.abstract()
	want.PC, want.St, want.LogoutStore = model.PCIdle, 0, model.TokNone
	if got != want {
		h.t.Fatalf("real state differs from the model's:\n real  %s\n model %s", model.Describe(got), model.Describe(want))
	}
	if v := model.Invariant(got); v != "" {
		h.t.Fatalf("invariant %s broken: %s", v, model.Describe(got))
	}
}

func loadEntry(h *harness) (any, error) { return clientctxLoad(h.server, h.env) }
