// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Enrollment (ADR-0074 Decision 1).

// Sign-in methods (Decision 1): how a store entry was made, written by
// login only.
const (
	SignInBrowser = "browser"
	SignInDevice  = "device"
	SignInToken   = "token"
	SignInOIDC    = "oidc"
)

// EnableRefusal is why `enable` refuses before sending anything.
type EnableRefusal struct{ Reason, Message string }

func (e *EnableRefusal) Error() string { return e.Message }

// Enable refusals.
const (
	RefuseNotSignedIn     = "not-signed-in"
	RefuseNoSignInMethod  = "no-sign-in-method"
	RefuseTokenEntry      = "token-entry"
	RefuseOIDCEntry       = "oidc-entry"
	RefuseNoCredentialID  = "no-credential-id"
	RefuseChainEndPending = "chain-end-pending"
	RefuseAlreadyEnrolled = "already-enrolled"
	// RefuseDisabled: enrolled, but remote renewal was turned off for the
	// chain, which only a new sign-in undoes (the server has no route to
	// turn it on again).
	RefuseDisabled         = "disabled"
	RefuseStagedForAnother = "staged-for-another-session"
)

// EnrollResult is where an enrollment stands.
type EnrollResult struct {
	// Status is pending, confirmed, cancelled, expired, or refused (Rule).
	Status     string
	Rule       string
	ConfirmURL string
	ExpiresAt  string
	ChainID    string
	// Resumed: a staged enrollment was resumed, not made.
	Resumed bool
	Err     error
}

// Enable makes and stages a key, or resumes the staged one, and sends the
// proposal (re-sent unchanged until it has a final answer).
func (m *Machine) Enable(ctx context.Context) (EnrollResult, error) {
	var staged *Key
	var token string
	var refusal *EnableRefusal
	resumed := false
	// takesMLDSA65 is whether the server takes an ML-DSA-65 key too, asked
	// once a new key is to be made, outside the lock; nil before that.
	var takesMLDSA65 *bool
	// name is what the machine proposes to be called, "" for a server that
	// takes none.
	name, takesName := "", false
	propose := func(s *step) (bool, error) {
		entry, err := s.entry()
		if err != nil {
			return false, err
		}
		token = clientctx.EntryToken(entry)
		if token == "" {
			refusal = &EnableRefusal{RefuseNotSignedIn, "no stored credential for this server; sign in first"}
			return false, nil
		}
		method, _ := entry.Get("signInMethod")
		switch method {
		case SignInBrowser, SignInDevice:
		case SignInOIDC:
			refusal = &EnableRefusal{RefuseOIDCEntry, "this session came from an OIDC sign-in with a CI or workload identity token, not from a person signing in at this machine; remote renewal needs a browser or device sign-in (varlatch login)"}
			return false, nil
		case nil:
			refusal = &EnableRefusal{RefuseNoSignInMethod, "this session was not signed in at this machine with the browser or a code (it came from a token or OIDC, or was stored by an older or the TypeScript CLI); sign in with varlatch login and enable it then"}
			return false, nil
		default:
			refusal = &EnableRefusal{RefuseTokenEntry, "this session came from a token given to the CLI, not from signing in at this machine; remote renewal needs a browser or device sign-in (varlatch login)"}
			return false, nil
		}
		credentialID, _ := entry.Get("credentialId")
		id, _ := credentialID.(string)
		if id == "" {
			refusal = &EnableRefusal{RefuseNoCredentialID, "this session has no credential id recorded; sign in again (varlatch login)"}
			return false, nil
		}
		if len(s.j.ChainEnds) > 0 {
			refusal = &EnableRefusal{RefuseChainEndPending, "an earlier session's renewal chain for this server is still being ended; run varlatch session cleanup first"}
			return false, nil
		}
		key, err := s.files.Key()
		if err != nil {
			return false, err
		}
		if key != nil && (key.CredentialID == id || s.j.Renewal != nil) {
			if key.DisabledAt != "" {
				refusal = &EnableRefusal{RefuseDisabled, "Remote renewal was turned off for this session; sign in again, then turn it on."}
				return false, nil
			}
			refusal = &EnableRefusal{RefuseAlreadyEnrolled, "this machine is already enrolled for remote renewal on this server"}
			return false, nil
		}
		if staged, err = s.files.Staged(); err != nil {
			return false, err
		}
		if staged != nil {
			if staged.CredentialID != id {
				refusal = &EnableRefusal{RefuseStagedForAnother, "an enrollment staged for an earlier session of this server is still open; run varlatch logout --forget-chain, sign in again, then enable"}
				return false, nil
			}
			resumed = true
			return false, nil
		}
		if takesMLDSA65 == nil {
			return false, nil
		}
		if takesName {
			if name = s.j.MachineName; name == "" {
				name = m.proposedName()
			}
		}
		pub, priv, err := ed25519.GenerateKey(m.Random)
		if err != nil {
			return false, err
		}
		op, err := m.random(18)
		if err != nil {
			return false, err
		}
		public := base64.RawURLEncoding.EncodeToString(pub)
		var publicMLDSA65, seedMLDSA65 string
		if *takesMLDSA65 {
			key, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				return false, err
			}
			publicMLDSA65 = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			seedMLDSA65 = base64.RawURLEncoding.EncodeToString(key.Bytes())
		}
		body, err := json.Marshal(struct {
			OperationID      string `json:"operation_id"`
			PublicKey        string `json:"public_key"`
			PublicKeyMLDSA65 string `json:"public_key_mldsa65,omitempty"`
			MachineName      string `json:"machine_name,omitempty"`
		}{op, public, publicMLDSA65, name})
		if err != nil {
			return false, err
		}
		staged = &Key{
			CredentialID: id, EnrollmentOperationID: op, EnrollmentBody: string(body), PublicKey: public,
			PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Seed()), PrivateKeyMLDSA65: seedMLDSA65, CreatedAt: m.nowISO(),
		}
		return false, s.files.WriteStaged(staged)
	}
	err := m.locked(propose)
	if err == nil && refusal == nil && staged == nil {
		takes, cerr := m.API.TakesMLDSA65(ctx)
		if IsKind(cerr, KindTooOld) {
			return EnrollResult{Status: EnrollmentRefused, Err: cerr}, nil
		}
		if cerr != nil {
			return enrollFailed(cerr), nil
		}
		takesMLDSA65 = &takes
		if takesName, cerr = m.API.TakesMachineName(ctx); cerr != nil {
			return enrollFailed(cerr), nil
		}
		err = m.locked(propose)
	}
	if err != nil {
		return EnrollResult{}, err
	}
	if refusal != nil {
		return EnrollResult{}, refusal
	}
	if err := m.crash(CrashAfterStagedWritten); err != nil {
		return EnrollResult{}, err
	}
	signer, err := staged.Signer()
	if err != nil {
		return EnrollResult{}, err
	}
	if resumed {
		// Its outcome first: the create may have landed already.
		e, err := m.API.EnrollmentStatus(ctx, token, signer, staged.EnrollmentOperationID)
		if err == nil && e.Status != "unknown" {
			res, err := m.settle(staged, e)
			res.Resumed = true
			return res, err
		}
		if err != nil && !IsKind(err, KindGeneric) {
			return enrollFailed(err), nil
		}
	}
	e, err := m.API.CreateEnrollment(ctx, token, signer, staged.EnrollmentOperationID, []byte(staged.EnrollmentBody))
	if err != nil {
		var ce *CallError
		if errors.As(err, &ce) && (ce.Kind == KindRefused || ce.Kind == KindTooOld || ce.Kind == KindGeneric || ce.Kind == KindConflict) {
			// Nothing was made on the server: the staged key can go.
			if derr := m.locked(func(s *step) (bool, error) { return false, s.files.DeleteKeyOf("", staged.EnrollmentOperationID) }); derr != nil {
				return EnrollResult{}, derr
			}
			return EnrollResult{Status: EnrollmentRefused, Rule: ce.Rule, Err: err}, nil
		}
		return enrollFailed(err), nil
	}
	res, err := m.settle(staged, e)
	res.Resumed = resumed
	return res, err
}

// proposedName is the machine's name; the person can change it when
// confirming.
func (m *Machine) proposedName() string { return HostName(m.Hostname) }

// HostName is the host name without its domain, as a name for this machine;
// "" when it has none that tells it apart. hostname is os.Hostname when nil.
func HostName(hostname func() (string, error)) string {
	if hostname == nil {
		hostname = os.Hostname
	}
	h, err := hostname()
	if err != nil || !utf8.ValidString(h) {
		return ""
	}
	h, _, _ = strings.Cut(strings.TrimSpace(h), ".")
	if strings.EqualFold(h, "localhost") {
		return ""
	}
	return h
}

func enrollFailed(err error) EnrollResult {
	if IsKind(err, KindBadProof) {
		return EnrollResult{Status: OutcomeBadProof, Err: err}
	}
	return EnrollResult{Status: OutcomeUnreachable, Err: err}
}

// PollEnrollment reads the staged enrollment's outcome once and settles it.
func (m *Machine) PollEnrollment(ctx context.Context) (EnrollResult, error) {
	staged, err := m.files().Staged()
	if err != nil {
		return EnrollResult{}, err
	}
	if staged == nil {
		// Settled meanwhile (another process): confirmed when the key is
		// there.
		key, err := m.files().Key()
		if err != nil || key == nil {
			return EnrollResult{Status: EnrollmentNone}, err
		}
		return EnrollResult{Status: EnrollmentConfirmed, ChainID: key.ChainID}, nil
	}
	entry, err := clientctx.LoadCredential(m.Server, m.Env)
	if err != nil {
		return EnrollResult{}, err
	}
	signer, err := staged.Signer()
	if err != nil {
		return EnrollResult{}, err
	}
	e, err := m.API.EnrollmentStatus(ctx, clientctx.EntryToken(entry), signer, staged.EnrollmentOperationID)
	if err != nil {
		return enrollFailed(err), nil
	}
	if e.Status == "unknown" {
		return m.Enable(ctx)
	}
	return m.settle(staged, e)
}

// settle applies an enrollment's state: confirmed renames the staged key
// over the key file with its chain id; cancelled or expired deletes it.
func (m *Machine) settle(staged *Key, e *Enrollment) (EnrollResult, error) {
	res := EnrollResult{Status: e.Status, ConfirmURL: e.ConfirmURL, ExpiresAt: e.ExpiresAt, ChainID: e.ChainID}
	switch e.Status {
	case EnrollmentConfirmed:
		if e.ChainID == "" {
			return EnrollResult{Status: OutcomeError, Err: errors.New("the server confirmed the enrollment without a chain id")}, nil
		}
		err := m.locked(func(s *step) (bool, error) {
			cur, err := s.files.Staged()
			if err != nil || cur == nil || cur.EnrollmentOperationID != staged.EnrollmentOperationID {
				return false, err
			}
			// The server has the name its person confirmed from here on.
			s.j.MachineName = ""
			return true, s.files.Confirm(cur, e.ChainID, Fingerprint(cur.PublicKey))
		})
		return res, err
	case EnrollmentCancelled, EnrollmentExpired:
		err := m.locked(func(s *step) (bool, error) { return false, s.files.DeleteKeyOf("", staged.EnrollmentOperationID) })
		return res, err
	}
	return res, nil
}

// HasChain is whether the server has a confirmed key, a staged enrollment
// or an outstanding renewal: logout and a replacing sign-in then end the
// chain instead of revoking the credential (an offline read).
func (m *Machine) HasChain() (bool, error) {
	f := m.files()
	if k, err := f.Key(); err != nil || k != nil {
		return k != nil, err
	}
	if k, err := f.Staged(); err != nil || k != nil {
		return k != nil, err
	}
	r, err := m.Outstanding()
	return r != nil, err
}

// Status is status --json's remoteRenewal (Decision 9), read offline from
// the confirmed key, its chain id and the journal.
type Status struct {
	Enrolled bool
	// Disabled: enrolled, and remote renewal was turned off for the chain.
	Disabled        bool
	Pending         *Renewal
	LastOutcome     string
	RetryAfter      string
	ChainEndPending bool
	// Ask is whether the refused session may still ask, nil when unknown.
	Ask *AskAnswer
}

// ReadStatus reads the server's remote renewal status for its store entry.
func ReadStatus(env clientctx.Env, server string, entry any) (Status, error) {
	f := FilesOf(env, server)
	j, err := f.Journal()
	if err != nil {
		return Status{}, err
	}
	k, err := f.Key()
	if err != nil {
		return Status{}, err
	}
	out := Status{Pending: j.Renewal, RetryAfter: j.RetryAfter, ChainEndPending: len(j.ChainEnds) > 0}
	id := ""
	if o, ok := entry.(jsjson.Object); ok {
		if v, ok := o.Get("credentialId"); ok {
			id, _ = v.(string)
		}
	}
	if k != nil && !chainEnding(j, k.ChainID) {
		out.Enrolled = k.CredentialID == id || j.Renewal != nil && j.Renewal.ChainID == k.ChainID
		out.Disabled = out.Enrolled && k.DisabledAt != ""
		if out.Enrolled && !out.Disabled && out.Pending == nil {
			out.Ask = j.askOf(entry)
		}
	}
	source := id
	if j.Renewal != nil {
		source = j.Renewal.sourceField("credentialId")
	}
	if o, ok := j.History[source]; ok && source != "" {
		out.LastOutcome = o.Outcome
	}
	return out, nil
}

func chainEnding(j *Journal, chainID string) bool {
	for _, c := range j.ChainEnds {
		if c.ChainID == chainID {
			return true
		}
	}
	return false
}
