// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"
	"errors"
)

// Server is what the machine side calls (ADR-0074 Decisions 1, 2, 5 and
// 10). The machine routes take the bearer to present and the key that
// signs the proof; the body is sent exactly as given.
type Server interface {
	// TakesMLDSA65 is whether an enrollment may propose an ML-DSA-65 key
	// too (an older server takes the Ed25519 key alone).
	TakesMLDSA65(ctx context.Context) (bool, error)
	// TakesMachineName is whether an enrollment may propose the machine's
	// name (an older server refuses it).
	TakesMachineName(ctx context.Context) (bool, error)
	CreateEnrollment(ctx context.Context, bearer string, key Signer, operationID string, body []byte) (*Enrollment, error)
	EnrollmentStatus(ctx context.Context, bearer string, key Signer, operationID string) (*Enrollment, error)
	CreateRenewal(ctx context.Context, bearer string, key Signer, operationID string, body []byte) (*State, error)
	RenewalStatus(ctx context.Context, bearer string, key Signer, operationID string) (*State, error)
	CancelRenewal(ctx context.Context, bearer string, key Signer, operationID, requestID string) (*State, error)
	// EndChains presents bearers (no proof) and answers ended, not-tip or
	// unknown, with the machine's name when it was still allowed to ask ("" from
	// an older server).
	EndChains(ctx context.Context, bearers []string) (answer, machineName string, err error)
	// Activate is one ordinary authenticated call (GET /v1/me).
	Activate(ctx context.Context, bearer string) error
	// DisableChain turns remote renewal off for the credential's chain.
	DisableChain(ctx context.Context, bearer, credentialID string) error
}

// Enrollment is an enrollment's state as the machine reads it.
type Enrollment struct {
	ID, CredentialID, Status, KeyFingerprint, ExpiresAt, ChainID, ConfirmURL string
}

// State is a renewal request's state as the machine reads it.
type State struct {
	Status      string
	ID          string
	RequestedAt string
	ExpiresAt   string
	Rule        string
	Credential  *Credential
	CanAsk      *bool
}

// Credential is an approved request's new credential.
type Credential struct {
	ID, IssuedAt, ExpiresAt string
	Activated, Expired      bool
}

// Request states (Decision 2).
const (
	StatusUnknown    = "unknown"
	StatusPending    = "pending"
	StatusApproved   = "approved"
	StatusDenied     = "denied"
	StatusExpired    = "expired"
	StatusCancelled  = "cancelled"
	StatusCapped     = "capped"
	StatusRefused    = "refused"
	StatusChainEnded = "chain-ended"
	StatusLapsed     = "lapsed"
)

// Enrollment states (Decision 1); EnrollResult.Status adds refused and the
// kept outcomes (unreachable, bad-proof, error).
const (
	EnrollmentPending   = "pending"
	EnrollmentConfirmed = "confirmed"
	EnrollmentCancelled = "cancelled"
	EnrollmentExpired   = "expired"
	EnrollmentRefused   = "refused"
	// EnrollmentNone: nothing staged or enrolled.
	EnrollmentNone = "none"
)

// End route answers (Decision 10).
const (
	EndEnded   = "ended"
	EndNotTip  = "not-tip"
	EndUnknown = "unknown"
)

// Kind classifies a failed call.
type Kind int

const (
	// KindOther is any other error answer.
	KindOther Kind = iota
	// KindUnreachable: no answer (network, timeout, 5xx).
	KindUnreachable
	// KindBadProof: the proof did not verify (never terminal).
	KindBadProof
	// KindGeneric: the generic refusal (the bearer is unknown, or past
	// retention); on Activate, any 401.
	KindGeneric
	// KindRefused: an admission or enrollment rule refused it.
	KindRefused
	// KindTooOld: the server has no such route (an older server).
	KindTooOld
	// KindConflict: the operation id was used with another body.
	KindConflict
)

// CallError is a failed server call.
type CallError struct {
	Kind    Kind
	Status  int
	Code    string
	Message string
	// Rule names the refusing rule; RetryAfter and ChainEndsAt come with
	// some of them. Proof is "signature" or "timestamp" for bad-proof.
	Rule, RetryAfter, ChainEndsAt, Proof string
	Err                                  error
}

func (e *CallError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "the server refused the call"
}

func (e *CallError) Unwrap() error { return e.Err }

// kindOf is err's kind, KindOther for an error that is not a CallError.
func kindOf(err error) Kind {
	var c *CallError
	if errors.As(err, &c) {
		return c.Kind
	}
	return KindOther
}

// IsKind is whether err is a CallError of kind k.
func IsKind(err error, k Kind) bool { return err != nil && kindOf(err) == k }
