// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Enrollment (ADR-0074 Decision 1): the machine proposes a key for its
// current cli credential, proving it holds the key, and the credential's
// person confirms with a trusted passkey and user verification, which
// starts the chain.

// MachineCall is a call of the machine's routes: the bearer it presents
// and its proof.
type MachineCall struct {
	Token     string
	Proof     Proof
	Peer      string
	UserAgent *string
	// RequestID is the HTTP request's id, for the audit log.
	RequestID string
}

// Enrollment states.
const (
	EnrollmentPending   = "pending"
	EnrollmentConfirmed = "confirmed"
	EnrollmentCancelled = "cancelled"
	EnrollmentExpired   = "expired"
	EnrollmentUnknown   = "unknown"
)

// RenewalEnrollment is an enrollment as the machine and the person see it.
type RenewalEnrollment struct {
	ID           string
	CredentialID string
	IdentityID   string
	Status       string
	PublicKey    string
	CreatedAt    int64
	ExpiresAt    int64
	ChainID      *string
}

func enrollmentOf(r query.RenewalEnrollment, now int64) RenewalEnrollment {
	status := r.Status
	if status == EnrollmentPending && r.ExpiresAt <= now {
		status = EnrollmentExpired
	}
	return RenewalEnrollment{
		ID: r.ID, CredentialID: r.CredentialID, IdentityID: r.IdentityID, Status: status, PublicKey: r.PublicKey,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, ChainID: ptrStr(r.ChainID),
	}
}

// ErrOtherAccount is the answer to a renewal request or enrollment that is
// another person's, or none at all (Decision 3): it names no email and
// does not confirm that the request exists.
var ErrOtherAccount = domainerr.New("RESOURCE_NOT_FOUND", "This request belongs to another account. Sign in with the account it was sent to.")

// enrollmentRefusal refuses an enrollment, naming the rule.
func enrollmentRefusal(rule, message string) error {
	return &domainerr.Error{Code: "PERMISSION_DENIED", Message: message,
		Details: jsvalue.Object{{Key: "reason", Value: "enrollment-refused"}, {Key: "rule", Value: rule}}}
}

// enrollable checks a credential may start a chain now: a person's valid,
// unrevoked cli credential with an expiry and no use limit, not superseded,
// not enrolled, on an installation that has not blocked remote renewal.
func enrollable(c query.RenewalCredentialRow, settings RenewalSettings, now int64) error {
	switch {
	case c.Kind != KindCLI || c.IdentityKind != "human" || !c.ExpiresAt.Valid || c.MaxUses.Valid:
		return enrollmentRefusal("not-renewable", "Only a person's CLI session can be enrolled for remote renewal")
	case c.RevokedAt.Valid || c.ExpiresAt.Int64 <= now || c.SupersededAt.Valid:
		return enrollmentRefusal("sign-in-again", "This session is no longer valid: sign in at this machine again")
	case c.Disabled:
		return enrollmentRefusal("identity-disabled", "This account is disabled")
	case c.RenewalKey.Valid || c.ChainID.Valid:
		return enrollmentRefusal("already-enrolled", "This session is already enrolled for remote renewal")
	case settings.blocked():
		return enrollmentRefusal("blocked", "Remote renewal is blocked on this installation")
	}
	return nil
}

// CreateEnrollment is POST /v1/auth/renewal-enrollments: the machine's
// proposal of key for the credential it presents, proved with that key, and
// of a name for itself ("" for none), which its person may change. A
// resend with the same operation id and body returns the same enrollment (created false); with another body it is refused. Only a new
// one is checked against the credential, in the write job that inserts it,
// so it cannot commit after a chain end revoked the credential.
func (s *Service) CreateEnrollment(ctx context.Context, call MachineCall, key MachineKey, name string) (RenewalEnrollment, bool, error) {
	pr, err := s.lookupProved(ctx, call)
	if err != nil {
		return RenewalEnrollment{}, false, err
	}
	if !validPublicKey(key.Ed25519) {
		return RenewalEnrollment{}, false, domainerr.New("VALIDATION_FAILED", "public_key: must be an Ed25519 public key, base64url without padding")
	}
	if key.MLDSA65 != "" && !validMLDSA65Key(key.MLDSA65) {
		return RenewalEnrollment{}, false, domainerr.New("VALIDATION_FAILED", "public_key_mldsa65: must be an ML-DSA-65 public key, base64url without padding")
	}
	settings, err := renewalSettings(ctx, s.store.Reader())
	if err != nil {
		return RenewalEnrollment{}, false, err
	}
	if f := verifyProof(key, settings.InstallationID, pr.tokenHash, call.Proof, s.now()); f != "" {
		return RenewalEnrollment{}, false, badProof(f)
	}
	hash := bodyHash(call.Proof.Body)
	var out RenewalEnrollment
	created := false
	err = s.store.Write(ctx, func(tx *storage.Tx) error {
		created = false
		q := query.New(tx)
		now := s.micros()
		if err := q.ExpireRenewalEnrollments(ctx, now); err != nil {
			return err
		}
		existing, err := q.RenewalEnrollmentByOperation(ctx, query.RenewalEnrollmentByOperationParams{CredentialID: pr.row.ID, OperationID: call.Proof.OperationID})
		if err == nil {
			if existing.BodyHash != hash {
				return idempotencyConflict()
			}
			out = enrollmentOf(existing, now)
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		c, err := q.RenewalCredential(ctx, pr.row.ID)
		if err != nil {
			return err
		}
		settings, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := enrollable(c, settings, now); err != nil {
			return err
		}
		id := ids.New(ids.RenewalEnrollment)
		if err := q.InsertRenewalEnrollment(ctx, query.InsertRenewalEnrollmentParams{
			ID: id, CredentialID: c.ID, IdentityID: c.IdentityID, OperationID: call.Proof.OperationID, BodyHash: hash,
			PublicKey: key.Ed25519, PublicKeyMldsa65: sql.NullString{String: key.MLDSA65, Valid: key.MLDSA65 != ""}, MachineName: proposedMachineName(name), CreatedAt: now, ExpiresAt: now + micro(renewalEnrollmentLife),
		}); err != nil {
			return err
		}
		if err := renewalEvent(ctx, tx, "authentication.renewal_enrollment_requested", c.IdentityID, c.ID, "", "", &call.RequestID,
			jsvalue.Object{{Key: "enrollmentId", Value: id}, {Key: "keyFingerprint", Value: KeyFingerprint(key.Ed25519)}}); err != nil {
			return err
		}
		row, err := q.RenewalEnrollment(ctx, id)
		if err != nil {
			return err
		}
		out, created = enrollmentOf(row, now), true
		return nil
	})
	return out, created, err
}

func idempotencyConflict() error {
	return domainerr.New("IDEMPOTENCY_CONFLICT", "This operation id was already used with a different request body")
}

// machineEnrollment finds the enrollment a machine call names and checks
// its proof with the enrollment's key.
func (s *Service) machineEnrollment(ctx context.Context, call MachineCall) (*query.RenewalEnrollment, *presented, error) {
	pr, err := s.lookupProved(ctx, call)
	if err != nil {
		return nil, nil, err
	}
	row, err := query.New(s.store.Reader()).RenewalEnrollmentByOperation(ctx, query.RenewalEnrollmentByOperationParams{CredentialID: pr.row.ID, OperationID: call.Proof.OperationID})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, pr, nil
	}
	if err != nil {
		return nil, nil, err
	}
	settings, err := renewalSettings(ctx, s.store.Reader())
	if err != nil {
		return nil, nil, err
	}
	if f := verifyProof(MachineKey{Ed25519: row.PublicKey, MLDSA65: row.PublicKeyMldsa65.String}, settings.InstallationID, pr.tokenHash, call.Proof, s.now()); f != "" {
		return nil, nil, badProof(f)
	}
	return &row, pr, nil
}

// EnrollmentStatus is GET /v1/auth/renewal-enrollments: the enrollment of
// the presented credential under the operation id, signed with its staged
// key; Status EnrollmentUnknown when there is none. It changes nothing.
func (s *Service) EnrollmentStatus(ctx context.Context, call MachineCall) (RenewalEnrollment, error) {
	row, _, err := s.machineEnrollment(ctx, call)
	if err != nil {
		return RenewalEnrollment{}, err
	}
	if row == nil {
		return RenewalEnrollment{Status: EnrollmentUnknown}, nil
	}
	return enrollmentOf(*row, s.micros()), nil
}

// CancelEnrollment is POST /v1/auth/renewal-enrollments/cancel: a pending
// enrollment is cancelled; one already decided answers its state. It and
// confirmation exclude each other: whichever write job commits first wins.
func (s *Service) CancelEnrollment(ctx context.Context, call MachineCall) (RenewalEnrollment, error) {
	row, _, err := s.machineEnrollment(ctx, call)
	if err != nil {
		return RenewalEnrollment{}, err
	}
	if row == nil {
		return RenewalEnrollment{Status: EnrollmentUnknown}, nil
	}
	var out RenewalEnrollment
	err = s.store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		now := s.micros()
		if err := q.ExpireRenewalEnrollments(ctx, now); err != nil {
			return err
		}
		if _, err := q.CancelRenewalEnrollment(ctx, query.CancelRenewalEnrollmentParams{Now: nullTime(now), ID: row.ID}); err != nil {
			return err
		}
		after, err := q.RenewalEnrollment(ctx, row.ID)
		if err != nil {
			return err
		}
		out = enrollmentOf(after, now)
		return nil
	})
	return out, err
}

// EnrollmentPage is what the confirmation page shows: the enrollment, the
// machine, the account and the installation, and the chain's maximum age.
type EnrollmentPage struct {
	Enrollment RenewalEnrollment
	// Machine is the name it proposed or, once confirmed, has; NameTaken is
	// whether another machine of the person holds it, and SuggestedName
	// then a free one.
	Machine            string
	NameTaken          bool
	SuggestedName      string
	Client             *string
	Email              *string
	ChainMaxAgeSeconds int64
	Blocked            bool
	// CanRemember is whether confirming may also remember the machine
	// (ADR-0082 Decision 2), Remembered whether it did, and
	// RememberedPeriodSeconds for how long it may then ask.
	CanRemember             bool
	Remembered              bool
	RememberedPeriodSeconds int64
}

// enrollmentRememberRule is why confirming an enrollment cannot also remember
// its machine, "" when it can. Whether the session may start a chain at all is
// enrollable's to say.
func enrollmentRememberRule(row query.RenewalEnrollment, settings RenewalSettings) string {
	switch {
	case settings.Remembered != RemoteRenewalAllowed:
		return RuleRememberBlocked
	case !row.PublicKeyMldsa65.Valid:
		return RuleOneKey
	}
	return ""
}

// enrollmentTarget is what confirming an enrollment binds its challenge to:
// the enrollment and whether the machine is also remembered.
func enrollmentTarget(enrollmentID string, remember bool) string {
	if remember {
		return rememberTarget(enrollmentID)
	}
	return enrollmentID
}

// ownEnrollment reads an enrollment of identityID; ErrOtherAccount for
// another person's or none.
func ownEnrollment(ctx context.Context, db query.DBTX, enrollmentID, identityID string) (query.RenewalEnrollment, error) {
	row, err := query.New(db).RenewalEnrollment(ctx, enrollmentID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && row.IdentityID != identityID {
		return query.RenewalEnrollment{}, ErrOtherAccount
	}
	return row, err
}

// GetEnrollmentPage is GET /v1/me/renewal-enrollments/{enrollment}.
func (s *Service) GetEnrollmentPage(ctx context.Context, enrollmentID, identityID string) (EnrollmentPage, error) {
	db := s.store.Reader()
	row, err := ownEnrollment(ctx, db, enrollmentID, identityID)
	if err != nil {
		return EnrollmentPage{}, err
	}
	c, err := query.New(db).RenewalCredential(ctx, row.CredentialID)
	if err != nil {
		return EnrollmentPage{}, err
	}
	settings, err := renewalSettings(ctx, db)
	if err != nil {
		return EnrollmentPage{}, err
	}
	out := EnrollmentPage{
		Enrollment: enrollmentOf(row, s.micros()), Machine: suggestedMachineName(row.MachineName, c.Name, c.Client), Client: ptrStr(c.Client),
		ChainMaxAgeSeconds: settings.ChainMaxAgeSeconds, Blocked: settings.blocked(),
		CanRemember: enrollmentRememberRule(row, settings) == "", Remembered: row.RememberedAt.Valid, RememberedPeriodSeconds: settings.RememberedPeriodSeconds,
	}
	taken, err := takenNames(ctx, db, identityID, row.ChainID.String, s.micros())
	if err != nil {
		return EnrollmentPage{}, err
	}
	out.NameTaken, out.SuggestedName = taken[nameKey(out.Machine)], freeName(out.Machine, taken)
	if p, err := query.New(db).ProfileOfIdentity(ctx, identityID); err == nil {
		out.Email = &p.Email
	} else if !errors.Is(err, sql.ErrNoRows) {
		return EnrollmentPage{}, err
	}
	return out, nil
}

// trustedPasskeyIDs are the person's trusted passkeys (ADR-0054 Decision 4).
func trustedPasskeyIDs(ctx context.Context, db query.DBTX, identityID string) ([]string, error) {
	list, err := ownPasskeys(ctx, db, identityID)
	if err != nil {
		return nil, err
	}
	trusted := []string{}
	for _, p := range list {
		if p.Trust == "trusted" {
			trusted = append(trusted, p.ID)
		}
	}
	return trusted, nil
}

// renewalChallenge issues a challenge over the person's trusted passkeys,
// user verification required, in the caller's write job, spending an
// earlier unused one of the same target, person and session.
func (s *Service) renewalChallenge(ctx context.Context, tx query.DBTX, kind, targetID, identityID, sessionID string, approval *query.InsertRenewalChallengeParams) (RequestOptions, error) {
	trusted, err := trustedPasskeyIDs(ctx, tx, identityID)
	if err != nil {
		return RequestOptions{}, err
	}
	options, err := s.assertionOptions(ctx, tx, identityID, "required", trusted)
	if err != nil {
		return RequestOptions{}, err
	}
	if options == nil {
		return RequestOptions{}, errNoTrustedPasskey
	}
	q := query.New(tx)
	now := s.micros()
	if err := q.SupersedeRenewalChallenges(ctx, query.SupersedeRenewalChallengesParams{
		Now: nullTime(now), Kind: kind, TargetID: targetID, IdentityID: identityID, AuthSessionID: sessionID,
	}); err != nil {
		return RequestOptions{}, err
	}
	params := query.InsertRenewalChallengeParams{
		ID: ids.New(ids.RenewalChallenge), Kind: kind, TargetID: targetID, IdentityID: identityID, AuthSessionID: sessionID,
		Challenge: options.Challenge, CreatedAt: now, ExpiresAt: now + micro(renewalChallengeLife),
	}
	if approval != nil {
		params.CandidateHash, params.QuotedExpiresAt, params.SettingsVersion = approval.CandidateHash, approval.QuotedExpiresAt, approval.SettingsVersion
	}
	if err := q.InsertRenewalChallenge(ctx, params); err != nil {
		return RequestOptions{}, err
	}
	return *options, nil
}

// consumeRenewalChallenge spends the challenge an assertion answers when it
// was issued for this kind, target, person and session, is unused and
// unexpired; nil when it was not.
func (s *Service) consumeRenewalChallenge(ctx context.Context, tx query.DBTX, kind, targetID, identityID, sessionID string, response json.RawMessage) (*query.BoundRenewalChallengeRow, error) {
	challenge := AssertionChallenge(response)
	if challenge == "" {
		return nil, nil
	}
	q := query.New(tx)
	row, err := q.BoundRenewalChallenge(ctx, query.BoundRenewalChallengeParams{
		Challenge: challenge, Kind: kind, TargetID: targetID, IdentityID: identityID, AuthSessionID: sessionID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n, err := q.ConsumeRenewalChallenge(ctx, query.ConsumeRenewalChallengeParams{Now: nullTime(s.micros()), ID: row.ID})
	if err != nil || n == 0 {
		return nil, err
	}
	return &row, nil
}

func enrollmentNotPending(status string) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "This enrollment is no longer pending: it is " + status,
		Details: jsvalue.Object{{Key: "status", Value: status}}}
}

// EnrollmentChallenge is POST /v1/me/renewal-enrollments/{enrollment}/options:
// a challenge bound to the enrollment, whether the machine is also
// remembered, the person and the dashboard session, over the person's trusted passkeys, user verification required.
func (s *Service) EnrollmentChallenge(ctx context.Context, enrollmentID, identityID, sessionID string, remember bool) (RequestOptions, error) {
	if s.rp == nil {
		return RequestOptions{}, errNoPublicURL
	}
	var out RequestOptions
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		row, err := ownEnrollment(ctx, tx, enrollmentID, identityID)
		if err != nil {
			return err
		}
		if e := enrollmentOf(row, s.micros()); e.Status != EnrollmentPending {
			return enrollmentNotPending(e.Status)
		}
		if remember {
			settings, err := renewalSettings(ctx, tx)
			if err != nil {
				return err
			}
			if rule := enrollmentRememberRule(row, settings); rule != "" {
				return rememberRefusal(rule)
			}
		}
		out, err = s.renewalChallenge(ctx, tx, "enrollment", enrollmentTarget(enrollmentID, remember), identityID, sessionID, nil)
		return err
	})
	return out, err
}

// passkeyRefusal is a refused renewal passkey assertion.
func passkeyRefusal(reason string) error {
	msg := "The passkey confirmation could not be verified with one of your trusted passkeys"
	switch reason {
	case refusalChallenge:
		msg = "This passkey confirmation was not issued for this page and session, or it was used or expired; start it again"
	case refusalUserVerification:
		msg = "The passkey did not verify you with a PIN, fingerprint or face; confirm with a passkey that does"
	}
	return &domainerr.Error{Code: "PERMISSION_DENIED", Message: msg, Details: jsvalue.Object{{Key: "reason", Value: reason}}}
}

// ConfirmEnrollment is POST /v1/me/renewal-enrollments/{enrollment}/confirm:
// in one write job, re-check that the enrollment is still pending, consume
// the challenge, re-check the credential (valid, unrevoked, not enrolled)
// and the installation switch, verify the assertion with a trusted passkey
// and user verification, and start the chain: renewal_key, chain_id and
// chain_started_at on the credential, under the name the person chose (nil
// takes the suggested one), and remembers the machine when the person chose
// that too (ADR-0082 Decision 2). A name another machine holds is refused before
// the challenge is spent. A refused challenge or assertion
// stays consumed and is audited.
func (s *Service) ConfirmEnrollment(ctx context.Context, enrollmentID, identityID, sessionID string, response json.RawMessage, chosen *string, remember bool, requestID string) (RenewalEnrollment, error) {
	if s.rp == nil {
		return RenewalEnrollment{}, errNoPublicURL
	}
	name := ""
	if chosen != nil {
		var err error
		if name, err = chosenMachineName(*chosen); err != nil {
			return RenewalEnrollment{}, err
		}
	}
	var out RenewalEnrollment
	refusal := ""
	var refused error
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		refusal, refused = "", nil
		q := query.New(tx)
		now := s.micros()
		if err := q.ExpireRenewalEnrollments(ctx, now); err != nil {
			return err
		}
		row, err := ownEnrollment(ctx, tx, enrollmentID, identityID)
		if err != nil {
			return err
		}
		if row.Status != EnrollmentPending {
			return enrollmentNotPending(row.Status)
		}
		taken, err := takenNames(ctx, tx, identityID, "", now)
		if err != nil {
			return err
		}
		if chosen != nil && taken[nameKey(name)] {
			return machineNameTaken(name)
		}
		bound, err := s.consumeRenewalChallenge(ctx, tx, "enrollment", enrollmentTarget(enrollmentID, remember), identityID, sessionID, response)
		if err != nil {
			return err
		}
		c, err := q.RenewalCredential(ctx, row.CredentialID)
		if err != nil {
			return err
		}
		settings, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := enrollable(c, settings, now); err != nil {
			refused = err
			return nil
		}
		if remember {
			if rule := enrollmentRememberRule(row, settings); rule != "" {
				refused = rememberRefusal(rule)
				return nil
			}
		}
		var evidence *Evidence
		reason := refusalChallenge
		if bound != nil {
			trusted, err := trustedPasskeyIDs(ctx, tx, identityID)
			if err != nil {
				return err
			}
			evidence, reason, err = s.verifyAssertion(ctx, tx, identityID, response, AssertionChallenge(response), true, trusted)
			if err != nil {
				return err
			}
		}
		if evidence == nil {
			refusal = reason
			return record(ctx, tx, audit.Event{
				Type: "authentication.failed", Decision: audit.Deny, ActorIdentityID: &identityID, RequestID: &requestID,
				Resource: jsvalue.Object{{Key: "renewalEnrollmentId", Value: enrollmentID}},
				Metadata: jsvalue.Object{{Key: "method", Value: "renewal-enrollment"}, {Key: "reason", Value: reason}},
			})
		}
		if chosen == nil {
			name = freeName(suggestedMachineName(row.MachineName, c.Name, c.Client), taken)
		}
		chainID := ids.New(ids.RenewalChain)
		n, err := q.EnrollCredential(ctx, query.EnrollCredentialParams{
			RenewalKey: sql.NullString{String: row.PublicKey, Valid: true}, ChainID: sql.NullString{String: chainID, Valid: true},
			Now: nullTime(now), ID: c.ID,
		})
		if err != nil {
			return err
		}
		if n == 0 {
			refused = enrollmentRefusal("already-enrolled", "This session is already enrolled for remote renewal")
			return nil
		}
		if n, err := q.ConfirmRenewalEnrollment(ctx, query.ConfirmRenewalEnrollmentParams{
			Now: nullTime(now), ChainID: sql.NullString{String: chainID, Valid: true},
			PasskeyID: sql.NullString{String: evidence.PasskeyID, Valid: true}, UserVerified: sql.NullInt64{Int64: 1, Valid: true},
			MachineName: sql.NullString{String: name, Valid: true}, ID: row.ID,
		}); err != nil || n == 0 {
			return errors.Join(err, ensure(n > 0, "renewal: enrollment %s left pending", row.ID))
		}
		if err := renewalEvent(ctx, tx, "authentication.renewal_enrollment_confirmed", identityID, c.ID, chainID, "", &requestID,
			jsvalue.Object{{Key: "enrollmentId", Value: row.ID}, {Key: "passkeyId", Value: evidence.PasskeyID},
				{Key: "userVerified", Value: evidence.UserVerified}, {Key: "keyFingerprint", Value: KeyFingerprint(row.PublicKey)}, {Key: "name", Value: name}}); err != nil {
			return err
		}
		if remember {
			if err := rememberChain(ctx, tx, now, identityID, c.ID, chainID, evidence, requestID); err != nil {
				return err
			}
		}
		after, err := q.RenewalEnrollment(ctx, row.ID)
		if err != nil {
			return err
		}
		out = enrollmentOf(after, now)
		return nil
	})
	switch {
	case err != nil:
		return RenewalEnrollment{}, err
	case refused != nil:
		return RenewalEnrollment{}, refused
	case refusal != "":
		return RenewalEnrollment{}, passkeyRefusal(refusal)
	}
	return out, nil
}
