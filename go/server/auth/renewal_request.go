// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// A renewal request (ADR-0074 Decision 2): signed with the chain's machine
// key, presenting the source credential, carrying the hash of a token the
// machine already made. Retries come first; only a new operation id goes
// through admission.

// Request states, as the status answers them (Decision 2).
const (
	RenewalUnknown    = "unknown"
	RenewalPending    = "pending"
	RenewalApproved   = "approved"
	RenewalDenied     = "denied"
	RenewalExpired    = "expired"
	RenewalCancelled  = "cancelled"
	RenewalCapped     = "capped"
	RenewalRefused    = "refused"
	RenewalChainEnded = "chain-ended"
	RenewalLapsed     = "lapsed"
)

// Admission rules (Decision 2), each the refusal of an authenticated
// caller.
const (
	RuleNotRenewable     = "not-renewable"
	RuleNotEnrolled      = "not-enrolled"
	RuleDisabled         = "disabled"
	RuleNotActivated     = "not-activated"
	RuleSignInAgain      = "sign-in-again"
	RuleSuperseded       = "superseded"
	RuleIdentityDisabled = "identity-disabled"
	RuleBlocked          = "blocked"
	RuleChainCap         = "chain-cap"
	RulePending          = "pending"
	RuleAlreadyRenewed   = "already-renewed"
	RuleCooldown         = "cooldown"
	RulePendingQuota     = "pending-quota"
	RuleDailyQuota       = "daily-quota"
)

var candidateHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidCandidateHash is a candidate_hash's form: a hex SHA-256.
func ValidCandidateHash(h string) bool { return candidateHashPattern.MatchString(h) }

// RenewedCredential is an approved request's new credential.
type RenewedCredential struct {
	ID        string
	IssuedAt  int64
	ExpiresAt int64
	// Activated: used once (Decision 5). Expired: an activated one that
	// has since expired.
	Activated bool
	Expired   bool
}

// RenewalState is a request's status answer.
type RenewalState struct {
	Status            string
	RequestID         string
	RequestedAt       int64
	ExpiresAt         int64
	EstimateExpiresAt int64
	// Rule says why a request was refused or cancelled.
	Rule       string
	Credential *RenewedCredential
	// CanAsk, for RenewalUnknown: whether the source can still ask, so the
	// machine may recreate the request.
	CanAsk *bool
}

// RenewalRefusal is admission's refusal: the rule and, for the cooldown and
// the quotas, when to try again; for the chain cap, when the chain ends.
type RenewalRefusal struct {
	Rule        string
	RetryAfter  int64
	ChainEndsAt int64
}

var ruleMessages = map[string]string{
	RuleNotRenewable:     "Only a person's CLI session with an expiry and no use limit can be renewed remotely",
	RuleNotEnrolled:      "This session is not enrolled for remote renewal",
	RuleDisabled:         "Remote renewal is turned off for this machine",
	RuleNotActivated:     "This session was renewed but never used: use it once before asking again",
	RuleSignInAgain:      "This machine's session can no longer be renewed: sign in at this machine again",
	RuleSuperseded:       "This session was replaced by its renewal: use the renewed session",
	RuleIdentityDisabled: "This account is disabled",
	RuleBlocked:          "Remote renewal is blocked on this installation",
	RuleChainCap:         "This machine's renewals end at the chain's maximum age; sign in at the machine to continue",
	RulePending:          "A renewal of this session is already waiting for approval",
	RuleAlreadyRenewed:   "This session was already renewed once: a session is renewed at most once",
	RuleCooldown:         "A renewal of this session was denied in the last hour",
	RulePendingQuota:     "Twenty renewal requests of yours are already waiting for approval",
	RuleDailyQuota:       "A machine may ask ten times in 24 hours, and all your machines together a hundred times",
}

// Error is the refusal as an error: RATE_LIMITED with retryAfter for the
// cooldown and the quotas, PERMISSION_DENIED otherwise.
func (r *RenewalRefusal) Error() string { return r.Domain().Error() }

// Domain is the refusal as its domain error.
func (r *RenewalRefusal) Domain() *domainerr.Error {
	details := jsvalue.Object{{Key: "reason", Value: "renewal-refused"}, {Key: "rule", Value: r.Rule}}
	msg := ruleMessages[r.Rule]
	code := "PERMISSION_DENIED"
	if r.RetryAfter != 0 {
		code = "RATE_LIMITED"
		details = append(details, jsvalue.Member{Key: "retryAfter", Value: ISO(r.RetryAfter)})
		msg += "; try again after " + ISO(r.RetryAfter)
	}
	if r.ChainEndsAt != 0 {
		details = append(details, jsvalue.Member{Key: "chainEndsAt", Value: ISO(r.ChainEndsAt)})
		msg = "This machine's renewals end at " + ISO(r.ChainEndsAt) + "; sign in at the machine to continue"
	}
	return &domainerr.Error{Code: code, Message: msg, Details: details}
}

func (r *RenewalRefusal) Unwrap() error { return r.Domain() }

// renewable is the part of admission that is about the source itself and
// the installation (Decision 2's rules up to the chain cap); nil when it
// passes.
func renewable(c query.RenewalCredentialRow, settings RenewalSettings, now int64) *RenewalRefusal {
	switch {
	case c.Kind != KindCLI || !c.ExpiresAt.Valid || c.MaxUses.Valid || c.IdentityKind != "human":
		return &RenewalRefusal{Rule: RuleNotRenewable}
	case !c.RenewalKey.Valid || !c.ChainID.Valid || !c.ChainStartedAt.Valid:
		return &RenewalRefusal{Rule: RuleNotEnrolled}
	case c.RenewalDisabledAt.Valid:
		return &RenewalRefusal{Rule: RuleDisabled}
	case c.RenewedFrom.Valid && !c.ActivatedAt.Valid:
		return &RenewalRefusal{Rule: RuleNotActivated}
	case c.RevokedAt.Valid:
		return &RenewalRefusal{Rule: RuleSignInAgain}
	case c.SupersededAt.Valid:
		return &RenewalRefusal{Rule: RuleSuperseded}
	case c.ExpiresAt.Int64+micro(RenewalGrace) <= now:
		return &RenewalRefusal{Rule: RuleSignInAgain}
	case c.Disabled:
		return &RenewalRefusal{Rule: RuleIdentityDisabled}
	case settings.blocked():
		return &RenewalRefusal{Rule: RuleBlocked}
	}
	if cap := settings.chainCap(c.ChainStartedAt.Int64); cap-now < micro(renewalChainMinLeft) {
		return &RenewalRefusal{Rule: RuleChainCap, ChainEndsAt: cap}
	}
	return nil
}

// admit is admission of a new request in its write job: renewable, then
// the source's pending request and successor, the cooldown after a denial
// and the quotas of the machine and the person.
func admit(ctx context.Context, q *query.Queries, c query.RenewalCredentialRow, settings RenewalSettings, now int64) (*RenewalRefusal, error) {
	if r := renewable(c, settings, now); r != nil {
		return r, nil
	}
	counts, err := q.RenewalAdmissionCounts(ctx, query.RenewalAdmissionCountsParams{
		CredentialID: c.ID, IdentityID: c.IdentityID, ChainID: c.ChainID.String, DeniedSince: nullTime(now - micro(renewalDenyCooldown)), MadeSince: now - micro(renewalQuotaWindow),
	})
	if err != nil {
		return nil, err
	}
	switch {
	case counts.PendingOfCredential > 0:
		return &RenewalRefusal{Rule: RulePending}, nil
	case counts.Successors > 0:
		return &RenewalRefusal{Rule: RuleAlreadyRenewed}, nil
	}
	if denied, ok := asInt(counts.LastDeniedAt); ok {
		return &RenewalRefusal{Rule: RuleCooldown, RetryAfter: denied + micro(renewalDenyCooldown)}, nil
	}
	if counts.PendingOfIdentity >= renewalPendingPerPerson {
		first, _ := asInt(counts.FirstPendingExpiry)
		return &RenewalRefusal{Rule: RulePendingQuota, RetryAfter: max(first, now+1)}, nil
	}
	if counts.MadeOfMachine >= renewalPerMachinePerDay {
		first, _ := asInt(counts.FirstMadeOfMachine)
		return &RenewalRefusal{Rule: RuleDailyQuota, RetryAfter: first + micro(renewalQuotaWindow)}, nil
	}
	if counts.MadeOfIdentity >= renewalPerPersonPerDay {
		first, _ := asInt(counts.FirstMadeAt)
		return &RenewalRefusal{Rule: RuleDailyQuota, RetryAfter: first + micro(renewalQuotaWindow)}, nil
	}
	return nil, nil
}

// expireRequests closes the pending requests past their 10 minutes, with
// authentication.renewal_expired each.
func expireRequests(ctx context.Context, tx query.DBTX, now int64) error {
	rows, err := query.New(tx).ExpireRenewalRequests(ctx, now)
	if err != nil {
		return err
	}
	for _, r := range rows {
		noteClosed(ctx, r.ID)
		if err := renewalEvent(ctx, tx, "authentication.renewal_expired", "", r.SourceCredentialID, r.ChainID, r.ID, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// requestState is a request's status answer at now, in Decision 2's precedence:
// chain-ended first (the new credential revoked, or before approval the
// source), then the request's own state, an approved one lapsed when its
// credential expired unused. lapsed reports a lapse not recorded yet.
func requestState(ctx context.Context, db query.DBTX, r query.RenewalRequest, now int64) (RenewalState, bool, error) {
	q := query.New(db)
	out := RenewalState{
		Status: r.Status, RequestID: r.ID, RequestedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, EstimateExpiresAt: r.EstimateExpiresAt,
		Rule: r.CloseRule.String,
	}
	if r.Status == RenewalApproved {
		c, err := q.RenewalCredential(ctx, r.NewCredentialID.String)
		if err != nil {
			return RenewalState{}, false, err
		}
		expired := c.ExpiresAt.Valid && c.ExpiresAt.Int64 <= now
		switch {
		case c.RevokedAt.Valid:
			return RenewalState{Status: RenewalChainEnded, RequestID: r.ID, RequestedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}, false, nil
		case !c.ActivatedAt.Valid && expired:
			return RenewalState{Status: RenewalLapsed, RequestID: r.ID, RequestedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}, !r.LapseRecordedAt.Valid, nil
		}
		out.Credential = &RenewedCredential{ID: c.ID, IssuedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt.Int64, Activated: c.ActivatedAt.Valid, Expired: expired}
		return out, false, nil
	}
	source, err := q.RenewalCredential(ctx, r.SourceCredentialID)
	if err != nil {
		return RenewalState{}, false, err
	}
	if source.RevokedAt.Valid || r.Status == RenewalChainEnded {
		out.Status, out.Rule = RenewalChainEnded, ""
		return out, false, nil
	}
	if r.Status == RenewalPending && r.ExpiresAt <= now {
		out.Status = RenewalExpired
	}
	return out, false, nil
}

// recordLapse records authentication.renewal_lapsed the first time the
// server sees a request's lapse.
func (s *Service) recordLapse(ctx context.Context, r query.RenewalRequest) error {
	return s.store.Write(ctx, func(tx *storage.Tx) error {
		n, err := query.New(tx).RecordRenewalLapse(ctx, query.RecordRenewalLapseParams{Now: nullTime(s.micros()), ID: r.ID})
		if err != nil || n == 0 {
			return err
		}
		return renewalEvent(ctx, tx, "authentication.renewal_lapsed", "", r.NewCredentialID.String, r.ChainID, r.ID, nil, nil)
	})
}

// machineCredential resolves the bearer of a request's machine call and
// verifies its proof with the chain's key: the generic refusal for an
// unknown bearer, bad-proof for one whose proof is missing, malformed or
// fails, and no check of the signature for a known bearer without a key.
func (s *Service) machineCredential(ctx context.Context, call MachineCall) (*presented, error) {
	pr, err := s.lookupProved(ctx, call)
	if err != nil {
		return nil, err
	}
	if !pr.row.RenewalKey.Valid {
		return pr, nil
	}
	// The chain's enrollment holds its ML-DSA-65 key; a chain without its
	// enrollment fails here rather than on the Ed25519 signature alone.
	mldsa65, err := query.New(s.store.Reader()).RenewalChainMLDSA65Key(ctx, pr.row.ChainID)
	if err != nil {
		return nil, fmt.Errorf("the enrollment of renewal chain %s: %w", pr.row.ChainID.String, err)
	}
	settings, err := renewalSettings(ctx, s.store.Reader())
	if err != nil {
		return nil, err
	}
	if f := verifyProof(MachineKey{Ed25519: pr.row.RenewalKey.String, MLDSA65: mldsa65.String}, settings.InstallationID, pr.tokenHash, call.Proof, s.now()); f != "" {
		return nil, badProof(f)
	}
	return pr, nil
}

// CreateRenewal is POST /v1/auth/renewals. A request with this source and
// operation id is returned whatever its state (created false), and refused
// when the body differs; a new one goes through admission in one write
// job, and once it commits its notification is queued.
func (s *Service) CreateRenewal(ctx context.Context, call MachineCall, candidateHash string) (RenewalState, bool, error) {
	if !ValidCandidateHash(candidateHash) {
		return RenewalState{}, false, domainerr.New("VALIDATION_FAILED", "candidate_hash: must be the hex SHA-256 of the new token")
	}
	pr, err := s.machineCredential(ctx, call)
	if err != nil {
		return RenewalState{}, false, err
	}
	if !pr.row.RenewalKey.Valid {
		return RenewalState{}, false, &RenewalRefusal{Rule: RuleNotEnrolled}
	}
	hash := bodyHash(call.Proof.Body)
	var out RenewalState
	var refusal *RenewalRefusal
	var notice *RenewalNotice
	created := false
	err = s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		out, refusal, notice, created = RenewalState{}, nil, nil, false
		q := query.New(tx)
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		existing, err := q.RenewalRequestByOperation(ctx, query.RenewalRequestByOperationParams{SourceCredentialID: pr.row.ID, OperationID: call.Proof.OperationID})
		if err == nil {
			if existing.BodyHash != hash {
				return idempotencyConflict()
			}
			out, _, err = requestState(ctx, tx, existing, now)
			return err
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
		if refusal, err = admit(ctx, q, c, settings, now); err != nil || refusal != nil {
			if err != nil {
				return err
			}
			md := jsvalue.Object{{Key: "rule", Value: refusal.Rule}}
			return renewalEvent(ctx, tx, "authentication.renewal_refused", c.IdentityID, c.ID, c.ChainID.String, "", &call.RequestID, md)
		}
		taken, err := q.TokenHashTaken(ctx, candidateHash)
		if err != nil {
			return err
		}
		if taken > 0 {
			return &domainerr.Error{Code: "VALIDATION_FAILED", Message: "candidate_hash: this token is already in use; make a new one",
				Details: jsvalue.Object{{Key: "reason", Value: "candidate-used"}}}
		}
		id := ids.New(ids.RenewalRequest)
		estimate := quoteAt(now, settings, c.ChainStartedAt.Int64)
		var ua sql.NullString
		if call.UserAgent != nil {
			ua = sql.NullString{String: truncateUTF16(*call.UserAgent, 512), Valid: true}
		}
		if err := q.InsertRenewalRequest(ctx, query.InsertRenewalRequestParams{
			ID: id, SourceCredentialID: c.ID, IdentityID: c.IdentityID, ChainID: c.ChainID.String, OperationID: call.Proof.OperationID,
			BodyHash: hash, CandidateHash: candidateHash, RequesterIp: sql.NullString{String: call.Peer, Valid: call.Peer != ""},
			RequesterUserAgent: ua, EstimateExpiresAt: estimate, CreatedAt: now, ExpiresAt: now + micro(renewalRequestLife),
		}); err != nil {
			return err
		}
		if err := renewalEvent(ctx, tx, "authentication.renewal_requested", c.IdentityID, c.ID, c.ChainID.String, id, &call.RequestID,
			jsvalue.Object{{Key: "estimateExpiresAt", Value: ISO(estimate)}, {Key: "expiresAt", Value: ISO(now + micro(renewalRequestLife))}}); err != nil {
			return err
		}
		row, err := q.RenewalRequest(ctx, id)
		if err != nil {
			return err
		}
		out, _, err = requestState(ctx, tx, row, now)
		created = true
		if err != nil {
			return err
		}
		notice, err = s.renewalNotice(ctx, q, row, machineName(c.MachineName, c.Name, c.Client))
		return err
	})
	if err != nil {
		return RenewalState{}, false, err
	}
	if refusal != nil {
		return RenewalState{}, false, refusal
	}
	if notice != nil {
		s.notifyRenewal(ctx, *notice)
	}
	return out, created, nil
}

// renewalNotice is a new request's notification, nil without a public
// URL: the alert links to the request's page on the dashboard.
func (s *Service) renewalNotice(ctx context.Context, q *query.Queries, r query.RenewalRequest, machine string) (*RenewalNotice, error) {
	dashboard := s.dashboardURL()
	if dashboard == nil {
		return nil, nil
	}
	n := &RenewalNotice{
		RequestID: r.ID, IdentityID: r.IdentityID, Machine: machine, EstimateExpiresAt: r.EstimateExpiresAt,
		Dashboard: strings.TrimSuffix(*dashboard, "/"), Page: *dashboard + "me/renewals/" + url.PathEscape(r.ID),
	}
	if p, err := q.ProfileOfIdentity(ctx, r.IdentityID); err == nil {
		n.Email = p.Email
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return n, nil
}

// canAsk is whether a source can still ask now: everything admission
// checks of the source but the transient rules (a pending request, the
// cooldown, the quotas).
func canAsk(ctx context.Context, db query.DBTX, credentialID string, now int64) (bool, error) {
	q := query.New(db)
	c, err := q.RenewalCredential(ctx, credentialID)
	if err != nil {
		return false, err
	}
	settings, err := renewalSettings(ctx, db)
	if err != nil {
		return false, err
	}
	if renewable(c, settings, now) != nil {
		return false, nil
	}
	if _, err := q.SuccessorOfCredential(ctx, sql.NullString{String: credentialID, Valid: true}); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	return true, nil
}

// RenewalStatus is GET /v1/auth/renewals?operation_id=: the request of the
// presented credential under the operation id, presented as its source or
// as its new credential, in any state. It changes nothing but recording a
// lapse the first time the server sees it.
func (s *Service) RenewalStatus(ctx context.Context, call MachineCall) (RenewalState, error) {
	pr, err := s.machineCredential(ctx, call)
	if err != nil {
		return RenewalState{}, err
	}
	no := false
	if !pr.row.RenewalKey.Valid {
		return RenewalState{Status: RenewalUnknown, CanAsk: &no}, nil
	}
	db := s.store.Reader()
	q := query.New(db)
	now := s.micros()
	r, err := q.RenewalRequestByOperation(ctx, query.RenewalRequestByOperationParams{SourceCredentialID: pr.row.ID, OperationID: call.Proof.OperationID})
	if errors.Is(err, sql.ErrNoRows) {
		r, err = q.RenewalRequestBySuccessor(ctx, query.RenewalRequestBySuccessorParams{
			NewCredentialID: sql.NullString{String: pr.row.ID, Valid: true}, OperationID: call.Proof.OperationID,
		})
	}
	if errors.Is(err, sql.ErrNoRows) {
		ok, err := canAsk(ctx, db, pr.row.ID, now)
		if err != nil {
			return RenewalState{}, err
		}
		return RenewalState{Status: RenewalUnknown, CanAsk: &ok}, nil
	}
	if err != nil {
		return RenewalState{}, err
	}
	out, lapsed, err := requestState(ctx, db, r, now)
	if err != nil {
		return RenewalState{}, err
	}
	if lapsed {
		if err := s.recordLapse(ctx, r); err != nil {
			return RenewalState{}, err
		}
	}
	return out, nil
}

// CancelRenewal is DELETE /v1/auth/renewals/{renewal}: a pending request of
// the presented credential (its source or its new credential, in any
// state) is cancelled; a closed one answers its state, approved when
// approval won the race.
func (s *Service) CancelRenewal(ctx context.Context, call MachineCall, requestID string) (RenewalState, error) {
	pr, err := s.machineCredential(ctx, call)
	if err != nil {
		return RenewalState{}, err
	}
	if !pr.row.RenewalKey.Valid {
		return RenewalState{}, ErrOtherAccount
	}
	var out RenewalState
	err = s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		q := query.New(tx)
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		r, err := q.RenewalRequest(ctx, requestID)
		if errors.Is(err, sql.ErrNoRows) || err == nil && r.SourceCredentialID != pr.row.ID && r.NewCredentialID.String != pr.row.ID {
			return ErrOtherAccount
		}
		if err != nil {
			return err
		}
		n, err := q.CloseRenewalRequest(ctx, query.CloseRenewalRequestParams{
			Status: RenewalCancelled, CloseRule: sql.NullString{String: "cancelled", Valid: true}, Now: nullTime(now), ID: r.ID,
		})
		if err != nil {
			return err
		}
		if n > 0 {
			noteClosed(ctx, r.ID)
			if err := renewalEvent(ctx, tx, "authentication.renewal_cancelled", r.IdentityID, r.SourceCredentialID, r.ChainID, r.ID, &call.RequestID,
				jsvalue.Object{{Key: "reason", Value: "cancelled"}}); err != nil {
				return err
			}
		}
		if r, err = q.RenewalRequest(ctx, requestID); err != nil {
			return err
		}
		out, _, err = requestState(ctx, tx, r, now)
		return err
	})
	return out, err
}
