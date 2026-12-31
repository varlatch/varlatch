// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Approval (ADR-0074 Decision 3): only the source's own person, from a
// dashboard session, with a trusted passkey and user verification, in a
// one-use challenge bound to the request, its candidate hash, the quoted
// expiry, the person and the session.

// RenewalPage is what the request's page shows (Decision 3).
type RenewalPage struct {
	State        RenewalState
	Machine      string
	Client       *string
	Email        *string
	DashboardURL *string
	// SourceExpiresAt is when the session being renewed expires.
	SourceExpiresAt    int64
	RequesterIP        *string
	RequesterUserAgent *string
	// QuotedExpiresAt is now plus the session length, at most the chain cap,
	// rounded down to the minute, from settings version SettingsVersion.
	QuotedExpiresAt int64
	SettingsVersion int64
	// ChainEndsAt is the chain's maximum age, 0 for a remembered machine.
	ChainEndsAt int64
	// ShortensSource: approving lowers the source's expiry to the quote.
	ShortensSource bool
	// AddressChanged: a pending request came from another address than the
	// machine's last approved one (ADR-0082 Decision 4). Only a note.
	AddressChanged bool
	// Capped: the quote is less than 10 minutes away because of the chain
	// cap, so approving would close the request as capped.
	Capped bool
}

// PendingRenewal is one of a person's pending requests, for the list and
// the banner.
type PendingRenewal struct {
	ID                 string
	SourceCredentialID string
	Machine            string
	CreatedAt          int64
	ExpiresAt          int64
	EstimateExpiresAt  int64
	RequesterIP        *string
	RequesterUserAgent *string
}

func optStr(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}

// ownRequest reads a request of identityID; ErrOtherAccount for another
// person's or none, so it never confirms that a request exists.
func ownRequest(ctx context.Context, db query.DBTX, requestID, identityID string) (query.RenewalRequest, error) {
	row, err := query.New(db).RenewalRequest(ctx, requestID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && row.IdentityID != identityID {
		return query.RenewalRequest{}, ErrOtherAccount
	}
	return row, err
}

func (s *Service) dashboardURL() *string {
	if s.publicURL == nil || s.rp == nil {
		return nil
	}
	u := s.rp.Origin + strings.TrimRight(s.publicURL.Path, "/") + "/"
	return &u
}

// renewalPage computes a request's page at now: one rounded quote, used
// for everything the page says about it.
func (s *Service) renewalPage(ctx context.Context, db query.DBTX, r query.RenewalRequest, now int64) (RenewalPage, error) {
	q := query.New(db)
	state, _, err := requestState(ctx, db, r, now)
	if err != nil {
		return RenewalPage{}, err
	}
	c, err := q.RenewalCredential(ctx, r.SourceCredentialID)
	if err != nil {
		return RenewalPage{}, err
	}
	settings, err := renewalSettings(ctx, db)
	if err != nil {
		return RenewalPage{}, err
	}
	rules := chainRulesOf(c, settings)
	quote := rules.quote(now)
	out := RenewalPage{
		State: state, Machine: machineName(c.MachineName, c.Name, c.Client), Client: optStr(c.Client), DashboardURL: s.dashboardURL(),
		SourceExpiresAt: c.ExpiresAt.Int64, RequesterIP: optStr(r.RequesterIp), RequesterUserAgent: optStr(r.RequesterUserAgent),
		QuotedExpiresAt: quote, SettingsVersion: settings.Version, ChainEndsAt: rules.cap,
		ShortensSource: c.ExpiresAt.Int64 > quote, Capped: quote < now+micro(renewalMinQuote),
	}
	if state.Status == RenewalPending && r.RequesterIp.Valid {
		last, err := q.LastApprovedRenewalAddress(ctx, query.LastApprovedRenewalAddressParams{IdentityID: r.IdentityID, ChainID: r.ChainID})
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return RenewalPage{}, err
		}
		out.AddressChanged = last.Valid && last.String != r.RequesterIp.String
	}
	if p, err := q.ProfileOfIdentity(ctx, r.IdentityID); err == nil {
		out.Email = &p.Email
	} else if !errors.Is(err, sql.ErrNoRows) {
		return RenewalPage{}, err
	}
	return out, nil
}

// GetRenewalPage is GET /v1/me/renewals/{renewal}.
func (s *Service) GetRenewalPage(ctx context.Context, requestID, identityID string) (RenewalPage, error) {
	db := s.store.Reader()
	r, err := ownRequest(ctx, db, requestID, identityID)
	if err != nil {
		return RenewalPage{}, err
	}
	return s.renewalPage(ctx, db, r, s.micros())
}

// ListPendingRenewals is GET /v1/me/renewals: the person's pending,
// unexpired requests, newest first.
func (s *Service) ListPendingRenewals(ctx context.Context, identityID string) ([]PendingRenewal, error) {
	rows, err := query.New(s.store.Reader()).PendingRenewalRequestsOfIdentity(ctx, query.PendingRenewalRequestsOfIdentityParams{
		IdentityID: identityID, Now: s.micros(),
	})
	if err != nil {
		return nil, err
	}
	out := make([]PendingRenewal, 0, len(rows))
	for _, r := range rows {
		out = append(out, PendingRenewal{
			ID: r.ID, SourceCredentialID: r.SourceCredentialID, Machine: machineName(r.MachineName, r.Name, r.Client), CreatedAt: r.CreatedAt,
			ExpiresAt: r.ExpiresAt, EstimateExpiresAt: r.EstimateExpiresAt, RequesterIP: optStr(r.RequesterIp), RequesterUserAgent: optStr(r.RequesterUserAgent),
		})
	}
	return out, nil
}

func renewalNotPending(status string) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "This renewal request is no longer pending: it is " + status,
		Details: jsvalue.Object{{Key: "status", Value: status}}}
}

// quoteStale is the answer to a quote that is no longer approvable: the
// page reloads with the fresh one.
func quoteStale(quote, version int64) error {
	return &domainerr.Error{Code: "STATE_CHANGED", Message: "The renewal time on this page is out of date; it now ends at " + ISO(quote),
		Details: jsvalue.Object{{Key: "reason", Value: "quote-stale"}, {Key: "quotedExpiresAt", Value: ISO(quote)}, {Key: "settingsVersion", Value: version}}}
}

// approvableQuote is Decision 3's check of a quoted expiry: on a minute, at
// least 10 minutes away, not after the chain cap, not later than now + the
// current length + 5 minutes, from the current settings version.
func approvableQuote(quote, version int64, settings RenewalSettings, rules chainRules, now int64) bool {
	return version == settings.Version && quote == roundDownToMinute(quote) && quote >= now+micro(renewalMinQuote) &&
		(rules.cap == 0 || quote <= rules.cap) && quote <= now+rules.length+micro(renewalQuoteSlack)
}

// RenewalChallenge is POST /v1/me/renewals/{renewal}/options: a challenge
// bound to the request, its candidate hash, the quote the page showed and
// its settings version, the person and the dashboard session, over the
// person's trusted passkeys, user verification required. A quote that is
// no longer approvable is refused with the fresh one.
func (s *Service) RenewalChallenge(ctx context.Context, requestID, identityID, sessionID string, quotedExpiresAt, settingsVersion int64) (RequestOptions, error) {
	if s.rp == nil {
		return RequestOptions{}, errNoPublicURL
	}
	var out RequestOptions
	err := s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		r, err := ownRequest(ctx, tx, requestID, identityID)
		if err != nil {
			return err
		}
		if r.Status != RenewalPending {
			return renewalNotPending(r.Status)
		}
		c, err := query.New(tx).RenewalCredential(ctx, r.SourceCredentialID)
		if err != nil {
			return err
		}
		settings, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		if !approvableQuote(quotedExpiresAt, settingsVersion, settings, chainRulesOf(c, settings), now) {
			return quoteStale(chainRulesOf(c, settings).quote(now), settings.Version)
		}
		out, err = s.renewalChallenge(ctx, tx, "approval", r.ID, identityID, sessionID, &query.InsertRenewalChallengeParams{
			CandidateHash: sql.NullString{String: r.CandidateHash, Valid: true}, QuotedExpiresAt: nullTime(quotedExpiresAt),
			SettingsVersion: nullTime(settingsVersion),
		})
		return err
	})
	return out, err
}

// closeRequest closes a pending request with its audit event.
func closeRequest(ctx context.Context, tx query.DBTX, r query.RenewalRequest, status, rule, event, actor string, requestID *string, now int64, md jsvalue.Object) error {
	n, err := query.New(tx).CloseRenewalRequest(ctx, query.CloseRenewalRequestParams{
		Status: status, CloseRule: sql.NullString{String: rule, Valid: rule != ""}, Now: nullTime(now), ID: r.ID,
	})
	if err != nil || n == 0 {
		return err
	}
	noteClosed(ctx, r.ID)
	return renewalEvent(ctx, tx, event, actor, r.SourceCredentialID, r.ChainID, r.ID, requestID, md)
}

// approvalClose is Decision 3's step 2 and 3: the close a request takes
// on an approval attempt, or "" when none applies.
func approvalClose(c query.RenewalCredentialRow, settings RenewalSettings, now int64) (status, rule, event string) {
	rules := chainRulesOf(c, settings)
	switch {
	case c.RevokedAt.Valid:
		return RenewalChainEnded, RenewalChainEnded, "authentication.renewal_cancelled"
	case c.RenewalDisabledAt.Valid:
		return RenewalCancelled, RuleDisabled, "authentication.renewal_cancelled"
	case c.SupersededAt.Valid:
		return RenewalRefused, RuleSuperseded, "authentication.renewal_refused"
	case !c.ExpiresAt.Valid || c.ExpiresAt.Int64+rules.window <= now:
		return RenewalRefused, RuleSignInAgain, "authentication.renewal_refused"
	case settings.blocked():
		return RenewalRefused, RuleBlocked, "authentication.renewal_refused"
	case c.Disabled:
		return RenewalRefused, RuleIdentityDisabled, "authentication.renewal_refused"
	case rules.quote(now) < now+micro(renewalMinQuote):
		return RenewalCapped, RuleChainCap, "authentication.renewal_capped"
	}
	return "", "", ""
}

// closeUnapprovable closes a pending request that Decision 3 no longer lets
// anyone approve, with its audit event; false when it may be approved.
func closeUnapprovable(ctx context.Context, tx query.DBTX, r query.RenewalRequest, c query.RenewalCredentialRow, settings RenewalSettings, identityID, auditRequest string, now int64) (bool, error) {
	status, rule, event := approvalClose(c, settings, now)
	if status == "" {
		return false, nil
	}
	md := jsvalue.Object{{Key: "reason", Value: rule}}
	switch status {
	case RenewalRefused:
		md = jsvalue.Object{{Key: "rule", Value: rule}}
	case RenewalCapped:
		md = jsvalue.Object{{Key: "chainEndsAt", Value: ISO(chainRulesOf(c, settings).cap)}}
	}
	return true, closeRequest(ctx, tx, r, status, rule, event, identityID, &auditRequest, now, md)
}

// approveRequest is what a verified approval does to one pending request: the
// new credential with token_hash = candidate_hash and the quote as its
// expiry, the request approved and the source's expiry lowered to the new
// one when later. A candidate a credential already holds closes the request
// instead. approvalID is what requests approved with one passkey check
// share, "" for one approved on its own.
func approveRequest(ctx context.Context, tx query.DBTX, r query.RenewalRequest, c query.RenewalCredentialRow, expires int64, evidence *Evidence, identityID, approvalID, auditRequest string, now int64) error {
	q := query.New(tx)
	// The request's own candidate counts once (candidate_hash is
	// unique among requests); any more is a credential holding it.
	taken, err := q.TokenHashTaken(ctx, r.CandidateHash)
	if err != nil {
		return err
	}
	if taken > 1 {
		return closeRequest(ctx, tx, r, RenewalRefused, "candidate-used", "authentication.renewal_refused", identityID, &auditRequest, now,
			jsvalue.Object{{Key: "rule", Value: "candidate-used"}})
	}
	newID := ids.New(ids.Credential)
	if err := q.InsertRenewedCredential(ctx, query.InsertRenewedCredentialParams{
		ID: newID, IdentityID: c.IdentityID, Name: c.Name, TokenHash: r.CandidateHash, CreatedAt: now, ExpiresAt: nullTime(expires),
		Client: c.Client, IssuedBy: sql.NullString{String: identityID, Valid: true},
		EvidenceUserVerified: sql.NullBool{Bool: evidence.UserVerified, Valid: true}, EvidencePasskeyID: sql.NullString{String: evidence.PasskeyID, Valid: true},
		RenewalKey: c.RenewalKey, ChainID: c.ChainID, ChainStartedAt: c.ChainStartedAt, RenewedFrom: sql.NullString{String: c.ID, Valid: true},
	}); err != nil {
		return err
	}
	if _, err := audit.Record(ctx, tx, audit.Event{
		Type: "credential.issued", Decision: audit.Info, ActorIdentityID: &identityID, RequestID: &auditRequest, CredentialID: audit.Value(newID),
		Resource: jsvalue.Object{{Key: "identityId", Value: c.IdentityID}},
		Metadata: jsvalue.Object{{Key: "kind", Value: KindCLI}, {Key: "expiresAt", Value: ISO(expires)}, {Key: "renewedFrom", Value: c.ID},
			{Key: "chainId", Value: c.ChainID.String}, {Key: "renewalRequestId", Value: r.ID}},
	}); err != nil {
		return err
	}
	n, err := q.ApproveRenewalRequest(ctx, query.ApproveRenewalRequestParams{
		Now: nullTime(now), NewCredentialID: sql.NullString{String: newID, Valid: true},
		PasskeyID: sql.NullString{String: evidence.PasskeyID, Valid: true}, UserVerified: sql.NullInt64{Int64: 1, Valid: true}, ID: r.ID,
	})
	if err != nil || n == 0 {
		return errors.Join(err, ensure(n > 0, "renewal: request %s left pending", r.ID))
	}
	noteClosed(ctx, r.ID)
	if _, err := q.LowerCredentialExpiry(ctx, query.LowerCredentialExpiryParams{ExpiresAt: nullTime(expires), ID: c.ID}); err == nil {
		if err := renewalEvent(ctx, tx, "credential.expiry_capped", identityID, c.ID, c.ChainID.String, r.ID, &auditRequest,
			jsvalue.Object{{Key: "previousExpiresAt", Value: ISO(c.ExpiresAt.Int64)}, {Key: "expiresAt", Value: ISO(expires)}}); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	md := jsvalue.Object{{Key: "newCredentialId", Value: newID}, {Key: "expiresAt", Value: ISO(expires)},
		{Key: "passkeyId", Value: evidence.PasskeyID}, {Key: "userVerified", Value: evidence.UserVerified}}
	if approvalID != "" {
		md = append(md, jsvalue.Member{Key: "approvalId", Value: approvalID})
	}
	return renewalEvent(ctx, tx, "authentication.renewal_approved", identityID, c.ID, c.ChainID.String, r.ID, &auditRequest, md)
}

// ApproveRenewal is POST /v1/me/renewals/{renewal}/approve. In one write
// job, in Decision 3's order: a request no longer pending is shown in its
// state; a source revoked, a chain disabled, a source past its grace
// window, a blocked installation or a disabled identity closes it; a quote
// capped below 10 minutes closes it as capped; then the challenge must be
// the one issued for this request, candidate, person and session, its
// quote still approvable (otherwise the page reloads with a fresh one),
// and the assertion a trusted passkey's with user verification. When all
// pass, the new credential is made with token_hash = candidate_hash and
// the bound quote as its expiry, the request approved and the source's
// expiry lowered to the new one when later.
func (s *Service) ApproveRenewal(ctx context.Context, requestID, identityID, sessionID string, response json.RawMessage, auditRequest string) (RenewalPage, error) {
	if s.rp == nil {
		return RenewalPage{}, errNoPublicURL
	}
	var out RenewalPage
	refusal := ""
	var answer error
	err := s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		refusal, answer = "", nil
		q := query.New(tx)
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		r, err := ownRequest(ctx, tx, requestID, identityID)
		if err != nil {
			return err
		}
		page := func() error {
			after, err := q.RenewalRequest(ctx, r.ID)
			if err != nil {
				return err
			}
			out, err = s.renewalPage(ctx, tx, after, now)
			return err
		}
		if r.Status != RenewalPending {
			return page()
		}
		c, err := q.RenewalCredential(ctx, r.SourceCredentialID)
		if err != nil {
			return err
		}
		settings, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		if closed, err := closeUnapprovable(ctx, tx, r, c, settings, identityID, auditRequest, now); err != nil {
			return err
		} else if closed {
			return page()
		}
		bound, err := s.consumeRenewalChallenge(ctx, tx, "approval", r.ID, identityID, sessionID, response)
		if err != nil {
			return err
		}
		var evidence *Evidence
		reason := refusalChallenge
		if bound != nil && bound.CandidateHash.Valid && bound.CandidateHash.String == r.CandidateHash {
			if !approvableQuote(bound.QuotedExpiresAt.Int64, bound.SettingsVersion.Int64, settings, chainRulesOf(c, settings), now) {
				answer = quoteStale(chainRulesOf(c, settings).quote(now), settings.Version)
				return nil
			}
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
				Type: "authentication.failed", Decision: audit.Deny, ActorIdentityID: &identityID, RequestID: &auditRequest,
				Resource: jsvalue.Object{{Key: "renewalRequestId", Value: r.ID}},
				Metadata: jsvalue.Object{{Key: "method", Value: "renewal-approval"}, {Key: "reason", Value: reason}},
			})
		}
		if err := approveRequest(ctx, tx, r, c, bound.QuotedExpiresAt.Int64, evidence, identityID, "", auditRequest, now); err != nil {
			return err
		}
		return page()
	})
	switch {
	case err != nil:
		return RenewalPage{}, err
	case answer != nil:
		return RenewalPage{}, answer
	case refusal != "":
		return RenewalPage{}, passkeyRefusal(refusal)
	}
	return out, nil
}

// DenyRenewal is POST /v1/me/renewals/{renewal}/deny: no passkey; a
// request no longer pending is refused with its state.
func (s *Service) DenyRenewal(ctx context.Context, requestID, identityID, auditRequest string) (RenewalPage, error) {
	var out RenewalPage
	err := s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		r, err := ownRequest(ctx, tx, requestID, identityID)
		if err != nil {
			return err
		}
		if r.Status != RenewalPending {
			return renewalNotPending(r.Status)
		}
		if err := closeRequest(ctx, tx, r, RenewalDenied, "", "authentication.renewal_denied", identityID, &auditRequest, now, nil); err != nil {
			return err
		}
		after, err := query.New(tx).RenewalRequest(ctx, r.ID)
		if err != nil {
			return err
		}
		out, err = s.renewalPage(ctx, tx, after, now)
		return err
	})
	return out, err
}
