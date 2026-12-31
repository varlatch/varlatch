// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Approving several requests with one passkey check (ADR-0082 Decision 4).
// The one-use challenge is bound to the exact set; each request then takes
// ADR-0074 Decision 3's checks on its own, so one that can no longer be
// approved never takes another down with it.

// MaxRenewalsAtOnce is how many requests one passkey check may approve.
const MaxRenewalsAtOnce = 20

// severalTarget is the challenge target of approving a set. No request has
// this id, so an assertion for one request never approves a set, nor the
// other way round.
const severalTarget = "several"

// ChosenRenewal is a request with the quote its row showed.
type ChosenRenewal struct {
	ID              string
	QuotedExpiresAt int64
	SettingsVersion int64
}

// RenewalResult is what one passkey check did to one request.
type RenewalResult struct {
	ID string
	// QuoteStale: not approved and still pending, because the time shown is
	// out of date; Page has the new one.
	QuoteStale bool
	Page       RenewalPage
}

type chosenRequest struct {
	ChosenRenewal
	row query.RenewalRequest
}

// ownChosen reads the chosen requests, all identityID's own, in the order
// of their ids.
func ownChosen(ctx context.Context, db query.DBTX, chosen []ChosenRenewal, identityID string) ([]chosenRequest, error) {
	if len(chosen) == 0 || len(chosen) > MaxRenewalsAtOnce {
		return nil, domainerr.New("VALIDATION_FAILED", fmt.Sprintf("requests: choose 1 to %d renewal requests", MaxRenewalsAtOnce))
	}
	out := make([]chosenRequest, 0, len(chosen))
	for _, c := range chosen {
		if slices.ContainsFunc(out, func(o chosenRequest) bool { return o.ID == c.ID }) {
			return nil, domainerr.New("VALIDATION_FAILED", "requests: a renewal request is named twice")
		}
		r, err := ownRequest(ctx, db, c.ID, identityID)
		if err != nil {
			return nil, err
		}
		out = append(out, chosenRequest{ChosenRenewal: c, row: r})
	}
	slices.SortFunc(out, func(a, b chosenRequest) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// setHash names a set exactly: each request's id, its candidate hash, the
// expiry shown for it and the settings version that came from.
func setHash(set []chosenRequest) string {
	h := sha256.New()
	for _, c := range set {
		fmt.Fprintf(h, "%s\n%s\n%d\n%d\n", c.ID, c.row.CandidateHash, c.QuotedExpiresAt, c.SettingsVersion)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SeveralRenewalsChallenge is POST /v1/me/renewal-approvals/options: a
// challenge over the person's trusted passkeys, user verification required,
// bound to the chosen requests and answering which those are. One no longer
// pending, or whose time is out of date, is left out before the prompt;
// STATE_CHANGED when none is left. One that Decision 3 now refuses stays
// in: its card doesn't show that, and the approval closes it and says why.
func (s *Service) SeveralRenewalsChallenge(ctx context.Context, chosen []ChosenRenewal, identityID, sessionID string) (RequestOptions, []string, error) {
	if s.rp == nil {
		return RequestOptions{}, nil, errNoPublicURL
	}
	var out RequestOptions
	var bound []string
	var answer error
	err := s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		bound, answer = nil, nil
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		all, err := ownChosen(ctx, tx, chosen, identityID)
		if err != nil {
			return err
		}
		settings, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		var set []chosenRequest
		for _, c := range all {
			if c.row.Status != RenewalPending {
				continue
			}
			source, err := query.New(tx).RenewalCredential(ctx, c.row.SourceCredentialID)
			if err != nil {
				return err
			}
			if status, _, _ := approvalClose(source, settings, now); status == "" &&
				!approvableQuote(c.QuotedExpiresAt, c.SettingsVersion, settings, chainRulesOf(source, settings), now) {
				continue
			}
			set = append(set, c)
			bound = append(bound, c.ID)
		}
		if len(set) == 0 {
			answer = &domainerr.Error{Code: "STATE_CHANGED", Message: "None of these requests can be approved as shown any more",
				Details: jsvalue.Object{{Key: "reason", Value: "none-approvable"}}}
			return nil
		}
		// The schema wants a quote and a version on every approval
		// challenge; the hash is what binds them, per request.
		out, err = s.renewalChallenge(ctx, tx, "approval", severalTarget, identityID, sessionID, &query.InsertRenewalChallengeParams{
			CandidateHash: sql.NullString{String: setHash(set), Valid: true}, QuotedExpiresAt: nullTime(set[0].QuotedExpiresAt),
			SettingsVersion: nullTime(set[0].SettingsVersion),
		})
		return err
	})
	if err == nil {
		err = answer
	}
	return out, bound, err
}

// ApproveSeveralRenewals is POST /v1/me/renewal-approvals. In one write job:
// the challenge must be the one issued for exactly this set, person and
// session, and the assertion a trusted passkey's with user verification,
// or nothing changes; then each request by itself is approved, closed or
// left pending with a new time, and answered.
func (s *Service) ApproveSeveralRenewals(ctx context.Context, chosen []ChosenRenewal, identityID, sessionID string, response json.RawMessage, auditRequest string) ([]RenewalResult, error) {
	if s.rp == nil {
		return nil, errNoPublicURL
	}
	var out []RenewalResult
	refusal := ""
	err := s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		out, refusal = nil, ""
		q := query.New(tx)
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		set, err := ownChosen(ctx, tx, chosen, identityID)
		if err != nil {
			return err
		}
		bound, err := s.consumeRenewalChallenge(ctx, tx, "approval", severalTarget, identityID, sessionID, response)
		if err != nil {
			return err
		}
		var evidence *Evidence
		reason := refusalChallenge
		if bound != nil && bound.CandidateHash.Valid && bound.CandidateHash.String == setHash(set) {
			trusted, err := trustedPasskeyIDs(ctx, tx, identityID)
			if err != nil {
				return err
			}
			if evidence, reason, err = s.verifyAssertion(ctx, tx, identityID, response, AssertionChallenge(response), true, trusted); err != nil {
				return err
			}
		}
		if evidence == nil {
			refusal = reason
			named := make([]any, len(set))
			for i, c := range set {
				named[i] = c.ID
			}
			return record(ctx, tx, audit.Event{
				Type: "authentication.failed", Decision: audit.Deny, ActorIdentityID: &identityID, RequestID: &auditRequest,
				Resource: jsvalue.Object{{Key: "renewalRequestIds", Value: named}},
				Metadata: jsvalue.Object{{Key: "method", Value: "renewal-approval"}, {Key: "reason", Value: reason}},
			})
		}
		settings, err := renewalSettings(ctx, tx)
		if err != nil {
			return err
		}
		for _, c := range set {
			stale := false
			if c.row.Status == RenewalPending {
				source, err := q.RenewalCredential(ctx, c.row.SourceCredentialID)
				if err != nil {
					return err
				}
				closed, err := closeUnapprovable(ctx, tx, c.row, source, settings, identityID, auditRequest, now)
				if err != nil {
					return err
				}
				if !closed {
					if stale = !approvableQuote(c.QuotedExpiresAt, c.SettingsVersion, settings, chainRulesOf(source, settings), now); !stale {
						if err := approveRequest(ctx, tx, c.row, source, c.QuotedExpiresAt, evidence, identityID, bound.ID, auditRequest, now); err != nil {
							return err
						}
					}
				}
			}
			after, err := q.RenewalRequest(ctx, c.ID)
			if err != nil {
				return err
			}
			page, err := s.renewalPage(ctx, tx, after, now)
			if err != nil {
				return err
			}
			out = append(out, RenewalResult{ID: c.ID, QuoteStale: stale, Page: page})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if refusal != "" {
		return nil, passkeyRefusal(refusal)
	}
	return out, nil
}
