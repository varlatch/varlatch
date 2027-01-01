// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"errors"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Ending a chain (ADR-0074 Decision 10) and turning remote renewal off for
// one.

// Reasons a chain credential's credential.revoked event names.
const (
	RevokedChainEnded = "chain_ended"
	RevokedSelfEnded  = "self_ended"
)

// revokeWithReason revokes a credential not revoked yet, recording
// credential.revoked with its kind and reason; false when it already was.
func revokeWithReason(ctx context.Context, tx query.DBTX, now int64, credentialID, actor, reason string, auditRequest *string) (bool, error) {
	row, err := query.New(tx).RevokeCredential(ctx, query.RevokeCredentialParams{Now: nullTime(now), ID: credentialID})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	e := audit.Event{
		Type: "credential.revoked", Decision: audit.Info, CredentialID: audit.Value(credentialID), RequestID: auditRequest,
		Resource: jsvalue.Object{{Key: "identityId", Value: row.IdentityID}},
		Metadata: jsvalue.Object{{Key: "kind", Value: row.Kind}, {Key: "reason", Value: reason}},
	}
	if actor != "" {
		e.ActorIdentityID = &actor
	}
	_, err = audit.Record(ctx, tx, e)
	return true, err
}

// endChain ends a chain in the caller's write job: every credential of it
// without revoked_at is revoked (chain_ended), whatever its expiry or
// supersession, its pending requests close as chain-ended and its
// credentials' pending enrollments are cancelled.
func endChain(ctx context.Context, tx query.DBTX, now int64, chainID, actor string, auditRequest *string) error {
	q := query.New(tx)
	members, err := q.ChainCredentials(ctx, sql.NullString{String: chainID, Valid: true})
	if err != nil {
		return err
	}
	for _, m := range members {
		if !m.RevokedAt.Valid {
			if _, err := revokeWithReason(ctx, tx, now, m.ID, actor, RevokedChainEnded, auditRequest); err != nil {
				return err
			}
		}
		if _, err := q.CancelPendingEnrollmentsOfCredential(ctx, query.CancelPendingEnrollmentsOfCredentialParams{Now: nullTime(now), CredentialID: m.ID}); err != nil {
			return err
		}
	}
	closed, err := q.ClosePendingRequestsOfChain(ctx, query.ClosePendingRequestsOfChainParams{
		Status: RenewalChainEnded, CloseRule: sql.NullString{String: RenewalChainEnded, Valid: true}, Now: nullTime(now), ChainID: chainID,
	})
	if err != nil {
		return err
	}
	for _, r := range closed {
		noteClosed(ctx, r.ID)
		if err := renewalEvent(ctx, tx, "authentication.renewal_cancelled", actor, r.SourceCredentialID, chainID, r.ID, auditRequest,
			jsvalue.Object{{Key: "reason", Value: RenewalChainEnded}}); err != nil {
			return err
		}
	}
	return nil
}

// endChainOf is what revoking a credential from the dashboard or with a
// valid bearer does on top of the revocation: a chain member ends its whole
// chain; a credential without a chain loses its pending enrollments.
func endChainOf(ctx context.Context, tx query.DBTX, now int64, credentialID string, chainID sql.NullString, actor string, auditRequest *string) error {
	if chainID.Valid {
		return endChain(ctx, tx, now, chainID.String, actor, auditRequest)
	}
	_, err := query.New(tx).CancelPendingEnrollmentsOfCredential(ctx, query.CancelPendingEnrollmentsOfCredentialParams{Now: nullTime(now), CredentialID: credentialID})
	return err
}

// Answers of the end route (Decision 10).
const (
	ChainEndUnknown = "unknown"
	ChainEndNotTip  = "not-tip"
	ChainEndEnded   = "ended"
)

// EndRenewalChains is POST /v1/auth/renewal-chains/end: the bearers the
// machine presents, in any state, no proof. In one write job each matched
// credential is revoked if it is not yet and its own pending enrollments
// cancelled; the chain's tip (its newest credential, or a credential
// without a chain) ends its whole chain; an older member revokes only
// itself (self_ended). The answer is unknown when no bearer matched,
// not-tip when a matched chain still has an unrevoked credential or a
// pending enrollment, ended otherwise. machineName is the name of the machine
// whose chain this call ended while it was still allowed to ask, so that a
// new sign-in there can offer to keep that on under the same name; "" when
// its person had turned that off or ended it already.
func (s *Service) EndRenewalChains(ctx context.Context, tokens []string, auditRequest string) (answer, machineName string, err error) {
	hashes := make([]string, 0, len(tokens))
	seen := map[string]bool{}
	for _, t := range tokens {
		if t == "" {
			continue
		}
		h := HashToken(t)
		if !seen[h] {
			seen[h] = true
			hashes = append(hashes, h)
		}
	}
	err = s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		answer, machineName = ChainEndUnknown, ""
		q := query.New(tx)
		now := s.micros()
		if err := expireRequests(ctx, tx, now); err != nil {
			return err
		}
		type matched struct {
			id, identity string
			chain        sql.NullString
		}
		var found []matched
		for _, h := range hashes {
			row, err := q.CredentialByTokenHash(ctx, h)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			found = append(found, matched{id: row.ID, identity: row.IdentityID, chain: row.ChainID})
		}
		if len(found) == 0 {
			return nil
		}
		chains := map[string]bool{}
		for _, m := range found {
			if !m.chain.Valid {
				if _, err := revokeWithReason(ctx, tx, now, m.id, m.identity, RevokedChainEnded, &auditRequest); err != nil {
					return err
				}
				if err := endChainOf(ctx, tx, now, m.id, m.chain, m.identity, &auditRequest); err != nil {
					return err
				}
				continue
			}
			members, err := q.ChainCredentials(ctx, m.chain)
			if err != nil {
				return err
			}
			tip := chainTip(members)
			chains[m.chain.String] = true
			if m.id == tip {
				name, err := keptMachineName(ctx, tx, m.id)
				if err != nil {
					return err
				}
				if name != "" {
					machineName = name
				}
				if err := endChain(ctx, tx, now, m.chain.String, m.identity, &auditRequest); err != nil {
					return err
				}
				continue
			}
			if _, err := revokeWithReason(ctx, tx, now, m.id, m.identity, RevokedSelfEnded, &auditRequest); err != nil {
				return err
			}
			if _, err := q.CancelPendingEnrollmentsOfCredential(ctx, query.CancelPendingEnrollmentsOfCredentialParams{Now: nullTime(now), CredentialID: m.id}); err != nil {
				return err
			}
		}
		answer = ChainEndEnded
		for chain := range chains {
			members, err := q.ChainCredentials(ctx, sql.NullString{String: chain, Valid: true})
			if err != nil {
				return err
			}
			for _, m := range members {
				pending, err := q.PendingEnrollmentsOfCredential(ctx, query.PendingEnrollmentsOfCredentialParams{CredentialID: m.ID, Now: now})
				if err != nil {
					return err
				}
				if !m.RevokedAt.Valid || pending > 0 {
					answer = ChainEndNotTip
				}
			}
		}
		return nil
	})
	return answer, machineName, err
}

// keptMachineName is the name of the machine whose chain's tip is
// credentialID, "" when it may not ask: signed out, turned off or blocked.
func keptMachineName(ctx context.Context, tx query.DBTX, credentialID string) (string, error) {
	c, err := query.New(tx).RenewalCredential(ctx, credentialID)
	if err != nil {
		return "", err
	}
	settings, err := renewalSettings(ctx, tx)
	if err != nil {
		return "", err
	}
	if c.RevokedAt.Valid || c.RenewalDisabledAt.Valid || c.Disabled || settings.blocked() {
		return "", nil
	}
	return suggestedMachineName(c.MachineName, c.Name, c.Client), nil
}

// DisableRemoteRenewal is POST
// /v1/me/credentials/{credential}/remote-renewal/disable: the owner turns
// remote renewal off for the credential's whole chain; its pending
// requests close as cancelled (rule disabled). The credentials stay valid.
func (s *Service) DisableRemoteRenewal(ctx context.Context, p *Principal, credentialID, auditRequest string) error {
	return s.writeClosing(ctx, func(ctx context.Context, tx *storage.Tx) error {
		q := query.New(tx)
		row, err := q.CredentialOfIdentity(ctx, query.CredentialOfIdentityParams{ID: credentialID, IdentityID: p.Identity.ID})
		if errors.Is(err, sql.ErrNoRows) {
			return domainerr.New("RESOURCE_NOT_FOUND", "Credential not found")
		} else if err != nil {
			return err
		}
		if !row.ChainID.Valid {
			return &domainerr.Error{Code: "STATE_CHANGED", Message: "This session is not enrolled for remote renewal",
				Details: jsvalue.Object{{Key: "reason", Value: RuleNotEnrolled}}}
		}
		now := s.micros()
		if _, err := q.DisableChain(ctx, query.DisableChainParams{Now: nullTime(now), ChainID: row.ChainID}); err != nil {
			return err
		}
		closed, err := q.ClosePendingRequestsOfChain(ctx, query.ClosePendingRequestsOfChainParams{
			Status: RenewalCancelled, CloseRule: sql.NullString{String: RuleDisabled, Valid: true}, Now: nullTime(now), ChainID: row.ChainID.String,
		})
		if err != nil {
			return err
		}
		for _, r := range closed {
			noteClosed(ctx, r.ID)
			if err := renewalEvent(ctx, tx, "authentication.renewal_cancelled", p.Identity.ID, r.SourceCredentialID, row.ChainID.String, r.ID, &auditRequest,
				jsvalue.Object{{Key: "reason", Value: RuleDisabled}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// activateRenewed is a renewed credential's first use, in the caller's
// write job (ADR-0074 Decision 5): it re-reads the credential and its
// identity, refuses one revoked, expired or disabled since the read, sets
// activated_at on it and superseded_at on its source, even a source
// revoked by itself (a row update, no credential.revoked). A concurrent
// first use that got there first leaves nothing to do. It returns the
// refusal reason, or "".
func activateRenewed(ctx context.Context, tx query.DBTX, credentialID string, now int64) (string, error) {
	q := query.New(tx)
	c, err := q.RenewalCredential(ctx, credentialID)
	if err != nil {
		return "", err
	}
	switch {
	case c.RevokedAt.Valid:
		return ReasonRevoked, nil
	case c.ExpiresAt.Valid && c.ExpiresAt.Int64 <= now:
		return ReasonExpired, nil
	case c.Disabled:
		return ReasonIdentityDisabled, nil
	case c.ActivatedAt.Valid:
		return "", nil
	}
	n, err := q.ActivateCredential(ctx, query.ActivateCredentialParams{Now: nullTime(now), ID: c.ID})
	if err != nil || n == 0 {
		return "", err
	}
	if err := renewalEvent(ctx, tx, "credential.activated", c.IdentityID, c.ID, c.ChainID.String, "", nil,
		jsvalue.Object{{Key: "renewedFrom", Value: c.RenewedFrom.String}}); err != nil {
		return "", err
	}
	if n, err := q.SupersedeCredential(ctx, query.SupersedeCredentialParams{Now: nullTime(now), ID: c.RenewedFrom.String}); err != nil {
		return "", err
	} else if n > 0 {
		return "", renewalEvent(ctx, tx, "credential.superseded", c.IdentityID, c.RenewedFrom.String, c.ChainID.String, "", nil,
			jsvalue.Object{{Key: "supersededBy", Value: c.ID}})
	}
	return "", nil
}

// chainTip is a chain's newest credential by lineage: the one no other
// member was renewed from (a credential is renewed at most once, so the
// chain is a line). Creation times can tie, so they do not decide.
func chainTip(members []query.ChainCredentialsRow) string {
	renewed := map[string]bool{}
	for _, m := range members {
		if m.RenewedFrom.Valid {
			renewed[m.RenewedFrom.String] = true
		}
	}
	tip := ""
	for _, m := range members {
		if !renewed[m.ID] {
			tip = m.ID
		}
	}
	return tip
}
