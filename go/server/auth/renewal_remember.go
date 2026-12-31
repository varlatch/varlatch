// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Remembered machines (ADR-0082 Decision 2): a chain its person remembered
// may ask long after its session ended. Remembering takes a trusted passkey
// and changes only that chain's limits (RenewalSettings.rules); every session
// still needs its person's approval.

// Why a chain cannot be remembered now, next to renewable's rules.
const (
	// RuleRememberBlocked: the installation does not allow it.
	RuleRememberBlocked = "remember-blocked"
	// RuleOneKey: the chain has no ML-DSA-65 key; signing in and enrolling
	// again gives it one.
	RuleOneKey = "one-key"
)

var rememberMessages = map[string]string{
	RuleRememberBlocked: "Remembering machines is not allowed on this installation",
	RuleOneKey:          "This machine was enrolled with an older key: sign in there and turn remote renewal on again first",
}

func rememberRefusal(rule string) error {
	msg, ok := rememberMessages[rule]
	if !ok {
		msg = ruleMessages[rule]
	}
	return &domainerr.Error{Code: "PERMISSION_DENIED", Message: msg,
		Details: jsvalue.Object{{Key: "reason", Value: "remember-refused"}, {Key: "rule", Value: rule}}}
}

// rememberRule is why c cannot be remembered at now, "" when it can: only a
// chain that can still ask by ADR-0074's own limits, with both keys.
// Remembering never brings back one that is over.
func rememberRule(c chain, settings RenewalSettings, now int64) string {
	if settings.Remembered != RemoteRenewalAllowed {
		return RuleRememberBlocked
	}
	tip := c.credential()
	tip.RememberedAt = sql.NullInt64{}
	if r := renewable(tip, settings, now); r != nil {
		return r.Rule
	}
	if !c.tip.PublicKeyMldsa65.Valid {
		return RuleOneKey
	}
	return ""
}

// rememberTarget is the challenge target of remembering what id names (a
// chain, or an enrollment being confirmed with that choice), so that an
// assertion for anything else never remembers a machine.
func rememberTarget(id string) string { return id + "#remember" }

// ownChain is identityID's chain; RESOURCE_NOT_FOUND for another person's,
// one that ended, or none.
func ownChain(ctx context.Context, db query.DBTX, identityID, chainID string) (chain, error) {
	chains, _, err := chainsOf(ctx, db, identityID)
	if err != nil {
		return chain{}, err
	}
	for _, c := range chains {
		if c.tip.ChainID.String == chainID {
			return c, nil
		}
	}
	return chain{}, domainerr.New("RESOURCE_NOT_FOUND", "Machine not found")
}

// rememberable reads identityID's chain and refuses one that cannot be
// remembered now.
func rememberable(ctx context.Context, db query.DBTX, identityID, chainID string, now int64) (chain, error) {
	c, err := ownChain(ctx, db, identityID, chainID)
	if err != nil {
		return chain{}, err
	}
	settings, err := renewalSettings(ctx, db)
	if err != nil {
		return chain{}, err
	}
	if rule := rememberRule(c, settings, now); rule != "" {
		return chain{}, rememberRefusal(rule)
	}
	return c, nil
}

// rememberChain marks a chain and records the passkey that allowed it.
func rememberChain(ctx context.Context, tx query.DBTX, now int64, identityID, credentialID, chainID string, evidence *Evidence, auditRequest string) error {
	n, err := query.New(tx).RememberChain(ctx, query.RememberChainParams{
		Now: nullTime(now), ChainID: sql.NullString{String: chainID, Valid: true}, IdentityID: identityID,
	})
	if err != nil || n == 0 {
		return err
	}
	return renewalEvent(ctx, tx, "authentication.renewal_machine_remembered", identityID, credentialID, chainID, "", &auditRequest,
		jsvalue.Object{{Key: "passkeyId", Value: evidence.PasskeyID}, {Key: "userVerified", Value: evidence.UserVerified}})
}

// RememberChallenge is POST /v1/me/machines/{machine}/remember/options: a
// challenge bound to remembering this chain, the person and the dashboard
// session, over the person's trusted passkeys, user verification required.
func (s *Service) RememberChallenge(ctx context.Context, chainID, identityID, sessionID string) (RequestOptions, error) {
	if s.rp == nil {
		return RequestOptions{}, errNoPublicURL
	}
	var out RequestOptions
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		if _, err := rememberable(ctx, tx, identityID, chainID, s.micros()); err != nil {
			return err
		}
		var err error
		out, err = s.renewalChallenge(ctx, tx, "enrollment", rememberTarget(chainID), identityID, sessionID, nil)
		return err
	})
	return out, err
}

// RememberMachine is POST /v1/me/machines/{machine}/remember: in one write
// job the chain is checked again, the challenge spent and the assertion
// verified. A refused one stays spent and is audited.
func (s *Service) RememberMachine(ctx context.Context, chainID, identityID, sessionID string, response json.RawMessage, auditRequest string) error {
	if s.rp == nil {
		return errNoPublicURL
	}
	refusal := ""
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		refusal = ""
		now := s.micros()
		c, err := rememberable(ctx, tx, identityID, chainID, now)
		if err != nil {
			return err
		}
		bound, err := s.consumeRenewalChallenge(ctx, tx, "enrollment", rememberTarget(chainID), identityID, sessionID, response)
		if err != nil {
			return err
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
				Type: "authentication.failed", Decision: audit.Deny, ActorIdentityID: &identityID, RequestID: &auditRequest,
				Resource: jsvalue.Object{{Key: "chainId", Value: chainID}},
				Metadata: jsvalue.Object{{Key: "method", Value: "renewal-remember"}, {Key: "reason", Value: reason}},
			})
		}
		return rememberChain(ctx, tx, now, identityID, c.tip.ID, chainID, evidence, auditRequest)
	})
	if err == nil && refusal != "" {
		return passkeyRefusal(refusal)
	}
	return err
}

// ForgetMachine is DELETE /v1/me/machines/{machine}/remember: the chain is
// back under ADR-0074's limits from the next request or approval on. No
// passkey: it only takes away. Sessions already issued stay valid.
func (s *Service) ForgetMachine(ctx context.Context, chainID, identityID, auditRequest string) error {
	return s.store.Write(ctx, func(tx *storage.Tx) error {
		c, err := ownChain(ctx, tx, identityID, chainID)
		if err != nil {
			return err
		}
		n, err := query.New(tx).ForgetChain(ctx, query.ForgetChainParams{ChainID: sql.NullString{String: chainID, Valid: true}, IdentityID: identityID})
		if err != nil || n == 0 {
			return err
		}
		return renewalEvent(ctx, tx, "authentication.renewal_machine_forgotten", identityID, c.tip.ID, chainID, "", &auditRequest, nil)
	})
}
