// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// Setting or changing a person's notification URL, where their machines'
// remote renewal requests are announced, takes one of their trusted
// passkeys with user verification, in a one-use challenge bound to the
// person, their dashboard session and the new URL: whoever controls the URL
// learns when the person's machines ask for more time. The challenge holds
// a keyed hash of the URL (an HMAC under the Root KEK, as approvals bind a
// request's body), never the URL. Clearing it needs no passkey. Storage is
// the caller's (go/server/notifyurl), inside the same write job.

// Notification URL challenge limits: as a passkey confirmation's.
const (
	notificationURLChallengeLifetime = 300 * time.Second
	notificationURLStartsPerWindow   = 10
	notificationURLWindow            = 600 * time.Second
)

// refusalURLMismatch is a challenge issued for another URL.
const refusalURLMismatch = "url-mismatch"

// alertChange is one way a person is told about their machines' requests,
// whose change takes the ceremony below: a notification URL, or a browser
// that gets phone notifications (ADR-0082 Decision 5). The challenge binds
// its value under its own domain, so one never confirms the other.
type alertChange struct {
	domain, method   string
	mismatch, really string // the refusal for another value, and its words
}

var (
	notificationURLChange = alertChange{"varlatch:notification-url:v1", "notification-url", refusalURLMismatch,
		"This confirmation was started for another URL; start it again"}
	pushSubscriptionChange = alertChange{"varlatch:push-subscription:v1", "push-subscription", "subscription-mismatch",
		"This confirmation was started for another browser; start it again"}
)

// hash is the keyed hash a challenge binds the new value with.
func (c alertChange) hash(key []byte, identityID, url string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(c.domain + "\x00"))
	m.Write([]byte(identityID))
	m.Write([]byte{0})
	m.Write([]byte(url))
	return "hmac-v1:" + hex.EncodeToString(m.Sum(nil))
}

// trustedIDs are the ids of the trusted passkeys in list, never nil.
func trustedIDs(list []OwnPasskey) []string {
	out := []string{}
	for _, p := range list {
		if p.Trust == "trusted" {
			out = append(out, p.ID)
		}
	}
	return out
}

var errNoTrustedPasskey = &domainerr.Error{Code: "PERMISSION_DENIED",
	Message: "You have no trusted passkey to confirm this with. Whoever runs this Varlatch server can send you a link that enrolls a trusted one (varlatch admin reenroll)",
	Details: jsvalue.Object{{Key: "reason", Value: "no-trusted-passkey"}}}

// StartNotificationURLChange is POST /v1/me/notification-url/options: a
// challenge for setting the person's notification URL to url (already
// validated by the caller), listing only their trusted passkeys, user
// verification required, bound to the person, their dashboard session and
// url; an earlier unused challenge of the same person and session is
// superseded. At most 10 per person per 10 minutes.
func (s *Service) StartNotificationURLChange(ctx context.Context, identityID, sessionID, url string) (RequestOptions, error) {
	return s.startAlertChange(ctx, notificationURLChange, identityID, sessionID, url)
}

// StartPushSubscription is the same for a browser that is to get the
// person's phone notifications: value is its subscription. Both kinds count
// together towards the limit.
func (s *Service) StartPushSubscription(ctx context.Context, identityID, sessionID, value string) (RequestOptions, error) {
	return s.startAlertChange(ctx, pushSubscriptionChange, identityID, sessionID, value)
}

func (s *Service) startAlertChange(ctx context.Context, change alertChange, identityID, sessionID, url string) (RequestOptions, error) {
	release, gateErr := s.personGate(ctx, identityID, true)
	if gateErr != nil {
		return RequestOptions{}, gateErr
	}
	defer release()
	if s.rp == nil {
		return RequestOptions{}, errNoPublicURL
	}
	var out RequestOptions
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		now := s.micros()
		since := now - notificationURLWindow.Microseconds()
		// Challenges older than the window count for nothing any more.
		if err := q.PruneNotificationURLChallenges(ctx, query.PruneNotificationURLChallengesParams{IdentityID: identityID, Before: since}); err != nil {
			return err
		}
		window, err := q.NotificationURLChallengeWindow(ctx, query.NotificationURLChallengeWindowParams{IdentityID: identityID, Since: since})
		if err != nil {
			return err
		}
		if window.Issued >= notificationURLStartsPerWindow {
			retryAt := ISO(window.Oldest + notificationURLWindow.Microseconds())
			return &domainerr.Error{Code: "RATE_LIMITED", Message: "Too many notification changes started; try again after " + retryAt,
				Details: jsvalue.Object{{Key: "retryAt", Value: retryAt}}}
		}
		list, err := ownPasskeys(ctx, tx, identityID)
		if err != nil {
			return err
		}
		options, err := s.assertionOptions(ctx, tx, identityID, "required", trustedIDs(list))
		if err != nil {
			return err
		}
		if options == nil {
			return errNoTrustedPasskey
		}
		if err := q.SupersedeNotificationURLChallenges(ctx, query.SupersedeNotificationURLChallengesParams{
			Now: sql.NullInt64{Int64: now, Valid: true}, IdentityID: identityID, AuthSessionID: sessionID,
		}); err != nil {
			return err
		}
		if err := q.InsertNotificationURLChallenge(ctx, query.InsertNotificationURLChallengeParams{
			ID: ids.New(ids.NotificationURLChallenge), IdentityID: identityID, AuthSessionID: sessionID,
			UrlHash: change.hash(s.rootKeys.HMACWriteKey(), identityID, url), Challenge: options.Challenge,
			CreatedAt: now, ExpiresAt: now + notificationURLChallengeLifetime.Microseconds(),
		}); err != nil {
			return err
		}
		out = *options
		return nil
	})
	return out, err
}

// NotificationURLEvidence is what a verified change gives the caller's
// write: the trusted passkey that asserted, and that it verified the user.
type NotificationURLEvidence = Evidence

// ConfirmNotificationURLChange is the ceremony of PUT
// /v1/me/notification-url: in one write job, consume the challenge (issued
// for this person and session; unused; unexpired), check it was issued for
// url, verify the assertion with one of the person's trusted passkeys, user
// verification required, and then run apply, the caller's write of the URL
// and its audit event, in the same job. A refused challenge or assertion
// stays consumed, is audited as authentication.failed (method
// notification-url) and answers PERMISSION_DENIED with details.reason;
// apply does not run.
func (s *Service) ConfirmNotificationURLChange(ctx context.Context, identityID, sessionID, url string, response json.RawMessage, requestID string,
	apply func(ctx context.Context, tx *storage.Tx, evidence NotificationURLEvidence) error) error {
	return s.confirmAlertChange(ctx, notificationURLChange, identityID, sessionID, url, response, requestID, apply)
}

// ConfirmPushSubscription is the same for the subscription
// StartPushSubscription began (method push-subscription).
func (s *Service) ConfirmPushSubscription(ctx context.Context, identityID, sessionID, value string, response json.RawMessage, requestID string,
	apply func(ctx context.Context, tx *storage.Tx, evidence Evidence) error) error {
	return s.confirmAlertChange(ctx, pushSubscriptionChange, identityID, sessionID, value, response, requestID, apply)
}

func (s *Service) confirmAlertChange(ctx context.Context, change alertChange, identityID, sessionID, url string, response json.RawMessage, requestID string,
	apply func(ctx context.Context, tx *storage.Tx, evidence Evidence) error) error {
	release, gateErr := s.personGate(ctx, identityID, true)
	if gateErr != nil {
		return gateErr
	}
	defer release()
	if s.rp == nil {
		return errNoPublicURL
	}
	challenge := AssertionChallenge(response)
	verifyKeys := s.rootKeys.HMACVerifyKeys()
	var refusal string
	err := s.store.Write(ctx, func(tx *storage.Tx) error {
		refusal = ""
		q := query.New(tx)
		now := s.micros()
		reason := refusalChallenge
		consumed := false
		if challenge != "" {
			row, err := q.BoundNotificationURLChallenge(ctx, query.BoundNotificationURLChallengeParams{
				Challenge: challenge, IdentityID: identityID, AuthSessionID: sessionID,
			})
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil {
				n, err := q.ConsumeNotificationURLChallenge(ctx, query.ConsumeNotificationURLChallengeParams{Now: sql.NullInt64{Int64: now, Valid: true}, ID: row.ID})
				if err != nil {
					return err
				}
				if n > 0 {
					reason = change.mismatch
					for _, k := range verifyKeys {
						if hmac.Equal([]byte(row.UrlHash), []byte(change.hash(k, identityID, url))) {
							consumed = true
							break
						}
					}
				}
			}
		}
		var evidence *Evidence
		if consumed {
			list, err := ownPasskeys(ctx, tx, identityID)
			if err != nil {
				return err
			}
			evidence, reason, err = s.verifyAssertion(ctx, tx, identityID, response, challenge, true, trustedIDs(list))
			if err != nil {
				return err
			}
		}
		if evidence == nil {
			refusal = reason
			return record(ctx, tx, audit.Event{
				Type: "authentication.failed", Decision: audit.Deny, ActorIdentityID: &identityID, RequestID: &requestID,
				Resource: jsvalue.Object{{Key: "identityId", Value: identityID}},
				Metadata: jsvalue.Object{{Key: "method", Value: change.method}, {Key: "reason", Value: reason}},
			})
		}
		return apply(ctx, tx, *evidence)
	})
	if err != nil {
		return err
	}
	if refusal != "" {
		msg := "The change could not be verified with one of your trusted passkeys"
		switch refusal {
		case refusalChallenge:
			msg = "This confirmation was not started in this session, or it was used or expired; start it again"
		case change.mismatch:
			msg = change.really
		case refusalUserVerification:
			msg = "The passkey did not verify you with a PIN, fingerprint or face; confirm with a passkey that does"
		}
		return &domainerr.Error{Code: "PERMISSION_DENIED", Message: msg, Details: jsvalue.Object{{Key: "reason", Value: refusal}}}
	}
	return nil
}

// PersonGate takes identityID's person gate, exclusive, for a write of
// the caller's own (clearing a notification URL); release it once the job
// has its answer.
func (s *Service) PersonGate(ctx context.Context, identityID string) (func(), error) {
	return s.personGate(ctx, identityID, true)
}
