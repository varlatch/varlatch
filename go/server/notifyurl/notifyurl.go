// SPDX-License-Identifier: AGPL-3.0-or-later

// Package notifyurl is a person's notification URL: where their machines'
// remote renewal requests are announced, as a plain-text POST an ntfy
// topic accepts.
//
//   - Storage: at most one URL per person, sealed under the Root KEK
//     (envelope purpose notification-url, the identity as associated data)
//     at the version it was sealed under, never kept in plaintext: its path
//     can itself be a publishing secret. Root KEK rotation rewraps it
//     (server/kek). Responses, configuration reads, audit events and logs
//     show its host only.
//   - Setting or changing it takes a trusted passkey with user
//     verification, in a one-use challenge bound to the person, their
//     dashboard session and the new URL (auth.StartNotificationURLChange);
//     clearing it needs only the session.
//   - Only public https: the outbound policy given (an empty allow list, so
//     the host operator's exceptions never apply) checks it when it is set,
//     and again at every connection; no redirect is followed and no proxy
//     is used.
//   - Delivery (queue.go): queued after a renewal request commits, at most
//     once per request, with a short timeout and a small concurrency cap,
//     and dropped when the request closes or the URL changes. It never
//     blocks the caller.
package notifyurl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// The audit events of a person's notification URL: set where there was
// none, changed, and cleared. Each names the host only.
const (
	EventSet     = "identity.notification_url_set"
	EventChanged = "identity.notification_url_changed"
	EventCleared = "identity.notification_url_cleared"
)

// Service holds people's notification URLs and delivers to them.
type Service struct {
	Auth     *auth.Service
	RootKeys *envelope.KeyRing
	// Policy is the outbound policy of notification URLs: an empty allow
	// list (outbound.New(nil, ...)).
	Policy *outbound.Policy
	Log    *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Timeout bounds one delivery, connection included (DefaultTimeout).
	Timeout time.Duration
	// Concurrency caps deliveries in flight (DefaultConcurrency).
	Concurrency int
	// QueueSize caps deliveries waiting (DefaultQueueSize); one more is
	// dropped.
	QueueSize int

	mu     sync.Mutex
	q      *queueState
	client *http.Client
	// send, when set (Push), sends an alert instead of deliver.
	send func(ctx context.Context, j *job) outcome
	// delivered, when set (tests), is told each alert's outcome after it
	// is logged.
	delivered func(requestID string, o outcome)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (s *Service) store() *storage.DB { return s.Auth.Store() }

// State is a person's notification URL as configuration screens see it:
// whether one is set, its host, and whether this server can still open it
// (one sealed under a Root KEK it no longer has must be set again).
type State struct {
	Configured bool
	Host       string
	Readable   bool
	UpdatedAt  int64
}

// open opens a stored URL with the Root KEK version it names.
func (s *Service) open(row query.NotificationUrl) (string, bool) {
	plain, ok := openSealed(s.RootKeys, row.RootKekVersion, row.UrlEnvelope, envelope.NotificationURLContext(row.IdentityID))
	if !ok {
		return "", false
	}
	u := string(plain)
	clear(plain)
	return u, true
}

// openSealed opens what sealActive sealed, with the Root KEK version it
// names.
func openSealed(keys *envelope.KeyRing, version int64, sealed string, c envelope.Context) ([]byte, bool) {
	key, ok := keys.Key(version)
	if !ok {
		return nil, false
	}
	var env envelope.Envelope
	if json.Unmarshal([]byte(sealed), &env) != nil {
		return nil, false
	}
	plain, err := envelope.Open(key, env, c)
	return plain, err == nil
}

func (s *Service) stateOf(row query.NotificationUrl) State {
	st := State{Configured: true, UpdatedAt: row.UpdatedAt}
	if u, ok := s.open(row); ok {
		st.Readable, st.Host = true, HostOf(u)
	}
	return st
}

// Get is a person's notification URL, host only.
func (s *Service) Get(ctx context.Context, identityID string) (State, error) {
	row, err := query.New(s.store().Reader()).NotificationURLOf(ctx, identityID)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	return s.stateOf(row), nil
}

// StartChange checks url (public https) and starts the passkey ceremony of
// setting the person's notification URL to it.
func (s *Service) StartChange(ctx context.Context, identityID, sessionID, url string) (auth.RequestOptions, error) {
	c, err := Validate(ctx, s.Policy, url)
	if err != nil {
		return auth.RequestOptions{}, err
	}
	return s.Auth.StartNotificationURLChange(ctx, identityID, sessionID, c.URL)
}

// seal seals url for identityID (sealActive).
func (s *Service) seal(ctx context.Context, tx *storage.Tx, identityID, url string) (string, int64, error) {
	return sealActive(ctx, tx, s.RootKeys, []byte(url), envelope.NotificationURLContext(identityID))
}

// sealActive seals plain under the installation's active Root KEK, read in
// the job: what Root KEK rotation's switch rewraps.
func sealActive(ctx context.Context, tx *storage.Tx, keys *envelope.KeyRing, plain []byte, c envelope.Context) (string, int64, error) {
	inst, err := query.New(tx).GetInstallation(ctx)
	if err != nil {
		return "", 0, err
	}
	key, ok := keys.Key(inst.RootKekVersion)
	if !ok {
		return "", 0, envelope.ErrVersionNotLoaded(inst.RootKekVersion)
	}
	env, err := envelope.Seal(key, plain, c)
	if err != nil {
		return "", 0, err
	}
	raw, err := json.Marshal(env)
	return string(raw), inst.RootKekVersion, err
}

// Change sets or changes the person's notification URL to url: checked
// again (public https), then the passkey ceremony StartChange began, the
// sealed URL and its audit event in one write job. Queued deliveries to the
// URL it replaces are dropped.
func (s *Service) Change(ctx context.Context, identityID, sessionID, url string, assertion json.RawMessage, requestID string) (State, error) {
	c, err := Validate(ctx, s.Policy, url)
	if err != nil {
		return State{}, err
	}
	var out State
	err = s.Auth.ConfirmNotificationURLChange(ctx, identityID, sessionID, c.URL, assertion, requestID,
		func(ctx context.Context, tx *storage.Tx, ev auth.NotificationURLEvidence) error {
			q := query.New(tx)
			event, previous := EventSet, ""
			before, err := q.NotificationURLOf(ctx, identityID)
			switch {
			case err == nil:
				event = EventChanged
				if u, ok := s.open(before); ok {
					previous = HostOf(u)
				}
			case !errors.Is(err, sql.ErrNoRows):
				return err
			}
			sealed, version, err := s.seal(ctx, tx, identityID, c.URL)
			if err != nil {
				return err
			}
			now := s.now().UnixMicro()
			if err := q.UpsertNotificationURL(ctx, query.UpsertNotificationURLParams{
				IdentityID: identityID, UrlEnvelope: sealed, RootKekVersion: version, Now: now,
			}); err != nil {
				return err
			}
			meta := jsvalue.Object{{Key: "host", Value: c.Host}}
			if event == EventChanged {
				meta = append(meta, jsvalue.Member{Key: "previousHost", Value: hostOrNull(previous)})
			}
			meta = append(meta, jsvalue.Member{Key: "passkeyId", Value: ev.PasskeyID}, jsvalue.Member{Key: "userVerified", Value: ev.UserVerified})
			method := "passkey"
			if _, err := audit.Record(ctx, tx, audit.Event{
				Type: event, Decision: audit.Info, ActorIdentityID: &identityID, AuthenticationMethodID: &method, RequestID: &requestID,
				Resource: jsvalue.Object{{Key: "identityId", Value: identityID}}, Metadata: meta,
			}); err != nil {
				return err
			}
			out = State{Configured: true, Host: c.Host, Readable: true, UpdatedAt: now}
			return nil
		})
	if err != nil {
		return State{}, err
	}
	s.urlChanged(identityID)
	return out, nil
}

// Clear removes the person's notification URL, with its audit event when
// there was one; queued deliveries to it are dropped. Clearing none is not
// an error.
func (s *Service) Clear(ctx context.Context, identityID, requestID string) error {
	release, err := s.Auth.PersonGate(ctx, identityID)
	if err != nil {
		return err
	}
	defer release()
	err = s.store().Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		before, err := q.NotificationURLOf(ctx, identityID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		previous := ""
		if u, ok := s.open(before); ok {
			previous = HostOf(u)
		}
		if _, err := q.DeleteNotificationURL(ctx, identityID); err != nil {
			return err
		}
		_, err = audit.Record(ctx, tx, audit.Event{
			Type: EventCleared, Decision: audit.Info, ActorIdentityID: &identityID, RequestID: &requestID,
			Resource: jsvalue.Object{{Key: "identityId", Value: identityID}},
			Metadata: jsvalue.Object{{Key: "previousHost", Value: hostOrNull(previous)}},
		})
		return err
	})
	if err != nil {
		return err
	}
	s.urlChanged(identityID)
	return nil
}

func hostOrNull(h string) any {
	if h == "" {
		return nil
	}
	return h
}
