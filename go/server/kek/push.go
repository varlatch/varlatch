// SPDX-License-Identifier: AGPL-3.0-or-later

package kek

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/server/db/query"
)

// pushKeyID names the phone notifications' signing key, which has no id.
const pushKeyID = "push-key"

// pushSecret is one thing phone notifications keep sealed under the Root
// KEK: their signing key (push_keys) or a browser's subscription
// (push_subscriptions).
type pushSecret struct {
	id, sealed string
	context    envelope.Context
}

// pushSecretsUnder is every one sealed under version. One labelled with
// another (an older release rotated after a rollback) is already unreadable:
// nothing to rewrap.
func pushSecretsUnder(ctx context.Context, q *query.Queries, version int64) ([]pushSecret, error) {
	var out []pushSecret
	key, err := q.PushKey(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && key.RootKekVersion == version {
		out = append(out, pushSecret{pushKeyID, key.PrivateEnvelope, envelope.PushKeyContext()})
	}
	subs, err := q.ListPushSubscriptionsForKEK(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range subs {
		if s.RootKekVersion == version {
			out = append(out, pushSecret{s.ID, s.SubscriptionEnvelope, envelope.PushSubscriptionContext(s.ID, s.IdentityID)})
		}
	}
	return out, nil
}

func (s pushSecret) open(key []byte) ([]byte, error) {
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(s.sealed), &env); err != nil {
		return nil, errors.New("not an envelope")
	}
	return envelope.Open(key, env, s.context)
}

func (s pushSecret) rewrap(ctx context.Context, q *query.Queries, from, to []byte, version int64) error {
	plain, err := s.open(from)
	if err != nil {
		return err
	}
	env, err := envelope.Seal(to, plain, s.context)
	clear(plain)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if s.id == pushKeyID {
		return q.UpdatePushKeyWrapped(ctx, query.UpdatePushKeyWrappedParams{PrivateEnvelope: string(raw), RootKekVersion: version})
	}
	return q.UpdatePushSubscriptionWrapped(ctx, query.UpdatePushSubscriptionWrappedParams{SubscriptionEnvelope: string(raw), RootKekVersion: version, ID: s.id})
}
