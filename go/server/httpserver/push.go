// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"errors"
	"net/http"

	"github.com/varlatch/varlatch/go/lib/webpush"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/notifyurl"
)

// Phone notifications (Go only; notifyurl.Push): every route is the
// person's own, from a dashboard session.

func (r reply) VisitGetMyPushResponse(w http.ResponseWriter) error             { return r.visit(w) }
func (r reply) VisitAddMyPushSubscriptionResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitStartMyPushSubscriptionResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitKeepMyPushSubscriptionResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitRenameMyPushSubscriptionResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitRemoveMyPushSubscriptionResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitTestMyPushSubscriptionResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

var errNoPush = errors.New("httpserver: phone notifications are not configured")

// pushCaller is the person, their dashboard session and the service.
func (o *operations) pushCaller(ctx context.Context) (string, string, *notifyurl.Push, error) {
	identityID, sessionID, err := dashboardSession(ctx, "Only a person signed in to the dashboard may change their phone notifications")
	if err == nil && o.s.opts.Push == nil {
		err = errNoPush
	}
	return identityID, sessionID, o.s.opts.Push, err
}

func pushStateReply(st notifyurl.PushState) reply {
	list := []any{}
	for _, b := range st.Browsers {
		var name, sent, result any
		if b.Name != "" {
			name = b.Name
		}
		if b.LastSentAt.Valid {
			sent, result = iso(b.LastSentAt.Int64), b.LastResult
		}
		list = append(list, jsvalue.Object{{Key: "id", Value: b.ID}, {Key: "name", Value: name}, {Key: "current", Value: b.Current},
			{Key: "createdAt", Value: iso(b.CreatedAt)}, {Key: "lastSentAt", Value: sent}, {Key: "lastResult", Value: result}})
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: st.PublicKey}, {Key: "subscriptions", Value: list}})
}

// GetMyPush is GET /v1/me/push.
func (o *operations) GetMyPush(ctx context.Context, _ api.GetMyPushRequestObject) (api.GetMyPushResponseObject, error) {
	identityID, sessionID, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	st, err := svc.Get(ctx, identityID, sessionID)
	if err != nil {
		return nil, err
	}
	return pushStateReply(st), nil
}

// StartMyPushSubscription is POST /v1/me/push/options.
func (o *operations) StartMyPushSubscription(ctx context.Context, req api.StartMyPushSubscriptionRequestObject) (api.StartMyPushSubscriptionResponseObject, error) {
	identityID, sessionID, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("endpoint: Invalid input: expected string, received undefined")
	}
	options, err := svc.Start(ctx, identityID, sessionID, webpush.Subscription{Endpoint: req.Body.Endpoint, P256dh: req.Body.P256dh, Auth: req.Body.Auth})
	if err != nil {
		return nil, err
	}
	pk, err := optionsJS(options)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: pk}}), nil
}

// AddMyPushSubscription is POST /v1/me/push.
func (o *operations) AddMyPushSubscription(ctx context.Context, req api.AddMyPushSubscriptionRequestObject) (api.AddMyPushSubscriptionResponseObject, error) {
	identityID, sessionID, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Assertion == nil {
		return nil, validation("assertion: Invalid input: expected record, received undefined")
	}
	if err := svc.Subscribe(ctx, identityID, sessionID, webpush.Subscription{Endpoint: req.Body.Endpoint, P256dh: req.Body.P256dh, Auth: req.Body.Auth},
		browserName(ctx, req.Body.Model), rawAssertion(req.Body.Assertion), requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	st, err := svc.Get(ctx, identityID, sessionID)
	if err != nil {
		return nil, err
	}
	return pushStateReply(st), nil
}

// KeepMyPushSubscription is PUT /v1/me/push/session.
func (o *operations) KeepMyPushSubscription(ctx context.Context, req api.KeepMyPushSubscriptionRequestObject) (api.KeepMyPushSubscriptionResponseObject, error) {
	identityID, sessionID, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("endpoint: Invalid input: expected string, received undefined")
	}
	kept, err := svc.Keep(ctx, identityID, sessionID, req.Body.Endpoint, browserName(ctx, req.Body.Model))
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "kept", Value: kept}}), nil
}

// browserName is what the calling browser says it is.
func browserName(ctx context.Context, model *string) notifyurl.BrowserName {
	var n notifyurl.BrowserName
	if model != nil {
		n.Model = *model
	}
	if label := auth.ClientLabel(userAgentOf(ctx)); label != nil {
		n.Label = *label
	}
	return n
}

// RenameMyPushSubscription is PATCH /v1/me/push/{subscription}.
func (o *operations) RenameMyPushSubscription(ctx context.Context, req api.RenameMyPushSubscriptionRequestObject) (api.RenameMyPushSubscriptionResponseObject, error) {
	identityID, _, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("name: Invalid input: expected string, received undefined")
	}
	if err := svc.Rename(ctx, identityID, req.Subscription, req.Body.Name, requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}

// RemoveMyPushSubscription is DELETE /v1/me/push/{subscription}.
func (o *operations) RemoveMyPushSubscription(ctx context.Context, req api.RemoveMyPushSubscriptionRequestObject) (api.RemoveMyPushSubscriptionResponseObject, error) {
	identityID, _, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := svc.Remove(ctx, identityID, req.Subscription, requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}

// TestMyPushSubscription is POST /v1/me/push/{subscription}/test.
func (o *operations) TestMyPushSubscription(ctx context.Context, req api.TestMyPushSubscriptionRequestObject) (api.TestMyPushSubscriptionResponseObject, error) {
	identityID, _, svc, err := o.pushCaller(ctx)
	if err != nil {
		return nil, err
	}
	result, err := svc.Test(ctx, identityID, req.Subscription)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "result", Value: result}}), nil
}
