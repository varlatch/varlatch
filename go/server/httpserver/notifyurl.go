// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"errors"
	"net/http"

	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/notifyurl"
)

// A person's notification URL (Go only; server/notifyurl): read host only,
// set or changed with a trusted passkey bound to the new URL, cleared with
// the dashboard session alone.

func (r reply) VisitGetMyNotificationUrlResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitSetMyNotificationUrlResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitClearMyNotificationUrlResponse(w http.ResponseWriter) error {
	return r.visit(w)
}
func (r reply) VisitStartNotificationUrlChangeResponse(w http.ResponseWriter) error {
	return r.visit(w)
}

const notificationURLOwnerRefusal = "Only a person signed in to the dashboard may change their notification URL"

var errNoNotifyURL = errors.New("httpserver: notification URLs are not configured")

func (o *operations) notifyURL() (*notifyurl.Service, error) {
	if o.s.opts.NotifyURL == nil {
		return nil, errNoNotifyURL
	}
	return o.s.opts.NotifyURL, nil
}

func notificationURLJS(st notifyurl.State) jsvalue.Object {
	var host, updated any
	if st.Configured {
		updated = iso(st.UpdatedAt)
		if st.Readable && st.Host != "" {
			host = st.Host
		}
	}
	return jsvalue.Object{
		{Key: "configured", Value: st.Configured}, {Key: "host", Value: host},
		{Key: "readable", Value: st.Configured && st.Readable}, {Key: "updatedAt", Value: updated},
	}
}

// GetMyNotificationUrl is GET /v1/me/notification-url: host only.
func (o *operations) GetMyNotificationUrl(ctx context.Context, _ api.GetMyNotificationUrlRequestObject) (api.GetMyNotificationUrlResponseObject, error) {
	p := principalOf(ctx)
	if p.Identity.Kind != "human" {
		return nil, domainerr.New("RESOURCE_NOT_FOUND", "Machine identities have no notification URL")
	}
	svc, err := o.notifyURL()
	if err != nil {
		return nil, err
	}
	st, err := svc.Get(ctx, p.Identity.ID)
	if err != nil {
		return nil, err
	}
	return ok(notificationURLJS(st)), nil
}

// StartNotificationUrlChange is POST /v1/me/notification-url/options.
func (o *operations) StartNotificationUrlChange(ctx context.Context, req api.StartNotificationUrlChangeRequestObject) (api.StartNotificationUrlChangeResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, notificationURLOwnerRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, validation("url: Invalid input: expected string, received undefined")
	}
	svc, err := o.notifyURL()
	if err != nil {
		return nil, err
	}
	options, err := svc.StartChange(ctx, identityID, sessionID, req.Body.Url)
	if err != nil {
		return nil, err
	}
	pk, err := optionsJS(options)
	if err != nil {
		return nil, err
	}
	return ok(jsvalue.Object{{Key: "publicKey", Value: pk}}), nil
}

// SetMyNotificationUrl is PUT /v1/me/notification-url.
func (o *operations) SetMyNotificationUrl(ctx context.Context, req api.SetMyNotificationUrlRequestObject) (api.SetMyNotificationUrlResponseObject, error) {
	identityID, sessionID, err := dashboardSession(ctx, notificationURLOwnerRefusal)
	if err != nil {
		return nil, err
	}
	if err := bodyError(ctx); err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Assertion == nil {
		return nil, validation("assertion: Invalid input: expected record, received undefined")
	}
	svc, err := o.notifyURL()
	if err != nil {
		return nil, err
	}
	st, err := svc.Change(ctx, identityID, sessionID, req.Body.Url, rawAssertion(req.Body.Assertion), requestIDOf(httpRequestOf(ctx)))
	if err != nil {
		return nil, err
	}
	return ok(notificationURLJS(st)), nil
}

// ClearMyNotificationUrl is DELETE /v1/me/notification-url.
func (o *operations) ClearMyNotificationUrl(ctx context.Context, _ api.ClearMyNotificationUrlRequestObject) (api.ClearMyNotificationUrlResponseObject, error) {
	identityID, _, err := dashboardSession(ctx, notificationURLOwnerRefusal)
	if err != nil {
		return nil, err
	}
	svc, err := o.notifyURL()
	if err != nil {
		return nil, err
	}
	if err := svc.Clear(ctx, identityID, requestIDOf(httpRequestOf(ctx))); err != nil {
		return nil, err
	}
	return reply{status: http.StatusNoContent}, nil
}
