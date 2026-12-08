// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"context"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Installation release and remote upgrade request operations (ADR-0065,
// ADR-0076).

// InstallationRelease is GET /v1/installation/release.
func (c *Client) InstallationRelease(ctx context.Context) (any, error) {
	return c.Request(ctx, "GET", "/v1/installation/release", NoBody, nil)
}

// GetInstallationUpgradeRequest is GET /v1/installation/upgrade-request.
func (c *Client) GetInstallationUpgradeRequest(ctx context.Context) (any, error) {
	return c.Request(ctx, "GET", "/v1/installation/upgrade-request", NoBody, nil)
}

// RequestInstallationUpgrade is POST /v1/installation/upgrade-request.
// Filing an upgrade or rollback request answers STEP_UP_REQUIRED when no
// approval header is supplied, which the client's OnStepUp handles.
func (c *Client) RequestInstallationUpgrade(ctx context.Context, body jsjson.Object) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-request", body, nil)
}

// CancelInstallationUpgradeRequest is POST
// /v1/installation/upgrade-request/<id>/cancel.
func (c *Client) CancelInstallationUpgradeRequest(ctx context.Context, requestID string) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-request/"+EncodeURIComponent(requestID)+"/cancel", jsjson.Object{}, nil)
}

// ConfirmInstallationUpgradeRequest is POST
// /v1/installation/upgrade-request/<id>/confirm. Submits the second passkey
// step-up approval for an irreversible container upgrade once its pre-flight
// backup has succeeded (ADR-0076 Decisions 4 & 6).
func (c *Client) ConfirmInstallationUpgradeRequest(ctx context.Context, requestID string) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-request/"+EncodeURIComponent(requestID)+"/confirm", jsjson.Object{}, nil)
}
