// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"context"

	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// The Sync Targets of an environment ("integrations" to people), as
// `varlatch integrations` and `varlatch sync check` read and narrow them.
// There is deliberately no operation here that creates one, or changes its
// destination or Connection: that is done in the dashboard.

// ListSyncTargets is GET .../environments/<environment>/sync-targets.
func (c *Client) ListSyncTargets(ctx context.Context, org, project, environment string) (any, error) {
	return c.Request(ctx, "GET", environmentPath(org, project, environment)+"/sync-targets", NoBody, nil)
}

// GetSyncTarget is GET .../sync-targets/<target>: the Target with the
// delivery state of each name.
func (c *Client) GetSyncTarget(ctx context.Context, org, project, environment, target string) (any, error) {
	return c.Request(ctx, "GET", syncTargetPath(org, project, environment, target), NoBody, nil)
}

// SetSyncTargetExclusions is PATCH .../sync-targets/<target> with a
// wildcard mapping that has these exclusions, and nothing else. The server
// refuses it when the Target is no longer at version, and runs the
// disclosure gate when it widens what the Target pushes.
func (c *Client) SetSyncTargetExclusions(ctx context.Context, org, project, environment, target string, version float64, exclude []string) (any, error) {
	list := make([]any, len(exclude))
	for i, e := range exclude {
		list[i] = e
	}
	return c.Request(ctx, "PATCH", syncTargetPath(org, project, environment, target), jsjson.Object{
		{Key: "expectedVersion", Value: version},
		{Key: "mapping", Value: jsjson.Object{{Key: "kind", Value: "wildcard"}, {Key: "exclude", Value: list}}},
	}, nil)
}

// RevokeSyncTarget is DELETE .../sync-targets/<target>.
func (c *Client) RevokeSyncTarget(ctx context.Context, org, project, environment, target string) (any, error) {
	return c.Request(ctx, "DELETE", syncTargetPath(org, project, environment, target), NoBody, nil)
}

// ListPlatformConnections is GET .../platform-connections: which platform
// and account each Target's Connection is for; never a credential.
func (c *Client) ListPlatformConnections(ctx context.Context, org string) (any, error) {
	return c.Request(ctx, "GET", orgPath(org)+"/platform-connections", NoBody, nil)
}

// ProjectPermissions is GET .../permissions: what the caller may do here
// (capability projects.permissions). Asking records no denial.
func (c *Client) ProjectPermissions(ctx context.Context, org, project string) (any, error) {
	return c.Request(ctx, "GET", projectPath(org, project)+"/permissions", NoBody, nil)
}

func syncTargetPath(org, project, environment, target string) string {
	return environmentPath(org, project, environment) + "/sync-targets/" + EncodeURIComponent(target)
}
