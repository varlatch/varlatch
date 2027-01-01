// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"slices"

	"github.com/varlatch/varlatch/go/server/api"
)

// Capabilities is the TypeScript server's list (packages/protocol/src/
// errors.ts CAPABILITIES), in its order; meta_test.go checks the two agree.
// /v1/meta lists it as the TypeScript server does, leaving out what this
// installation does not offer (see meta). The browser session and
// server-sent events capabilities (auth.session, realtime.sse) join with
// steps 3.4 and 3.5.
var Capabilities = []string{
	"contracts.push",
	"contracts.managed",
	"tailnet.constraints",
	"audit.ndjson",
	"values.changeset",
	"secrets.requested-disclosure",
	"secrets.disclosure-purpose",
	"environments.personal",
	"environments.preview",
	"capabilities.broker",
	"credentials.agent",
	"webhooks.audit",
	"values.references",
	"values.rotation",
	"auth.oidc",
	"access.update",
	"grants.replace",
	"search.items",
	"sync.targets",
	"installation.backups",
	"identity.lifecycle",
	"identity.credentials.issue",
	"retrieval.manifest",
	"retrieval.strict",
	"retrieval.preflight",
	"capabilities.targets",
	"contracts.revision-by-id",
	"projects.rename",
	"invitations.manage",
	"organizations.rename",
	"audit.filters",
	"auth.device",
	"audit.attribution",
	"environments.tailnet-required",
	"tailnet.browser-reads",
	"identity.whoami",
	"installation.release",
	"disclosure.purpose.export",
	"sync.pause-wait",
	"members.lifecycle",
	"projects.delete",
	"organizations.delete",
	"identity.reach",
	"security.credential-review",
	"account.passkeys",
	"security.controls",
	"security.report",
	"security.approval-keys",
	"organizations.permissions",
	"installation.outbound",
	"cli.download",
	"security.refused-destinations",
	"organizations.incident-freeze",
	"audit.storage-export",
	"security.enforce.requirement-protection",
	"security.enforce.credential-lifetime",
	"security.enforce.passkey-verification",
	"security.enforce.admin-step-up",
}

// GoCapabilities are the capabilities only varlatchd lists, after the
// TypeScript server's: auth.session, its own browser session (ADR-0059
// Decision 6; varlatchd-core decision 1), which tells the dashboard and the
// enrollment page to use /auth/session and the paths beside it instead of
// Better Auth's; and realtime.sse, its live updates as server-sent events
// (GET /auth/events, ADR-0059 Decision 4), which tells the dashboard to use
// them instead of Convex. Before them ADR-0060's: capabilities.delegate
// (capability.issue, brokerIdentityId), capabilities.single-use (singleUse)
// and auth.oidc.limits (an OIDC binding's exerciseOnly, runIdClaim and
// singleExchange), which a client looks for before it asks for a limit: a
// server without them would ignore it. And values.totp, ADR-0061's one-time
// codes: a seed in a value's place, an exercise's minValiditySeconds and
// fresh, a disclosure's totpSeeds. And oauth.connections, ADR-0062's: OAuth
// connections, whose access token an exercise gives. And values.entry-links,
// ADR-0063's: links a person enters a value with, and
// values.entry-links-several, once its page takes several in one address. And ADR-0064's:
// capabilities.destination-kinds (web: and app: destinations, a page or an
// application in an exercise) and capabilities.target-kinds (pipe: and field:
// targets). And ADR-0065's installation.upgrade, on a systemd host: the
// web upgrade's request route. And ADR-0068's projects.permissions: the
// caller's own permissions on one Project and each of its live Environments.
// audit.filters.types: the audit log's eventType filter takes several types,
// separated by commas.
// And values.add-link: an environment's address in the dashboard takes the
// names of values to ask for in its fragment (#add=, never a value).
// And values.entry-links-for-apps: a connected app may ask for the right to
// make entry links (entryLinks), one may use the right of whoever enters the
// value (asEnterer), and the entry page leads back to the app (return_to).
// And invitations.groups: an invitation names groups and teams the invitee
// joins on accepting (schema version 12). And sync.coolify-exposure: a
// Coolify application Target's runtimeOnly and buildOnly are settable on
// create and on a destination patch (an older server refuses them). And
// installation.watcher, ADR-0072's: the offline watcher's state, read-only
// (GET /v1/installation/watcher).
// And ADR-0075's installation.replication: the host's read-only replica health.
// And account.notification-url: a person's notification URL, where their
// machines' remote renewal requests are announced (GET, PUT and DELETE
// /v1/me/notification-url). account.push: phone notifications, the same
// alerts by web push to the browsers they choose (/v1/me/push).
// And installation.release-check, in a launcher-managed container: an
// Installation Admin can have the server look for a newer release now
// (POST /v1/installation/release/check).
// And auth.remote-renewal.ml-dsa-65: a machine enrolling for remote renewal
// may propose an ML-DSA-65 key next to its Ed25519 one (an older server
// refuses it); auth.remote-renewal.machine-name: also a name for itself.
// And apps.connect, once connect_apps names an app: the dashboard's /connect
// page and the calls behind it (GET /v1/connect-apps, POST
// …/connected-apps); apps.connect-tokens is the same for an app that signs in
// with its own OIDC tokens (POST …/projects/{project}/connected-apps).
// The TypeScript server lists none of them.
var GoCapabilities = []string{"installation.upgrade", "installation.upgrade-plan", "installation.release-check", "installation.watcher", "installation.replication", "capabilities.delegate", "capabilities.single-use", "auth.oidc.limits", "values.totp", "oauth.connections", "values.entry-links", "values.entry-links-several", "values.entry-links-for-apps", "capabilities.destination-kinds", "capabilities.target-kinds", "projects.permissions", "audit.filters.types", "values.add-link", "invitations.groups", "sync.coolify-exposure", "auth.remote-renewal.ml-dsa-65", "auth.remote-renewal.machine-name", "account.notification-url", "account.push", "apps.connect", "apps.connect-tokens", "auth.session", "realtime.sse"}

// SemanticsVersions are the Contract Semantics versions the server
// evaluates (packages/contract/src/semantics.ts SEMANTICS_VERSIONS).
var SemanticsVersions = []int{1, 2, 3}

// SyncPlatforms are the outbound sync adapters, in the TypeScript server's
// order (packages/sync/src/types.ts PLATFORMS).
var SyncPlatforms = []api.SyncPlatform{api.SyncPlatformGithubActions, api.SyncPlatformCoolify, api.SyncPlatformConvex}

// operations implements the generated StrictServerInterface. The embedded
// interface is nil: only the methods defined here are ever called, since
// every other operation's route is the stub (operationMux), which answers
// before the generated handler runs.
type operations struct {
	api.StrictServerInterface
	s *Server
}

var loopbackHosts = map[string]bool{"127.0.0.1": true, "[::1]": true, "localhost": true}

// GetMeta is /v1/meta, unauthenticated, as the TypeScript server answers
// it: the capabilities less the ones this installation does not offer
// (sync.targets with sync off; auth.device without an https public URL, or
// plain http on loopback; tailnet.browser-reads without a browser
// endpoint; cli.download until serve_cli serves a release), the sync
// adapters while sync is on, and the installation's ID once
// it exists.
func (o *operations) GetMeta(ctx context.Context, _ api.GetMetaRequestObject) (api.GetMetaResponseObject, error) {
	s := o.s
	hidden := map[string]bool{"tailnet.browser-reads": s.opts.browserEndpoint() == "", "cli.download": s.opts.CLI == nil || s.opts.CLI() == nil}
	if !s.opts.Sync {
		hidden["sync.targets"] = true
	}
	if u := s.opts.PublicURL; u == nil || !(u.Scheme == "https" || u.Scheme == "http" && loopbackHosts[hostOf(u.Host)]) {
		hidden["auth.device"] = true
	}
	caps := slices.DeleteFunc(slices.Clone(Capabilities), func(c string) bool { return hidden[c] })
	caps = append(caps, "installation.replication", "capabilities.delegate", "capabilities.single-use", "auth.oidc.limits", "values.totp", "oauth.connections", "values.entry-links", "values.entry-links-several", "values.entry-links-for-apps", "capabilities.destination-kinds", "capabilities.target-kinds", "projects.permissions", "audit.filters.types", "values.add-link", "invitations.groups", "sync.coolify-exposure", "auth.remote-renewal.ml-dsa-65", "auth.remote-renewal.machine-name")
	if s.opts.UpgradeRequests != nil && s.opts.UpgradeRequests.Available() {
		caps = append(caps, "installation.upgrade")
		if s.opts.UpgradeRequests.PlansAvailable() {
			caps = append(caps, "installation.upgrade-plan")
		}
	}
	if s.opts.ReleaseChecker != nil && s.opts.ReleaseChecker.Available() {
		caps = append(caps, "installation.release-check")
	}
	if s.opts.NotifyURL != nil {
		caps = append(caps, "account.notification-url")
	}
	if s.opts.Push != nil {
		caps = append(caps, "account.push")
	}
	if len(s.opts.ConnectApps) > 0 {
		caps = append(caps, "apps.connect", "apps.connect-tokens")
	}
	if s.browser != nil {
		caps = append(caps, "auth.session")
		if s.opts.Realtime != nil {
			caps = append(caps, "realtime.sse")
		}
	}
	semantics := slices.Clone(SemanticsVersions)
	meta := api.Meta{ApiMajor: 1, ServerVersion: s.opts.Version, SemanticsVersions: &semantics, Capabilities: caps}
	if s.opts.Sync {
		adapters := slices.Clone(SyncPlatforms)
		if s.opts.SyncAdapters != nil {
			adapters = adapters[:0]
			for _, a := range s.opts.SyncAdapters {
				adapters = append(adapters, api.SyncPlatform(a))
			}
		}
		meta.SyncAdapters = &adapters
	}
	// The TypeScript server leaves the ID out when reading it fails.
	if id, err := s.opts.Backend.InstallationID(ctx); err == nil && id != "" {
		meta.InstallationId = &id
	}
	return api.GetMeta200JSONResponse(meta), nil
}

// hostOf is a URL host without its port, as URL.hostname gives it
// (brackets kept for IPv6, like the TypeScript server's LOOPBACK_HOSTS).
func hostOf(host string) string {
	if i := len(host) - 1; i >= 0 && host[i] != ']' {
		for j := i; j >= 0; j-- {
			if host[j] == ':' {
				return host[:j]
			}
			if host[j] == ']' {
				break
			}
		}
	}
	return host
}
