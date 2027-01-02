// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"net/http"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/api"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/replication"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
)

// The installation reads of step 4.1c (ADR-0059): getInstallationRelease
// and getInstallationBackups, for Installation Admins, as http/app.ts
// answers them. The release check's record is written by `varlatch upgrade
// --check` (ADR-0049; step 6.6b).

func (r reply) VisitGetInstallationReleaseResponse(w http.ResponseWriter) error   { return r.visit(w) }
func (r reply) VisitCheckInstallationReleaseResponse(w http.ResponseWriter) error { return r.visit(w) }
func (r reply) VisitGetInstallationBackupsResponse(w http.ResponseWriter) error   { return r.visit(w) }
func (r reply) VisitGetInstallationWatcherResponse(w http.ResponseWriter) error   { return r.visit(w) }

// installationAdmin refuses anyone but an Installation Admin, as the
// TypeScript routes do (not audited there).
func installationAdmin(ctx context.Context) error {
	if !principalOf(ctx).Identity.InstallationAdmin {
		return domainerr.New("PERMISSION_DENIED", "Installation Admin required")
	}
	return nil
}

// CheckInstallationRelease is POST /v1/installation/release/check: the
// daily release check, run now (a launcher-managed container, where
// varlatchd runs it), then the release as GetInstallationRelease answers
// it. A check that found no answer is in the record (lastAttempt.failed).
func (o *operations) CheckInstallationRelease(ctx context.Context, _ api.CheckInstallationReleaseRequestObject) (api.CheckInstallationReleaseResponseObject, error) {
	if o.s.opts.ReleaseChecker == nil || !o.s.opts.ReleaseChecker.Available() {
		return nil, domainerr.NotFound("Release check")
	}
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	if !upgradePerson(principalOf(ctx)) {
		return nil, domainerr.New("PERMISSION_DENIED", "A release check is asked for by a human Installation Admin signed in to the dashboard or the CLI")
	}
	if err := o.s.opts.ReleaseChecker.CheckNow(); err != nil {
		return nil, err
	}
	doc, err := o.installationRelease(ctx)
	if err != nil {
		return nil, err
	}
	return ok(doc), nil
}

// GetInstallationRelease is GET /v1/installation/release, as
// releaseNotice.ts answers it: the host's last look for a newer release
// (release-check.json, which `varlatch upgrade --check` records), compared
// with this server's own version at read time, so the notice ends when the
// upgrade lands; the link is built from validated fields. A record that
// cannot be read is said (unreadable), never an error.
func (o *operations) GetInstallationRelease(ctx context.Context, _ api.GetInstallationReleaseRequestObject) (api.GetInstallationReleaseResponseObject, error) {
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	doc, err := o.installationRelease(ctx)
	if err != nil {
		return nil, err
	}
	return ok(doc), nil
}

// installationRelease is the document both answer.
func (o *operations) installationRelease(ctx context.Context) (jsvalue.Object, error) {
	running := o.s.opts.Version
	var check *release.ReleaseCheck
	unreadable := false
	if dir := o.s.opts.ReleaseCheckDir; dir != "" {
		var err error
		if check, err = release.ReadReleaseCheck(dir); err != nil {
			check, unreadable = nil, true
		}
	}
	var newer, latest, lastAttempt any
	if check != nil {
		failed := any(nil)
		if check.LastAttempt.Failed != nil {
			failed = *check.LastAttempt.Failed
		}
		lastAttempt = jsvalue.Object{{Key: "checkedAt", Value: check.LastAttempt.CheckedAt}, {Key: "repo", Value: check.LastAttempt.Repo}, {Key: "failed", Value: failed}}
		if s := check.LastSuccess; s != nil {
			order, ok := release.CompareVersions(s.Latest.Version, running)
			newer = ok && order > 0
			published := any(nil)
			if s.Latest.PublishedAt != nil {
				published = *s.Latest.PublishedAt
			}
			link, err := release.ReleaseURL(s.Repo, s.Latest.Version)
			if err != nil {
				return nil, err
			}
			latest = jsvalue.Object{
				{Key: "version", Value: s.Latest.Version}, {Key: "publishedAt", Value: published}, {Key: "url", Value: link},
				{Key: "repo", Value: s.Repo}, {Key: "releaseSet", Value: s.ReleaseSet}, {Key: "checkedAt", Value: s.CheckedAt},
			}
		}
	}
	doc := jsvalue.Object{
		{Key: "running", Value: running}, {Key: "newer", Value: newer}, {Key: "latest", Value: latest},
		{Key: "lastAttempt", Value: lastAttempt}, {Key: "unreadable", Value: unreadable},
	}
	if o.s.opts.UpgradeHost != nil {
		doc = append(doc, o.upgradePreflight(ctx, check, running)...)
	}
	return doc, nil
}

// upgradePreflight is the Release tab's pre-flight (ADR-0065 phase 1;
// server/upgradecheck): the deployment kind, this server's schema, the
// verified target of the newer release, whether it is rollback-safe for
// this release as `varlatch upgrade` judges it, and the checklist. Only the
// Go server answers these members.
func (o *operations) upgradePreflight(ctx context.Context, check *release.ReleaseCheck, running string) jsvalue.Object {
	host := o.s.opts.UpgradeHost(ctx)
	in := upgradecheck.Input{Now: o.s.opts.Now(), Running: running, Check: check, Host: host}
	if dir := o.s.opts.ReleaseCheckDir; dir != "" {
		in.Target, in.TargetErr = release.ReadReleaseTarget(dir)
		in.Path, _ = release.ReadReleasePath(dir) // unreadable: as if not known
	}
	r := upgradecheck.Judge(in)
	var target, safe, lines, path any
	if t := r.Target; t != nil {
		failed := any(nil)
		if t.Failed != nil {
			failed = *t.Failed
		}
		var verified any
		if v := t.Verified; v != nil {
			previous := any(nil)
			if p := v.Previous; p != nil {
				previous = jsvalue.Object{{Key: "version", Value: p.Version}, {Key: "schemaVersion", Value: p.SchemaVersion}}
			}
			verifiedObj := jsvalue.Object{
				{Key: "schemaVersion", Value: v.SchemaVersion}, {Key: "compatibleFrom", Value: v.CompatibleFrom}, {Key: "rollbackSafe", Value: v.RollbackSafe},
				{Key: "previous", Value: previous}, {Key: "endsRollbackWindow", Value: v.EndsRollbackWindow}, {Key: "image", Value: v.Image},
			}
			if v.SecurityFloor != nil {
				verifiedObj = append(verifiedObj, jsvalue.Member{Key: "securityFloor", Value: *v.SecurityFloor})
			}
			if v.MinimumLauncher != nil {
				verifiedObj = append(verifiedObj, jsvalue.Member{Key: "minimumLauncher", Value: *v.MinimumLauncher})
			}
			verified = verifiedObj
		}
		target = jsvalue.Object{{Key: "version", Value: t.Version}, {Key: "checkedAt", Value: t.CheckedAt}, {Key: "failed", Value: failed}, {Key: "verified", Value: verified}}
	}
	if r.RollbackSafe != nil {
		safe = *r.RollbackSafe
	}
	if r.Lines != nil {
		list := make([]any, 0, len(r.Lines))
		for _, l := range r.Lines {
			remedy := any(nil)
			if l.Remedy != "" {
				remedy = l.Remedy
			}
			list = append(list, jsvalue.Object{{Key: "id", Value: l.ID}, {Key: "status", Value: string(l.Status)}, {Key: "title", Value: l.Title}, {Key: "detail", Value: l.Detail}, {Key: "remedy", Value: remedy}})
		}
		lines = list
	}
	if r.Path != nil {
		list := make([]any, 0, len(r.Path))
		for _, step := range r.Path {
			item := jsvalue.Object{{Key: "version", Value: step.Version}, {Key: "rollbackSafe", Value: step.RollbackSafe}, {Key: "image", Value: step.Verified.Image}}
			if step.Verified.MinimumLauncher != nil {
				item = append(item, jsvalue.Member{Key: "minimumLauncher", Value: *step.Verified.MinimumLauncher})
			}
			list = append(list, item)
		}
		path = list
	}
	var together any
	if len(r.Together) > 0 {
		list := make([]any, 0, len(r.Together))
		for _, st := range r.Together {
			list = append(list, st.Version)
		}
		together = list
	}
	out := jsvalue.Object{
		{Key: "deployment", Value: string(host.Deployment)}, {Key: "schemaVersion", Value: host.Schema},
		{Key: "target", Value: target}, {Key: "rollbackSafe", Value: safe}, {Key: "preflight", Value: lines}, {Key: "path", Value: path}, {Key: "together", Value: together},
		{Key: "readCredential", Value: host.Backups.HostedOnly && host.Backups.HostedOnlyErr == nil},
		{Key: "readCredentialError", Value: readCredentialError(host.Backups.HostedOnlyErr)},
	}
	if host.OutboundGitHubRefused {
		out = append(out, jsvalue.Member{Key: "outboundGitHubDenied", Value: true})
	}
	if host.Deployment == upgradecheck.Image {
		mode := "pinned"
		if host.Launcher != nil && host.Launcher.Mode == "managed" {
			mode = "managed"
		}
		out = append(out, jsvalue.Member{Key: "launcherMode", Value: mode})
		if la := host.Launcher; la != nil {
			orNil := func(s string) any {
				if s == "" {
					return nil
				}
				return s
			}
			undone := make([]any, 0, len(la.Undone))
			for _, u := range la.Undone {
				undone = append(undone, u)
			}
			warnings := make([]any, 0, len(la.Warnings))
			for _, w := range la.Warnings {
				warnings = append(warnings, w)
			}
			launcherObj := jsvalue.Object{
				{Key: "mode", Value: mode},
				{Key: "version", Value: la.Version},
				{Key: "signed", Value: la.Signed},
				{Key: "current", Value: orNil(la.Current)},
				{Key: "previous", Value: orNil(la.Previous)},
				{Key: "floor", Value: orNil(la.Floor)},
				{Key: "undone", Value: undone},
				{Key: "trust", Value: orNil(la.Trust)},
				{Key: "warnings", Value: warnings},
			}
			if la.Arch != "" {
				launcherObj = append(launcherObj, jsvalue.Member{Key: "arch", Value: la.Arch})
			}
			if la.TrustSource != "" {
				var ver any
				if la.TrustVersion > 0 {
					ver = la.TrustVersion
				}
				trustObj := jsvalue.Object{
					{Key: "source", Value: la.TrustSource},
					{Key: "version", Value: ver},
					{Key: "expiresAt", Value: orNil(la.TrustExpiresAt)},
					{Key: "detail", Value: orNil(la.Trust)},
				}
				launcherObj = append(launcherObj, jsvalue.Member{Key: "trustState", Value: trustObj})
			}
			if la.AcceptVersion != "" {
				acceptObj := jsvalue.Object{
					{Key: "version", Value: la.AcceptVersion},
					{Key: "valid", Value: la.AcceptValid},
					{Key: "used", Value: la.AcceptUsed},
				}
				if la.AcceptOpID != "" {
					acceptObj = append(acceptObj, jsvalue.Member{Key: "operationId", Value: la.AcceptOpID})
				}
				if la.AcceptUsedAt != "" {
					acceptObj = append(acceptObj, jsvalue.Member{Key: "usedAt", Value: la.AcceptUsedAt})
				}
				launcherObj = append(launcherObj, jsvalue.Member{Key: "accept", Value: acceptObj})
			}
			if ps := la.PreviousSnapshot; ps != nil {
				psObj := jsvalue.Object{
					{Key: "operationId", Value: ps.OperationID},
					{Key: "archiveId", Value: ps.ArchiveID},
					{Key: "sha256", Value: ps.SHA256},
					{Key: "path", Value: ps.Path},
				}
				if ps.Class != "" {
					psObj = append(psObj, jsvalue.Member{Key: "class", Value: ps.Class})
				}
				launcherObj = append(launcherObj, jsvalue.Member{Key: "previousSnapshot", Value: psObj})
			}
			out = append(out, jsvalue.Member{Key: "launcher", Value: launcherObj})
		}
	}
	return out
}

// GetInstallationBackups is GET /v1/installation/backups (backupStatus):
// the archives' status records, newest first, and the warnings. Without a
// backup service (a server built without one), no archives and the warning
// that says so.
func (o *operations) GetInstallationBackups(ctx context.Context, _ api.GetInstallationBackupsRequestObject) (api.GetInstallationBackupsResponseObject, error) {
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	if o.s.opts.Backups == nil {
		return ok(jsvalue.Object{{Key: "archives", Value: []any{}}, {Key: "warnings", Value: []any{"Backup supervisor is not configured"}}}), nil
	}
	raw, err := o.s.opts.Backups.StatusJSON()
	if err != nil {
		return nil, err
	}
	status, err := jsvalue.Parse(raw)
	if err != nil {
		return nil, err
	}
	return ok(status), nil
}

// GetInstallationReplication answers with the metadata needed to show replica health.
func (o *operations) GetInstallationReplication(ctx context.Context, _ api.GetInstallationReplicationRequestObject) (api.GetInstallationReplicationResponseObject, error) {
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	st := replication.Status{Capture: "off", Shipping: "stopped", Reason: replication.ReasonReplicationDisabled}
	if status := o.s.opts.Replication; status != nil {
		if live := status(); live != nil {
			st = *live
		}
	}
	out := api.GetInstallationReplication200JSONResponse{
		Enabled: st.Enabled, Capture: api.InstallationReplicationCapture(st.Capture), Shipping: api.InstallationReplicationShipping(st.Shipping),
		Reason: replicaHealthReason(st.Reason), LastRecordedAt: replicaHealthTime(st.LastRecordedAt), CutoffAt: replicaHealthTime(st.CutoffAt),
		ChainAgeSec: st.ChainAgeSec, LagSec: st.LagSec, Broken: st.Broken, SpoolObjects: st.SpoolObjects,
		SpoolBytes: st.SpoolBytes, SpoolOldestAgeSec: st.SpoolOldestAgeSec, ForkWarning: st.ForkWarning,
		CredentialNeedsPersistence: st.CredentialAdvisory != "", Degraded: append([]string{}, st.Degraded...),
	}
	if st.BillingWarning == replica.WarningPastDue {
		out.BillingWarning = new(st.BillingWarning)
	}
	if check := st.SelfCheck; check != nil {
		out.SelfCheck = &api.InstallationReplicaSelfCheck{
			LastAt: replicaHealthTime(check.LastAt), Status: api.InstallationReplicaSelfCheckStatus(check.Status),
		}
	}
	return out, nil
}

func replicaHealthTime(raw string) *time.Time {
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil
	}
	return &ts
}

func replicaHealthReason(reason string) *string {
	switch reason {
	case replication.ReasonReplicationDisabled, replication.ReasonCaptureDisabledByOperator,
		replication.ReasonWALHookUnavailable, replication.ReasonKEKRotationPaused, replication.ReasonChainBroken,
		replication.ReasonCredentialMissing, replication.ReasonCredentialInvalid, replication.ReasonCredentialMismatch,
		replication.ReasonCredentialMode, replication.ReasonCredentialRevoked, replication.ReasonBaseTooLarge,
		replication.ReasonReplicaQuota, replication.ReasonReplicaQuotaBase, replication.ReasonNotEntitled,
		replication.ReasonReplicationDisabledCloud, replication.ReasonDecommissioned, replication.ReasonRateLimited,
		replication.ReasonCloudBrake, replication.ReasonCloudPressure, replication.ReasonCloudMaintenance,
		replication.ReasonCloudTransient, replication.ReasonValidationFailed, "replication_unavailable":
		return &reason
	}
	return nil
}

// GetInstallationWatcher is GET /v1/installation/watcher (ADR-0072): the
// running varlatchd's watcher status, read-only, for Installation Admins. It
// holds no credential (watcher.Status never does). Without a watcher (a
// server built without one), it is off.
func (o *operations) GetInstallationWatcher(ctx context.Context, _ api.GetInstallationWatcherRequestObject) (api.GetInstallationWatcherResponseObject, error) {
	if err := installationAdmin(ctx); err != nil {
		return nil, err
	}
	raw := []byte(`{"enabled":false,"ready":false,"held":false,"lastSent":"","lastAccepted":"","lastError":"","credentialProblem":"","credentialMode":"","monitoring":"","reason":"","warning":"","pairAgain":"","coverage":"not watched","watched":false,"why":"the watcher is off"}`)
	if o.s.opts.Watcher != nil {
		var err error
		if raw, err = o.s.opts.Watcher(); err != nil {
			return nil, err
		}
	}
	status, err := jsvalue.Parse(raw)
	if err != nil {
		return nil, err
	}
	return ok(status), nil
}

// readCredentialError is the release answer's readCredentialError: why
// whether a one-click upgrade needs a read credential is not known (the
// backup destinations cannot be read; varlatchd logs the error), null when
// it is.
func readCredentialError(err error) any {
	if err == nil {
		return nil
	}
	return "Whether this upgrade needs a read credential cannot be decided: the backup destinations cannot be read (varlatchd's log has the error). Fix the configuration, or upgrade from the terminal."
}
