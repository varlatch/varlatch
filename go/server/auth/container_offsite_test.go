// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"context"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
)

// setBackup makes both pre-flight paths report the backup line with status.
func (w *containerWorld) setBackup(status upgradecheck.Status) {
	lines := func() []upgradecheck.Line {
		return []upgradecheck.Line{
			{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass},
			{ID: upgradecheck.LineBackup, Status: status, Title: "Off-site backup", Detail: "No off-site backup destination is configured (backup_destination). The upgrade can go ahead without an off-site copy once you confirm it."},
		}
	}
	w.svc.Preflight = func(context.Context) upgradecheck.Report {
		return upgradecheck.Report{Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}}, Lines: lines()}
	}
	w.svc.ContainerPreflight = func(context.Context, string) []upgradecheck.Line { return lines() }
}

func (w *containerWorld) fileOffsite(reqID, approvalID string, waiver bool) (upgraderequests.State, error) {
	return w.svc.RequestWithOptions(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqID, approvalID, upgraderequests.RequestOptions{WithoutOffsiteBackup: waiver})
}

func stateReason(t *testing.T, err error) string {
	t.Helper()
	if codeOf(err) != "STATE_CHANGED" {
		t.Fatalf("want STATE_CHANGED, got %v", err)
	}
	r, _ := domainErr(err).Details.Get("reason")
	s, _ := r.(string)
	return s
}

// The server accepts the waiver only when the off-site check really fails.
func TestContainerWaiverAcceptedOnlyWhenOffsiteFails(t *testing.T) {
	t.Run("usable destination refuses the waiver", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Pass)
		if r := stateReason(t, func() error { _, err := w.fileOffsite(requestID("a"), "", true); return err }()); r != "offsite-usable" {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("no usable destination needs the waiver", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Warn)
		_, err := w.fileOffsite(requestID("a"), "", false)
		if r := stateReason(t, err); r != "offsite-confirmation-required" || !strings.Contains(err.Error(), "--without-offsite-backup") {
			t.Fatalf("reason %q: %v", r, err)
		}
	})
	t.Run("a misplaced destination fails and is never waived", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Fail)
		if r := stateReason(t, func() error { _, err := w.fileOffsite(requestID("a"), "", true); return err }()); r != "not-offered" {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("another failing line still blocks", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Warn)
		lines := []upgradecheck.Line{
			{ID: upgradecheck.LineLauncher, Status: upgradecheck.Fail, Title: "Launcher"},
			{ID: upgradecheck.LineBackup, Status: upgradecheck.Warn},
		}
		w.svc.Preflight = func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}}, Lines: lines}
		}
		if r := stateReason(t, func() error { _, err := w.fileOffsite(requestID("a"), "", true); return err }()); r != "not-offered" {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("a rollback takes no waiver", func(t *testing.T) {
		w := newContainerWorld(t)
		_, err := w.svc.RequestWithOptions(w.e.ctx, w.req(), upgraderequest.KindRollback, "", requestID("a"), "", upgraderequests.RequestOptions{WithoutOffsiteBackup: true})
		if codeOf(err) != "VALIDATION_FAILED" {
			t.Fatalf("rollback with waiver: %v", err)
		}
	})
	t.Run("waived upgrade is filed, recorded and audited", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Warn)
		reqID := requestID("a")
		_, err := w.fileOffsite(reqID, "", true)
		approvalID, view := approvalOf(t, err)
		summary, _ := view.Get("summary")
		if title, _ := get(summary.(jsvalue.Object), "title").(string); !strings.Contains(title, "WITHOUT an off-site copy") {
			t.Fatalf("approval title does not say there is no off-site copy: %v", title)
		}
		w.approve(t, approvalID)
		st, err := w.fileOffsite(reqID, approvalID, true)
		if err != nil {
			t.Fatalf("filing waived request: %v", err)
		}
		if st.Request == nil || !st.Request.WithoutOffsiteBackup {
			t.Fatalf("state request: %+v", st.Request)
		}
		js, _ := st.JS().Get("request")
		if v := get(js.(jsvalue.Object), "withoutOffsiteBackup"); v != true {
			t.Fatalf("state JSON request lacks withoutOffsiteBackup: %v", js)
		}
		onDisk, err := upgraderequest.ReadContainerRequest(w.data)
		if err != nil || onDisk == nil || !onDisk.WithoutOffsiteBackup {
			t.Fatalf("request.json: %+v %v", onDisk, err)
		}
		if n := w.e.count(`SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.withoutOffsiteBackup') = 1`, upgraderequests.RequestedEvent); n != 1 {
			t.Fatalf("requested events with the waiver = %d", n)
		}
	})
}

// The passkey approval binds the flag: an approval given for an upgrade with
// an off-site copy cannot file one without, and the other way round.
func TestContainerWaiverIsBoundToTheApproval(t *testing.T) {
	t.Run("approval without the waiver replayed with it", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Pass)
		reqID := requestID("a")
		_, err := w.fileOffsite(reqID, "", false)
		approvalID, _ := approvalOf(t, err)
		w.approve(t, approvalID)
		w.setBackup(upgradecheck.Warn)
		if _, err := w.fileOffsite(reqID, approvalID, true); err == nil {
			t.Fatal("an approval for an upgrade with an off-site copy filed one without")
		}
		if got, _ := upgraderequest.ReadContainerRequest(w.data); got != nil {
			t.Fatalf("request.json written: %+v", got)
		}
	})
	t.Run("approval with the waiver replayed without it", func(t *testing.T) {
		w := newContainerWorld(t)
		w.setBackup(upgradecheck.Warn)
		reqID := requestID("a")
		_, err := w.fileOffsite(reqID, "", true)
		approvalID, _ := approvalOf(t, err)
		w.approve(t, approvalID)
		w.setBackup(upgradecheck.Pass)
		if _, err := w.fileOffsite(reqID, approvalID, false); err == nil {
			t.Fatal("an approval for an upgrade without an off-site copy filed one with")
		}
		if w.source.gets != 0 {
			t.Fatalf("mismatched approval triggered %d downloads", w.source.gets)
		}
	})
	t.Run("second approval binds the waiver", func(t *testing.T) {
		with := upgraderequests.ConfirmBinding("inst", "op_1", "upr_x", "0.51.0", "0.52.0", "a", "b", true)
		without := upgraderequests.ConfirmBinding("inst", "op_1", "upr_x", "0.51.0", "0.52.0", "a", "b", false)
		if !strings.Contains(with.Summary.Title, "No off-site copy") || strings.Contains(without.Summary.Title, "No off-site copy") {
			t.Fatalf("titles: %q / %q", with.Summary.Title, without.Summary.Title)
		}
		if get(with.Body.(jsvalue.Object), "withoutOffsiteBackup") != true || get(without.Body.(jsvalue.Object), "withoutOffsiteBackup") != nil {
			t.Fatalf("bodies: %v / %v", with.Body, without.Body)
		}
	})
}

// Behind by more than one, the next release is filed and the newest refused
// with its name, before any approval is asked for.
func TestContainerOffersTheNextRelease(t *testing.T) {
	w := newContainerWorld(t)
	w.setBackup(upgradecheck.Pass)
	judged := w.svc.Preflight
	path := func(versions ...string) {
		w.svc.Preflight = func(ctx context.Context) upgradecheck.Report {
			r := judged(ctx)
			r.Target.Version = "0.53.0"
			for _, v := range versions {
				r.Path = append(r.Path, upgradecheck.Step{PathStep: release.PathStep{Version: v}, RollbackSafe: true})
			}
			return r
		}
	}
	path("0.52.0", "0.53.0")
	_, err := w.svc.RequestWithOptions(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.53.0", requestID("a"), "", upgraderequests.RequestOptions{})
	if r := stateReason(t, err); r != "not-offered" || !strings.Contains(err.Error(), "upgrade to 0.52.0 first") {
		t.Fatalf("the newest: %q: %v", r, err)
	}
	if _, err := w.fileOffsite(requestID("a"), "", false); codeOf(err) != "STEP_UP_REQUIRED" {
		t.Fatalf("the next one: %v", err)
	}
	// Its own lines are judged, but a failed release check is not waited for.
	fail := func(id string) {
		before := w.svc.Preflight
		w.svc.Preflight = func(ctx context.Context) upgradecheck.Report {
			r := before(ctx)
			r.Lines = append(r.Lines, upgradecheck.Line{ID: id, Status: upgradecheck.Fail})
			return r
		}
	}
	fail(upgradecheck.LineReleaseCheck)
	if _, err := w.fileOffsite(requestID("a"), "", false); codeOf(err) != "STEP_UP_REQUIRED" {
		t.Fatalf("after a failed release check: %v", err)
	}
	fail(upgradecheck.LineRollbackSafe)
	_, err = w.fileOffsite(requestID("a"), "", false)
	if r := stateReason(t, err); r != "not-offered" {
		t.Fatalf("an irreversible next one: %q: %v", r, err)
	}
}
