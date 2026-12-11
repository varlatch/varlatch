// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

type containerFakeSource struct {
	files map[string][]byte
	gets  int
}

func (s *containerFakeSource) LatestVersion(context.Context, bool) (string, *time.Time, error) {
	return "", nil, release.ErrNotFound
}

func (s *containerFakeSource) Get(_ context.Context, version, asset string, _ int64) ([]byte, error) {
	s.gets++
	b, ok := s.files[version+"/"+asset]
	if !ok {
		return nil, release.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func containerReleaseFiles(t *testing.T, version, prevVersion string, schema, compatFrom int64) map[string][]byte {
	t.Helper()
	rev := release.LastTypeScriptRelease
	m, err := release.NewManifest(version, release.Declaration{
		SchemaVersion:  schema,
		CompatibleFrom: compatFrom,
		RollbackSafe:   true,
		Previous:       &release.Previous{Version: prevVersion, SchemaVersion: schema},
		ReversibleTo:   &rev,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cliBytes := []byte("#!/bin/sh\necho varlatch " + version + "\n")
	srvBytes := []byte("#!/bin/sh\necho varlatchd " + version + "\n")
	sum := func(name string, data []byte) string {
		h := sha256.Sum256(data)
		return fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	cliName := "varlatch-" + version + "-linux-amd64"
	srvName := "varlatchd-" + version + "-linux-amd64"
	sums := sum(release.ManifestAsset, manifestBytes) +
		sum(cliName, cliBytes) +
		sum(srvName, srvBytes)
	return map[string][]byte{
		version + "/SHA256SUMS":               []byte(sums),
		version + "/UNSIGNED":                 []byte("dev\n"),
		version + "/" + release.ManifestAsset: manifestBytes,
		version + "/" + cliName:               cliBytes,
		version + "/" + srvName:               srvBytes,
	}
}

type containerWorld struct {
	e      *env
	svc    *upgraderequests.Service
	me     signedIn
	key    *softKey
	data   string
	status *launcherchan.Status
	source *containerFakeSource
}

func newContainerWorld(t *testing.T) *containerWorld {
	t.Helper()
	e := newEnv(t)
	k := newSoftKey(t)
	data := t.TempDir()
	st := &launcherchan.Status{
		Healthy:  true,
		State:    "serving",
		Mode:     "managed",
		Unsigned: true,
		Record: &launcherchan.RecordSummary{
			Present:  true,
			Usable:   true,
			Current:  "0.51.0",
			Previous: "0.50.0",
		},
	}
	src := &containerFakeSource{files: containerReleaseFiles(t, "0.52.0", "0.51.0", 7, 7)}
	w := &containerWorld{e: e, key: k, me: e.dashboard(k), data: data, status: st, source: src}
	w.svc = &upgraderequests.Service{
		DataDir:       data,
		Version:       "0.51.0",
		SchemaVersion: 7,
		Arch:          "amd64",
		ContainerMode: true,
		LauncherStatus: func() *launcherchan.Status {
			return w.status
		},
		ReleaseSource: src,
		Writer:        &write.Writer{Store: e.store, Gates: write.NewGates()},
		Approvals:     e.svc,
		Installation:  func(context.Context) (string, error) { return "inst_test", nil },
		Preflight: func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{
				Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}},
				Lines: []upgradecheck.Line{
					{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass},
					{ID: upgradecheck.LineBackup, Status: upgradecheck.Pass},
				},
			}
		},
		ContainerPreflight: func(context.Context, string) []upgradecheck.Line {
			return []upgradecheck.Line{
				{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass},
				{ID: upgradecheck.LineBackup, Status: upgradecheck.Pass},
			}
		},
		Now: e.clock.now,
	}
	return w
}

func (w *containerWorld) req() auth.Requester { return auth.RequesterOf(w.me.principal) }

func (w *containerWorld) approve(t *testing.T, approvalID string) {
	t.Helper()
	o, err := w.e.svc.StartApproval(w.e.ctx, w.me.identityID, w.me.session.ID, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.e.svc.ApproveApproval(w.e.ctx, w.me.identityID, w.me.session.ID, approvalID, w.key.Assert(t, o, origin), "req_c"); err != nil {
		t.Fatal(err)
	}
}

func (w *containerWorld) askAndApprove(t *testing.T, kind, version, reqID string) string {
	t.Helper()
	_, err := w.svc.RequestWithKind(w.e.ctx, w.req(), kind, version, reqID, "")
	approvalID, _ := approvalOf(t, err)
	w.approve(t, approvalID)
	return approvalID
}

func (w *containerWorld) events(typ string) int {
	return w.e.count(`SELECT count(*) FROM audit_events WHERE event_type = ?`, typ)
}

// A container upgrade takes no read credential (a hosted-only host
// installation's): one sent is refused before anything else, and cleared.
func TestContainerRequestRefusesAReadCredential(t *testing.T) {
	w := newContainerWorld(t)
	secret := []byte("not-a-credential")
	_, err := w.svc.RequestWithOptions(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", requestID("a"), "",
		upgraderequests.RequestOptions{Credential: &upgraderequests.Supplied{Kind: upgraderequests.KindToken, Secret: secret}})
	if err == nil || !strings.Contains(err.Error(), "needs no read credential") {
		t.Fatalf("a read credential for a container: %v", err)
	}
	if strings.Trim(string(secret), "\x00") != "" {
		t.Fatalf("the credential was not cleared: %q", secret)
	}
}

func TestContainerRequestLifecycleOneAtATimeExpiryAndCancel(t *testing.T) {
	w := newContainerWorld(t)

	// Unapproved approval ID must NEVER trigger outbound download.
	reqID1 := requestID("a")
	_, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqID1, "")
	unapprovedID, _ := approvalOf(t, err)
	if _, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqID1, unapprovedID); err == nil {
		t.Fatal("unapproved approval succeeded")
	}
	if w.source.gets != 0 {
		t.Fatalf("unapproved request triggered %d outbound downloads", w.source.gets)
	}

	// Approve and file request 1 -> downloads into upgrade-staging/<id>/ and writes format-2 request.json.
	w.approve(t, unapprovedID)
	st, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqID1, unapprovedID)
	if err != nil {
		t.Fatalf("filing container request: %v", err)
	}
	if st.State != "waiting" || st.Request == nil || st.Request.ID != reqID1 || st.Request.Kind != upgraderequest.KindUpgrade {
		t.Fatalf("filed state: %+v", st)
	}
	onDisk, err := upgraderequest.ReadContainerRequest(w.data)
	if err != nil || onDisk == nil || onDisk.Format != upgraderequest.ContainerFormat || onDisk.StagingID == "" {
		t.Fatalf("request.json on disk: %+v %v", onDisk, err)
	}
	stagingDir := filepath.Join(w.data, upgraderequest.StagingDir, onDisk.StagingID)
	if _, err := os.Stat(filepath.Join(stagingDir, "varlatchd-0.52.0-linux-amd64")); err != nil {
		t.Fatalf("staged binary missing: %v", err)
	}
	if w.events(upgraderequests.RequestedEvent) != 1 {
		t.Fatalf("requested audit events = %d, want 1", w.events(upgraderequests.RequestedEvent))
	}

	// Only one request at a time.
	_, err = w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", requestID("b"), "")
	var de *domainerr.Error
	if !errors.As(err, &de) || de.Code != "STATE_CHANGED" {
		t.Fatalf("second concurrent request: %v", err)
	}

	// Cancel BEFORE claim removes request.json and staging dir, audits cancelled.
	cst, err := w.svc.Cancel(w.e.ctx, w.req(), reqID1)
	if err != nil || cst.Cancelled == nil || !*cst.Cancelled || cst.State != "cancelled" {
		t.Fatalf("cancel before claim: %+v %v", cst, err)
	}
	if r, err := upgraderequest.ReadContainerRequest(w.data); err != nil || r != nil {
		t.Fatalf("request.json still exists after cancel: %+v %v", r, err)
	}
	if _, err := os.Stat(stagingDir); !os.IsNotExist(err) {
		t.Fatalf("staging dir still exists after cancel: %v", err)
	}
	if w.events(upgraderequests.CancelledEvent) != 1 {
		t.Fatalf("cancelled audit events = %d, want 1", w.events(upgraderequests.CancelledEvent))
	}

	// Request 2: expires after 10 minutes via Pass().
	reqID2 := requestID("c")
	ap2 := w.askAndApprove(t, upgraderequest.KindUpgrade, "0.52.0", reqID2)
	if _, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqID2, ap2); err != nil {
		t.Fatalf("filing request 2: %v", err)
	}
	w.e.clock.add(upgraderequest.Lifetime)
	if err := w.svc.Pass(w.e.ctx); err != nil {
		t.Fatalf("Pass at expiry: %v", err)
	}
	st2, err := w.svc.Read(w.e.ctx)
	if err != nil || st2.State != "expired" {
		t.Fatalf("state after expiry = %+v %v", st2, err)
	}
	if r, err := upgraderequest.ReadContainerRequest(w.data); err != nil || r != nil {
		t.Fatalf("expired request.json not removed: %+v %v", r, err)
	}

	// Request 3: cancel AFTER claim (during verified/pre-flight backup) writes
	// cancel.json, while cancel AT stopping returns cancelled=false and audits
	// too-late.
	reqID3 := requestID("d")
	ap3 := w.askAndApprove(t, upgraderequest.KindUpgrade, "0.52.0", reqID3)
	if _, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqID3, ap3); err != nil {
		t.Fatalf("filing request 3: %v", err)
	}
	w.status.Operation = &launcherchan.OperationStatus{
		ID:        "op_3",
		Kind:      upgraderequest.KindUpgrade,
		RequestID: reqID3,
		From:      "0.51.0",
		To:        "0.52.0",
		Phase:     "verified",
	}
	cst3, err := w.svc.Cancel(w.e.ctx, w.req(), reqID3)
	if err != nil || cst3.Cancelled == nil || !*cst3.Cancelled {
		t.Fatalf("cancel during verified: %+v %v", cst3, err)
	}
	cancelPath := filepath.Join(w.data, upgraderequest.Dir, upgraderequest.CancelFile)
	cb, err := os.ReadFile(cancelPath)
	if err != nil {
		t.Fatalf("cancel.json after claim missing: %v", err)
	}
	if cm, err := upgraderequest.ParseCancelMarker(cb); err != nil || cm.RequestID != reqID3 {
		t.Fatalf("cancel.json after claim: %+v %v", cm, err)
	}

	// Now advance launcher to stopping: cancel must return cancelled=false and audit too-late.
	_ = upgraderequest.RemoveCancelMarker(w.data)
	w.status.Operation.Phase = "stopping"
	cstLate, err := w.svc.Cancel(w.e.ctx, w.req(), reqID3)
	if err != nil || cstLate.Cancelled == nil || *cstLate.Cancelled {
		t.Fatalf("cancel at stopping: %+v %v", cstLate, err)
	}
	if _, err := os.Stat(cancelPath); !os.IsNotExist(err) {
		t.Fatalf("cancel.json written at stopping: %v", err)
	}
	if w.events(upgraderequests.TooLateEvent) != 1 {
		t.Fatalf("cancel_too_late events = %d, want 1", w.events(upgraderequests.TooLateEvent))
	}

	// Launcher finishes with undone outcome -> Pass audits upgrade_undone once.
	w.status.Operation = nil
	w.status.LastOperation = &launcherchan.LastOperationSummary{
		ID:        "op_3",
		Kind:      upgraderequest.KindUpgrade,
		RequestID: reqID3,
		From:      "0.51.0",
		To:        "0.52.0",
		Outcome:   "undone",
		Reason:    "child failed health check",
	}
	for range 2 {
		if err := w.svc.Pass(w.e.ctx); err != nil {
			t.Fatalf("Pass after undone: %v", err)
		}
	}
	if w.events(upgraderequests.UndoneEvent) != 1 {
		t.Fatalf("undone audit events = %d, want 1", w.events(upgraderequests.UndoneEvent))
	}
	stDone, err := w.svc.Read(w.e.ctx)
	if err != nil || stDone.State != "undone" || !strings.Contains(stDone.ReasonDetail, "health check") {
		t.Fatalf("state after undone: %+v %v", stDone, err)
	}

	// Fast-path rollback request writes format-2 kind=rollback with no staging dir needed.
	reqID4 := requestID("e")
	ap4 := w.askAndApprove(t, upgraderequest.KindRollback, "", reqID4)
	stRB, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindRollback, "", reqID4, ap4)
	if err != nil || stRB.Request == nil || stRB.Request.Kind != upgraderequest.KindRollback || stRB.Request.Version != "0.50.0" {
		t.Fatalf("rollback request: %+v %v", stRB, err)
	}
	rbDisk, err := upgraderequest.ReadContainerRequest(w.data)
	if err != nil || rbDisk == nil || rbDisk.Kind != upgraderequest.KindRollback || rbDisk.StagingID != "" {
		t.Fatalf("rollback request.json on disk: %+v %v", rbDisk, err)
	}
}

func TestContainerUpgradeIrreversibleTwoApprovalsAndRollbackRefusal(t *testing.T) {
	w := newContainerWorld(t)

	// Make the staged release irreversible (schema 8, compatibleFrom 8, rollbackSafe false).
	w.source.files = makeIrreversibleReleaseFiles(t, "0.52.0", "0.51.0", 7, 8, 8)
	// Without matching ACCEPT, staging refuses and audits upgrade_refused.
	reqNoAccept := requestID("f")
	apNoAccept := w.askAndApprove(t, upgraderequest.KindUpgrade, "0.52.0", reqNoAccept)
	if _, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqNoAccept, apNoAccept); err == nil || !strings.Contains(err.Error(), "VARLATCH_RELEASES_ACCEPT=0.52.0") {
		t.Fatalf("expected irreversible refusal without ACCEPT, got: %v", err)
	}
	if w.events(upgraderequests.RefusedEvent) != 1 {
		t.Fatalf("expected 1 upgrade_refused event, got %d", w.events(upgraderequests.RefusedEvent))
	}

	// Now arm VARLATCH_RELEASES_ACCEPT=0.52.0 in launcher status.
	w.status.Accept = &launcherchan.AcceptStatus{
		Version: "0.52.0",
		Valid:   true,
		Used:    false,
	}
	reqIrr := requestID("g")
	ap1 := w.askAndApprove(t, upgraderequest.KindUpgrade, "0.52.0", reqIrr)
	stFiled, err := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindUpgrade, "0.52.0", reqIrr, ap1)
	if err != nil || stFiled.Request == nil || stFiled.Request.Class != "irreversible" {
		t.Fatalf("filing irreversible request: %+v %v", stFiled, err)
	}

	// Launcher claims, runs pre-flight backup, and enters awaiting-approval.
	fromDigest := strings.Repeat("a", 64)
	toDigest := strings.Repeat("b", 64)
	w.status.Operation = &launcherchan.OperationStatus{
		ID:                  "op_irr_1",
		Kind:                upgraderequest.KindUpgrade,
		Class:               "irreversible",
		RequestID:           reqIrr,
		From:                "0.51.0",
		To:                  "0.52.0",
		Phase:               "awaiting-approval",
		SnapshotArchiveID:   "arc_pre_1",
		FromDigest:          fromDigest,
		ToDigest:            toDigest,
		IrreversibleReasons: []string{"0.52.0 does not declare itself rollback-safe for 0.51.0"},
		ApprovalDeadline:    w.e.clock.now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}

	stWait, err := w.svc.Read(w.e.ctx)
	if err != nil || stWait.State != "awaiting-approval" || stWait.OperationID != "op_irr_1" || stWait.FromDigest != fromDigest || stWait.ToDigest != toDigest {
		t.Fatalf("awaiting-approval state: %+v %v", stWait, err)
	}

	// Confirm without approval returns STEP_UP_REQUIRED with backup restore warning.
	_, err = w.svc.Confirm(w.e.ctx, w.req(), reqIrr, "")
	var de *domainerr.Error
	if !errors.As(err, &de) || de.Code != "STEP_UP_REQUIRED" {
		t.Fatalf("confirm without approval: want STEP_UP_REQUIRED, got %v", err)
	}
	ap2, _ := approvalOf(t, err)
	w.approve(t, ap2)

	// Confirm with second passkey approval writes confirm.json and audits installation.upgrade_confirmed.
	if _, err := w.svc.Confirm(w.e.ctx, w.req(), reqIrr, ap2); err != nil {
		t.Fatalf("Confirm with second approval: %v", err)
	}
	if w.events(upgraderequests.ConfirmedEvent) != 1 {
		t.Fatalf("confirmed audit events = %d, want 1", w.events(upgraderequests.ConfirmedEvent))
	}
	confirmPath := filepath.Join(w.data, upgraderequest.Dir, upgraderequest.ConfirmFile)
	cb, err := os.ReadFile(confirmPath)
	if err != nil {
		t.Fatalf("reading confirm.json: %v", err)
	}
	if cm, err := upgraderequest.ParseConfirmMarker(cb); err != nil || cm.OperationID != "op_irr_1" || cm.FromDigest != fromDigest || cm.ToDigest != toDigest {
		t.Fatalf("confirm.json on disk: %+v %v", cm, err)
	}

	// Repeating Confirm for the same operation is refused (consumed once).
	if _, err := w.svc.Confirm(w.e.ctx, w.req(), reqIrr, ap2); err == nil || !strings.Contains(err.Error(), "already been confirmed") {
		t.Fatalf("second Confirm should be refused, got: %v", err)
	}

	// Simulate committed irreversible upgrade with PreviousSnapshot recorded.
	w.status.Operation = nil
	w.status.LastOperation = &launcherchan.LastOperationSummary{
		ID:                "op_irr_1",
		Kind:              upgraderequest.KindUpgrade,
		Class:             "irreversible",
		RequestID:         reqIrr,
		From:              "0.51.0",
		To:                "0.52.0",
		Outcome:           "committed",
		AcceptVersion:     "0.52.0",
		SnapshotArchiveID: "arc_pre_1",
		SnapshotSHA256:    strings.Repeat("c", 64),
		SnapshotPath:      "snapshots/op_irr_1/snapshot.vltbak",
	}
	w.status.Record.Current = "0.52.0"
	w.status.Record.Previous = "0.51.0"
	w.status.Record.PreviousSnapshot = &launcherchan.PreviousSnapshotSummary{
		OperationID: "op_irr_1",
		ArchiveID:   "arc_pre_1",
		SHA256:      strings.Repeat("c", 64),
		Path:        "snapshots/op_irr_1/snapshot.vltbak",
		Class:       "irreversible",
	}
	if err := w.svc.Pass(w.e.ctx); err != nil {
		t.Fatalf("Pass after commit: %v", err)
	}
	// confirm.json should be cleaned up once final.
	if _, err := os.Stat(confirmPath); !os.IsNotExist(err) {
		t.Fatalf("expected confirm.json removed after commit, got err %v", err)
	}

	// Rollback request after irreversible upgrade refuses and names snapshot + restore steps, and audits upgrade_refused.
	reqRB := requestID("h")
	_, err = w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindRollback, "", reqRB, "")
	if err == nil {
		t.Fatal("expected rollback refusal after irreversible upgrade")
	}
	for _, want := range []string{
		"arc_pre_1",
		strings.Repeat("c", 64),
		"snapshots/op_irr_1/snapshot.vltbak",
		"stop the container",
		"docker run",
		"-v varlatch-runtime:/var/lib/varlatch-runtime",
		"launcher restore op_irr_1",
		"varlatchd admin restore resume",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("rollback refusal missing %q: %v", want, err)
		}
	}
	for _, bad := range []string{"--archive", "docker exec", ".vlbk"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("rollback refusal unexpectedly contains %q: %v", bad, err)
		}
	}
	// Empty Path falls back to snapshots/<operationId>/snapshot.vltbak.
	w.status.Record.PreviousSnapshot.Path = ""
	_, errFallback := w.svc.RequestWithKind(w.e.ctx, w.req(), upgraderequest.KindRollback, "", requestID("i"), "")
	if errFallback == nil || !strings.Contains(errFallback.Error(), "snapshots/op_irr_1/snapshot.vltbak") || !strings.Contains(errFallback.Error(), "launcher restore op_irr_1") {
		t.Fatalf("empty-path rollback refusal fallback: %v", errFallback)
	}
	if w.events(upgraderequests.RefusedEvent) != 3 {
		t.Fatalf("expected 3 upgrade_refused events (accept + 2 rollbacks), got %d", w.events(upgraderequests.RefusedEvent))
	}
}

func makeIrreversibleReleaseFiles(t *testing.T, version, prevVersion string, prevSchema, schema, compatFrom int64) map[string][]byte {
	t.Helper()
	rev := release.LastTypeScriptRelease
	m, err := release.NewManifest(version, release.Declaration{
		SchemaVersion:  schema,
		CompatibleFrom: compatFrom,
		RollbackSafe:   false,
		Previous:       &release.Previous{Version: prevVersion, SchemaVersion: prevSchema},
		ReversibleTo:   &rev,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cliBytes := []byte("#!/bin/sh\necho varlatch " + version + "\n")
	srvBytes := []byte("#!/bin/sh\necho varlatchd " + version + "\n")
	sum := func(name string, data []byte) string {
		h := sha256.Sum256(data)
		return fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	cliName := "varlatch-" + version + "-linux-amd64"
	srvName := "varlatchd-" + version + "-linux-amd64"
	sums := sum(release.ManifestAsset, manifestBytes) +
		sum(cliName, cliBytes) +
		sum(srvName, srvBytes)
	return map[string][]byte{
		version + "/SHA256SUMS":               []byte(sums),
		version + "/UNSIGNED":                 []byte("dev\n"),
		version + "/" + release.ManifestAsset: manifestBytes,
		version + "/" + cliName:               cliBytes,
		version + "/" + srvName:               srvBytes,
	}
}
