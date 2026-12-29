// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

// The web upgrade's routes (ADR-0065 phase 2): not there without the
// service (the image); with it, /v1/meta lists installation.upgrade, an
// Installation Admin reads the state (no-store), only a dashboard session
// files a request, which always asks for a step-up approval first, and a
// cancel names the last request.
func TestUpgradeRequestRoutes(t *testing.T) {
	bare, _, _, _, tb := newTestServerAuth(t, nil)
	if w := do(bare, "GET", "/v1/installation/upgrade-request", "", map[string]string{"Authorization": "Bearer " + tb.tokens["valid"]}); w.Code != 404 {
		t.Fatalf("without the service: %d %s", w.Code, w.Body.String())
	}
	if caps := metaCapabilities(t, bare); slices.Contains(caps, "installation.upgrade") {
		t.Fatal("installation.upgrade listed without the service")
	}

	svc := &upgraderequests.Service{DataDir: t.TempDir(), ConfigDir: t.TempDir(), Version: "0.51.0",
		Installation: func(context.Context) (string, error) { return "inst_test", nil },
		Preflight: func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}},
				Lines: []upgradecheck.Line{{ID: upgradecheck.LineHelper, Status: upgradecheck.Pass}}}
		}}
	s, _, _, _, ta := newTestServerAuth(t, func(o *Options) { o.UpgradeRequests = svc })
	svc.Writer, svc.Approvals = &write.Writer{Store: ta.store, Gates: write.NewGates()}, ta.svc
	if caps := metaCapabilities(t, s); !slices.Contains(caps, "installation.upgrade") {
		t.Fatalf("installation.upgrade not listed: %v", caps)
	}
	cli := map[string]string{"Authorization": "Bearer " + ta.tokens["valid"], "Content-Type": "application/json"}
	w := do(s, "GET", "/v1/installation/upgrade-request", "", cli)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"state":"none"`) {
		t.Fatalf("GET: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	body := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("a", 26) + `"}`
	if w := do(s, "POST", "/v1/installation/upgrade-request", body, cli); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
		t.Fatalf("from the CLI: %d %s", w.Code, w.Body.String())
	}
	browser := map[string]string{"Authorization": "Bearer " + ta.tokens["browser"], "Content-Type": "application/json", "Origin": "http://127.0.0.1:8686"}
	w = do(s, "POST", "/v1/installation/upgrade-request", body, browser)
	var e envelope
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	if w.Code != 403 || e.Error.Code != "STEP_UP_REQUIRED" || !strings.Contains(w.Body.String(), `"operation":"installation.upgrade"`) {
		t.Fatalf("the step-up: %d %s", w.Code, w.Body.String())
	}
	if w := do(s, "POST", "/v1/installation/upgrade-request", `{"version":"0.52.0","requestId":"upr_x"}`, browser); w.Code != 422 {
		t.Fatalf("a bad request id: %d %s", w.Code, w.Body.String())
	}
	if w := do(s, "POST", "/v1/installation/upgrade-request/upr_"+strings.Repeat("a", 26)+"/cancel", "", cli); w.Code != 404 {
		t.Fatalf("cancel of no request: %d %s", w.Code, w.Body.String())
	}
}

// Container mode authz (ADR-0076): pinned containers return 404 and omit
// installation.upgrade; managed containers allow only human Installation Admins
// with passkey approval (browser for upgrade only; CLI for upgrade and
// fast-path rollback), refusing non-admins, agent-run, and machine credentials.
func TestContainerUpgradeRequestAuthz(t *testing.T) {
	status := &launcherchan.Status{
		Mode: "pinned",
	}
	svc := &upgraderequests.Service{
		DataDir:       t.TempDir(),
		Version:       "0.51.0",
		ContainerMode: true,
		LauncherStatus: func() *launcherchan.Status {
			return status
		},
		Installation: func(context.Context) (string, error) { return "inst_test", nil },
		Preflight: func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{
				Target: &release.Target{Version: "0.52.0", Verified: &release.VerifiedTarget{}},
				Lines:  []upgradecheck.Line{{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass}},
			}
		},
		ContainerPreflight: func(context.Context, string) []upgradecheck.Line {
			return []upgradecheck.Line{{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass}}
		},
	}
	s, _, _, _, ta := newTestServerAuth(t, func(o *Options) { o.UpgradeRequests = svc })
	svc.Writer, svc.Approvals = &write.Writer{Store: ta.store, Gates: write.NewGates()}, ta.svc

	// Add a non-admin human credential and a machine credential.
	var nonAdminToken, machineToken string
	err := ta.store.Write(context.Background(), func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := q.InsertHumanIdentity(context.Background(), query.InsertHumanIdentityParams{
			ID: "idn_nonadmin", Name: "Member", InstallationAdmin: false, CreatedAt: 1,
		}); err != nil {
			return err
		}
		issuedHuman, err := auth.IssueCredential(context.Background(), tx, 1, auth.Issue{IdentityID: "idn_nonadmin", Kind: auth.KindCLI})
		if err != nil {
			return err
		}
		nonAdminToken = issuedHuman.Token
		issuedMach, err := auth.IssueCredential(context.Background(), tx, 1, auth.Issue{IdentityID: "idn_parity", Kind: auth.KindService})
		if err != nil {
			return err
		}
		machineToken = issuedMach.Token
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	cliHdr := map[string]string{"Authorization": "Bearer " + ta.tokens["valid"], "Content-Type": "application/json"}
	browserHdr := map[string]string{"Authorization": "Bearer " + ta.tokens["browser"], "Content-Type": "application/json"}
	agentHdr := map[string]string{"Authorization": "Bearer " + ta.tokens["agent-run"], "Content-Type": "application/json"}
	nonAdminHdr := map[string]string{"Authorization": "Bearer " + nonAdminToken, "Content-Type": "application/json"}
	machineHdr := map[string]string{"Authorization": "Bearer " + machineToken, "Content-Type": "application/json"}

	// Pinned mode: capability absent and routes return 404.
	if caps := metaCapabilities(t, s); slices.Contains(caps, "installation.upgrade") {
		t.Fatalf("installation.upgrade listed in pinned mode: %v", caps)
	}
	if w := do(s, "GET", "/v1/installation/upgrade-request", "", cliHdr); w.Code != 404 {
		t.Fatalf("pinned GET: %d %s", w.Code, w.Body.String())
	}

	// Switch to managed mode with usable record.
	status = &launcherchan.Status{
		Mode: "managed",
		Record: &launcherchan.RecordSummary{
			Present:  true,
			Usable:   true,
			Current:  "0.51.0",
			Previous: "0.50.0",
		},
	}
	if caps := metaCapabilities(t, s); !slices.Contains(caps, "installation.upgrade") {
		t.Fatalf("installation.upgrade missing in managed mode: %v", caps)
	}

	upgradeBody := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("b", 26) + `"}`
	rollbackBody := `{"kind":"rollback","requestId":"upr_` + strings.Repeat("c", 26) + `"}`

	// Non-admin, agent-run, and machine credentials are all refused.
	for name, hdr := range map[string]map[string]string{
		"non-admin": nonAdminHdr,
		"agent-run": agentHdr,
		"machine":   machineHdr,
	} {
		if w := do(s, "POST", "/v1/installation/upgrade-request", upgradeBody, hdr); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
			t.Errorf("%s POST upgrade: got %d %s, want 403 PERMISSION_DENIED", name, w.Code, w.Body.String())
		}
	}

	// Browser admin: upgrade requires passkey step-up, rollback is refused (CLI only).
	var e envelope
	if w := do(s, "POST", "/v1/installation/upgrade-request", upgradeBody, browserHdr); w.Code != 403 {
		t.Fatalf("browser upgrade: %d %s", w.Code, w.Body.String())
	} else {
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if e.Error.Code != "STEP_UP_REQUIRED" {
			t.Errorf("browser upgrade code = %q, want STEP_UP_REQUIRED", e.Error.Code)
		}
	}
	if w := do(s, "POST", "/v1/installation/upgrade-request", rollbackBody, browserHdr); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
		t.Errorf("browser rollback: got %d %s, want 403 PERMISSION_DENIED", w.Code, w.Body.String())
	}

	// CLI human admin: both upgrade and rollback require passkey step-up.
	if w := do(s, "POST", "/v1/installation/upgrade-request", upgradeBody, cliHdr); w.Code != 403 {
		t.Fatalf("cli upgrade: %d %s", w.Code, w.Body.String())
	} else {
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if e.Error.Code != "STEP_UP_REQUIRED" || !strings.Contains(w.Body.String(), `"operation":"installation.upgrade"`) {
			t.Errorf("cli upgrade step-up: %s", w.Body.String())
		}
	}
	if w := do(s, "POST", "/v1/installation/upgrade-request", rollbackBody, cliHdr); w.Code != 403 {
		t.Fatalf("cli rollback: %d %s", w.Code, w.Body.String())
	} else {
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if e.Error.Code != "STEP_UP_REQUIRED" || !strings.Contains(w.Body.String(), `"operation":"installation.upgrade"`) || !strings.Contains(w.Body.String(), "Roll back Varlatch from 0.51.0 to 0.50.0") {
			t.Errorf("cli rollback step-up: %s", w.Body.String())
		}
	}

	// Confirm route authz: refuses non-admin, agent-run, and machine credentials.
	confirmPath := "/v1/installation/upgrade-request/upr_" + strings.Repeat("b", 26) + "/confirm"
	for name, hdr := range map[string]map[string]string{
		"non-admin": nonAdminHdr,
		"agent-run": agentHdr,
		"machine":   machineHdr,
	} {
		if w := do(s, "POST", confirmPath, "", hdr); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
			t.Errorf("%s POST confirm: got %d %s, want 403 PERMISSION_DENIED", name, w.Code, w.Body.String())
		}
	}

	// Offline upload route authz & step-up: same authz as upgrade-request
	// (human Installation Admin on dashboard or CLI, passkey step-up bound to
	// version + requestId + sumsSha256).
	uploadPath := "/v1/installation/upgrade-request/upload?version=0.52.0&requestId=upr_" + strings.Repeat("c", 26) + "&sumsSha256=" + strings.Repeat("a", 64)
	emptyMultipart := "--empty--\r\n"
	withMP := func(base map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		// Set last: the credential headers may carry a JSON Content-Type.
		out["Content-Type"] = "multipart/form-data; boundary=empty"
		return out
	}
	for name, hdr := range map[string]map[string]string{
		"non-admin": withMP(nonAdminHdr),
		"agent-run": withMP(agentHdr),
		"machine":   withMP(machineHdr),
	} {
		if w := do(s, "POST", uploadPath, emptyMultipart, hdr); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
			t.Errorf("%s POST upload: got %d %s, want 403 PERMISSION_DENIED", name, w.Code, w.Body.String())
		}
	}
	if w := do(s, "POST", uploadPath, emptyMultipart, withMP(cliHdr)); w.Code != 403 {
		t.Fatalf("cli upload step-up: %d %s", w.Code, w.Body.String())
	} else {
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if e.Error.Code != "STEP_UP_REQUIRED" || !strings.Contains(w.Body.String(), `"operation":"installation.upgrade"`) || !strings.Contains(w.Body.String(), "Upload and upgrade Varlatch from 0.51.0 to 0.52.0") {
			t.Errorf("cli upload step-up body: %s", w.Body.String())
		}
	}
}

// A plan of several upgrades: listed and served in a managed container, and on
// a systemd host for its dashboard only,
// asked for by a person who is an Installation Admin, with a step-up
// approval, and cancelled by its id.
func TestUpgradePlanRoutes(t *testing.T) {
	status := &launcherchan.Status{Mode: "pinned"}
	pass := []upgradecheck.Line{{ID: upgradecheck.LineLauncher, Status: upgradecheck.Pass}}
	together := []release.PathStep{{Version: "0.52.0", SumsSHA256: strings.Repeat("a", 64)}, {Version: "0.53.0", SumsSHA256: strings.Repeat("b", 64)}}
	svc := &upgraderequests.Service{DataDir: t.TempDir(), Version: "0.51.0", ContainerMode: true,
		LauncherStatus: func() *launcherchan.Status { return status },
		Installation:   func(context.Context) (string, error) { return "inst_test", nil },
		Preflight: func(context.Context) upgradecheck.Report {
			return upgradecheck.Report{Target: &release.Target{Version: "0.53.0", Verified: &release.VerifiedTarget{}}, Lines: pass, Together: together,
				Path: []upgradecheck.Step{{PathStep: together[0], RollbackSafe: true}, {PathStep: together[1], RollbackSafe: true}}}
		},
		ContainerPreflight: func(context.Context, string) []upgradecheck.Line { return pass }}
	s, _, _, _, ta := newTestServerAuth(t, func(o *Options) { o.UpgradeRequests = svc })
	svc.Writer, svc.Approvals = &write.Writer{Store: ta.store, Gates: write.NewGates()}, ta.svc
	const path = "/v1/installation/upgrade-plan"
	id := "upl_" + strings.Repeat("a", 26)
	body := `{"planId":"` + id + `","versions":["0.52.0","0.53.0"]}`
	as := func(who string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + ta.tokens[who], "Content-Type": "application/json"}
	}
	if w := do(s, "POST", path, body, as("valid")); w.Code != 404 || slices.Contains(metaCapabilities(t, s), "installation.upgrade-plan") {
		t.Fatalf("a pinned container: %d %s", w.Code, w.Body.String())
	}
	status = &launcherchan.Status{Mode: "managed", Record: &launcherchan.RecordSummary{Present: true, Usable: true}}
	if !slices.Contains(metaCapabilities(t, s), "installation.upgrade-plan") {
		t.Fatal("installation.upgrade-plan not listed")
	}
	if w := do(s, "POST", path, body, as("agent-run")); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
		t.Fatalf("an agent run: %d %s", w.Code, w.Body.String())
	}
	for _, who := range []string{"valid", "browser"} {
		w := do(s, "POST", path, body, as(who))
		if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), "STEP_UP_REQUIRED") || !strings.Contains(w.Body.String(), "in 2 steps") {
			t.Fatalf("%s: %d %s", who, w.Code, w.Body.String())
		}
	}
	for _, bad := range []string{`{}`, `{"planId":"upl_x","versions":["0.52.0","0.53.0"]}`, `{"planId":"` + id + `","versions":["0.52.0"]}`} {
		if w := do(s, "POST", path, bad, as("valid")); w.Code != 422 {
			t.Errorf("%s: %d %s", bad, w.Code, w.Body.String())
		}
	}
	if w := do(s, "POST", path+"/"+id+"/cancel", "", as("valid")); w.Code != 404 {
		t.Fatalf("cancel of no plan: %d %s", w.Code, w.Body.String())
	}

	svc.ContainerMode = false
	if slices.Contains(metaCapabilities(t, s), "installation.upgrade-plan") {
		t.Fatal("listed on a host that cannot verify a release")
	}
	svc.VerifiedSums = func(_ context.Context, v string) (string, error) { return together[0].SumsSHA256, nil }
	if !slices.Contains(metaCapabilities(t, s), "installation.upgrade-plan") {
		t.Fatal("installation.upgrade-plan not listed on a host")
	}
	if w := do(s, "POST", path, body, as("valid")); w.Code != 403 || !strings.Contains(w.Body.String(), "PERMISSION_DENIED") {
		t.Fatalf("a CLI credential on a host: %d %s", w.Code, w.Body.String())
	}
	if w := do(s, "POST", path, body, as("browser")); w.Code != 403 || !strings.Contains(w.Body.String(), "STEP_UP_REQUIRED") {
		t.Fatalf("the dashboard on a host: %d %s", w.Code, w.Body.String())
	}
}
