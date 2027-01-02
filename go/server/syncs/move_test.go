// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/contracts"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/freeze"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/security"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/write"
)

// Moving an app in, the plan: one protected effect that reads a Coolify
// application with GETs only, stages a sealed record, and creates nothing
// else. The fake Coolify records every request; each test checks the exact
// list and that nothing but GETs was sent.

const (
	moveApp     = "app-uuid-1"
	moveProject = "prj_move"
	// Values only the fake Coolify holds: none may appear in anything
	// varlatchd answers, stores in the clear or audits.
	secretOne = "s3cr3t-one-value"
	secretTwo = "s3cr3t-two ${HOST} value"
)

type fakeCoolify struct {
	mu      sync.Mutex
	app     string // the application's uuid; moveApp when empty
	name    string // what Coolify calls it; "web" when empty
	apps    string // the listing of applications, "" for none
	version string
	envs    string
	status  map[string][]int // path -> statuses to answer first
	seen    []string
	block   chan struct{}
	reached chan struct{}
	blockOn string // the path suffix that blocks; "/envs" when empty
	// blockMethod, when set, is the only method that blocks.
	blockMethod string
	refuse      string // a path suffix the outbound policy refuses at connect time
}

func (f *fakeCoolify) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	path := r.URL.RequestURI()
	f.seen = append(f.seen, r.Method+" "+path)
	block, reached := f.block, f.reached
	status := 200
	// A status for the method and path ("PATCH /api/…") comes first.
	if list := f.status[r.Method+" "+path]; len(list) > 0 {
		status, f.status[r.Method+" "+path] = list[0], list[1:]
	} else if list := f.status[path]; len(list) > 0 {
		status, f.status[path] = list[0], list[1:]
	}
	version, envs, app, name, apps, blockOn, refuse := f.version, f.envs, f.app, f.name, f.apps, f.blockOn, f.refuse
	if f.blockMethod != "" && f.blockMethod != r.Method {
		block = nil
	}
	f.mu.Unlock()
	if refuse != "" && strings.HasSuffix(path, refuse) {
		return nil, &outbound.RefusedError{Reason: outbound.PrivateAddress, Destination: outbound.Destination{Scheme: "https", Host: r.URL.Host, Port: 443}, Addresses: []string{"10.1.2.3"}}
	}
	if app == "" {
		app = moveApp
	}
	if name == "" {
		name = "web"
	}
	if blockOn == "" {
		blockOn = "/envs"
	}
	if block != nil && strings.HasSuffix(path, blockOn) {
		select {
		case reached <- struct{}{}:
		default:
		}
		select {
		case <-block:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	body := ""
	switch {
	case path == "/api/v1/version":
		body = version
	case path == "/api/v1/applications/"+app:
		body = `{"uuid":"` + app + `","name":` + string(jsvalue.Stringify(name)) + `}`
	case path == "/api/v1/applications" && apps != "":
		body = apps
	case path == "/api/v1/applications/"+app+"/envs":
		body = envs
	default:
		status = 404
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (f *fakeCoolify) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

func envRow(key, extra string) string {
	return `{"uuid":"u-` + key + `","key":"` + key + `","is_preview":false,"is_literal":true,"is_multiline":true,"is_buildtime":true,"is_runtime":true,"is_shown_once":false` + extra + `}`
}

// richEnvs has a row for every state and form the rules tell apart.
var richEnvs = "[" + strings.Join([]string{
	envRow("API_KEY", `,"value":"`+secretOne+`"`),
	envRow("TEMPLATE", `,"value":"`+secretTwo+`","is_buildtime":false`),
	envRow("BUILD_ONLY", `,"value":"b","is_runtime":false`),
	envRow("DEFAULT_FORM", `,"value":"plain","is_literal":false,"is_multiline":false`),
	envRow("DEFAULT_QUOTE", `,"value":"it's","is_literal":false,"is_multiline":false`),
	envRow("HALF_FORM", `,"value":"x","is_multiline":false`),
	envRow("NEITHER", `,"value":"x","is_buildtime":false,"is_runtime":false`),
	envRow("EMPTY", `,"value":""`),
	envRow("NULLED", `,"value":null`),
	envRow("WITHHELD", ``),
	`{"uuid":"u-L","key":"LOCKED","is_preview":false,"is_shown_once":true}`,
	envRow("SERVICE_FQDN_WEB", `,"value":"x"`),
	envRow("COOLIFY_URL", `,"value":"x"`),
	envRow("lower_case", `,"value":"x"`),
	envRow("TRAILING", `,"value":"x "`),
	envRow("PLAIN_BY_CONTRACT", `,"value":"x"`),
	envRow("API_KEY", `,"value":"preview-copy","is_preview":true`),
}, ",") + "]"

func newMoveWorld(t *testing.T, envs string) (*world, *fakeCoolify, string) {
	t.Helper()
	wd := newWorld(t)
	f := &fakeCoolify{version: `"4.7.10"`, envs: envs, status: map[string][]int{}}
	syncs.UseClient(wd.s, &http.Client{Transport: f})
	wd.exec(`INSERT INTO projects (id, organization_id, slug, name, contract_authority) VALUES (?, ?, 'web', 'Web', 'managed')`, moveProject, wd.org.ID)
	c, _, err := wd.s.Create(context.Background(), syncs.Request{Principal: alice, RequestID: "req_c"}, wd.org,
		syncs.CreateInput{Platform: "coolify", BaseIdentity: "https://coolify.example", Name: "Coolify", Credential: "coolify-test-token"})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.seen = nil
	f.mu.Unlock()
	return wd, f, c.ID
}

func (wd *world) plan(who string, connectionID string) (jsvalue.Object, error) {
	p := alice
	if who == "bob" {
		p = bob
	}
	out, _, err := wd.s.PlanMove(context.Background(), syncs.Request{Principal: p, RequestID: "req_m"}, wd.org, syncs.MoveInput{
		ProjectID: moveProject, ConnectionID: connectionID, ApplicationUUID: moveApp, EnvironmentName: "production", EnvironmentTier: "production",
	})
	return out, err
}

var planRequests = []string{"GET /api/v1/version", "GET /api/v1/applications/" + moveApp, "GET /api/v1/applications/" + moveApp + "/envs"}

// nothingElse checks the plan created nothing outside its record: no
// environment, no value, no Target, no ledger row.
func (wd *world) nothingElse(t *testing.T) {
	t.Helper()
	for _, table := range []string{"environments", "env_values", "value_versions", "sync_targets", "sync_ledger"} {
		if n := wd.count(`SELECT count(*) FROM ` + table); n != 0 {
			t.Errorf("%d rows in %s", n, table)
		}
	}
}

func onlyGETs(t *testing.T, f *fakeCoolify) {
	t.Helper()
	for _, r := range f.requests() {
		if !strings.HasPrefix(r, "GET ") || strings.Contains(r, "/start") || strings.Contains(r, "/restart") || strings.Contains(r, "/deploy") {
			t.Errorf("sent %s", r)
		}
	}
}

func TestPlanStagesTheAdoptableRowsAndOnlyReads(t *testing.T) {
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	ctx := context.Background()
	rev, _, err := contracts.Push(ctx, wd.w, alice, wd.org.ID, moveProject, jsvalue.Object{{Key: "schemaVersion", Value: 1.0}, {Key: "items", Value: []any{
		jsvalue.Object{{Key: "name", Value: "PLAIN_BY_CONTRACT"}, {Key: "required", Value: jsvalue.Object{{Key: "kind", Value: "always"}}}, {Key: "sensitive", Value: false}, {Key: "type", Value: "string"}},
		jsvalue.Object{{Key: "name", Value: "API_KEY"}, {Key: "required", Value: jsvalue.Object{{Key: "kind", Value: "always"}}}, {Key: "sensitive", Value: true}, {Key: "type", Value: "string"}},
	}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := contracts.Activate(ctx, wd.w, alice, wd.org.ID, moveProject, rev.ID); err != nil {
		t.Fatal(err)
	}
	out, err := wd.plan("alice", connectionID)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.requests(); !slices.Equal(got, planRequests) {
		t.Fatalf("requests %v, want %v", got, planRequests)
	}
	onlyGETs(t, f)
	wd.nothingElse(t)

	answer := string(jsvalue.Stringify(out))
	reasons := map[string]string{}
	rows, _ := out.Get("rows")
	for _, r := range rows.([]any) {
		o := r.(jsvalue.Object)
		name, _ := o.Get("name")
		outcome, _ := o.Get("outcome")
		reason, _ := o.Get("reason")
		if outcome == "adoptable" {
			form, _ := o.Get("form")
			exposure, _ := o.Get("exposure")
			reasons[name.(string)] = "adoptable:" + form.(string) + ":" + exposure.(string)
		} else {
			reasons[name.(string)] = reason.(string)
		}
	}
	want := map[string]string{
		"API_KEY": "adoptable:literal:both", "TEMPLATE": "adoptable:literal:runtime-only", "BUILD_ONLY": "adoptable:literal:build-only",
		"DEFAULT_FORM": "adoptable:default:both", "DEFAULT_QUOTE": "value-rule", "HALF_FORM": "other-form", "NEITHER": "other-form",
		"EMPTY": "empty", "NULLED": "null", "WITHHELD": "withheld", "LOCKED": "locked", "SERVICE_FQDN_WEB": "coolify-owned",
		"COOLIFY_URL": "coolify-owned", "lower_case": "invalid-name", "TRAILING": "value-rule", "PLAIN_BY_CONTRACT": "contract-plain",
	}
	for name, w := range want {
		if reasons[name] != w {
			t.Errorf("%s: %q, want %q", name, reasons[name], w)
		}
	}
	if len(reasons) != len(want) {
		t.Errorf("rows %v", reasons)
	}
	if p, _ := out.Get("previewRows"); p != 1 {
		t.Errorf("preview rows %v", p)
	}
	options, _ := out.Get("options")
	if s := string(jsvalue.Stringify(options)); s != `{"platformExpands":["DEFAULT_FORM"],"runtimeOnly":["TEMPLATE"],"buildOnly":["BUILD_ONLY"]}` {
		t.Errorf("options %s", s)
	}

	// The record: staged, sealed, bound to the Organization, the move and
	// the destination; no value in the clear anywhere.
	var id, plan, staged, safety, fps, binding, canonical string
	if err := wd.store.Reader().QueryRow(`SELECT id, plan, staged_ciphertext, safety_ciphertext, row_fingerprints, binding, canonical_destination FROM sync_moves WHERE state = 'staged'`).
		Scan(&id, &plan, &staged, &safety, &fps, &binding, &canonical); err != nil {
		t.Fatal(err)
	}
	var audits []string
	r, err := wd.store.Reader().Query(`SELECT event_type, coalesce(metadata, '') || coalesce(resource, '') FROM audit_events WHERE event_type LIKE 'sync.%' ORDER BY event_order`)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for r.Next() {
		var typ, text string
		if err := r.Scan(&typ, &text); err != nil {
			t.Fatal(err)
		}
		types = append(types, typ)
		audits = append(audits, text)
	}
	r.Close()
	if !slices.Equal(types, []string{"sync.connection_created", "sync.platform_values_read", "sync.move_planned"}) {
		t.Errorf("audit %v", types)
	}
	for _, text := range append(audits, answer, plan, staged, safety, fps, binding) {
		for _, secret := range []string{secretOne, "s3cr3t-two", "preview-copy", "coolify-test-token"} {
			if strings.Contains(text, secret) {
				t.Fatalf("a value in the clear: %s", text)
			}
		}
	}
	kek := wd.orgKEK(t)
	open := func(sealed, purpose, org, move, dest string) (string, error) {
		var env envelope.Envelope
		if err := json.Unmarshal([]byte(sealed), &env); err != nil {
			t.Fatal(err)
		}
		b, err := envelope.Open(kek, env, envelope.SyncMoveContext(purpose, org, move, dest))
		return string(b), err
	}
	plainStaged, err := open(staged, envelope.PurposeSyncMoveStaged, wd.org.ID, id, canonical)
	if err != nil || !strings.Contains(plainStaged, secretOne) || !strings.Contains(plainStaged, `s3cr3t-two $${HOST} value`) {
		t.Fatalf("staged record %q, %v", plainStaged, err)
	}
	plainSafety, err := open(safety, envelope.PurposeSyncMoveSafety, wd.org.ID, id, canonical)
	if err != nil || !strings.Contains(plainSafety, "preview-copy") || !strings.Contains(plainSafety, `"LOCKED"`) {
		t.Fatalf("safety record %q, %v", plainSafety, err)
	}
	for name, c := range map[string][4]string{
		"another move":         {envelope.PurposeSyncMoveStaged, wd.org.ID, "smv_other", canonical},
		"another Organization": {envelope.PurposeSyncMoveStaged, "org_other", id, canonical},
		"another app":          {envelope.PurposeSyncMoveStaged, wd.org.ID, id, strings.Replace(canonical, moveApp, "app-uuid-2", 1)},
		"the other purpose":    {envelope.PurposeSyncMoveSafety, wd.org.ID, id, canonical},
	} {
		if _, err := open(staged, c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("opened for %s", name)
		}
	}
	var fp map[string]string
	if err := json.Unmarshal([]byte(fps), &fp); err != nil || len(fp) != 4 || len(fp["API_KEY"]) != 64 {
		t.Errorf("fingerprints %v, %v", fp, err)
	}
	if !strings.Contains(binding, `"contractRevisionId":"`+rev.ID+`"`) || !strings.Contains(binding, `"API_KEY":"contract-secret"`) ||
		!strings.Contains(binding, `"TEMPLATE":"secret"`) || !strings.Contains(binding, `"platformExpands":"DEFAULT_FORM"`) {
		t.Errorf("binding %s", binding)
	}

	// Read back, a machine credential sees names and adoptable or excluded only.
	m, err := syncs.GetMove(ctx, wd.store.Reader(), wd.org.ID, moveProject, id, time.Now().UnixMicro())
	if err != nil {
		t.Fatal(err)
	}
	machine := string(jsvalue.Stringify(syncs.MoveJS(m, true)))
	for _, leak := range []string{"observed", "reason", "form", "exposure", "options", "withheld", "value-rule", "runtime-only"} {
		if strings.Contains(machine, leak) {
			t.Errorf("a machine sees %q: %s", leak, machine)
		}
	}
	if !strings.Contains(machine, `{"name":"API_KEY","outcome":"adoptable"}`) || !strings.Contains(machine, `{"name":"EMPTY","outcome":"excluded"}`) {
		t.Errorf("machine projection %s", machine)
	}
}

func (wd *world) orgKEK(t *testing.T) []byte {
	t.Helper()
	var wrapped string
	var version int64
	if err := wd.store.Reader().QueryRow(`SELECT wrapped_org_kek, root_kek_version FROM organizations WHERE id = ?`, wd.org.ID).Scan(&wrapped, &version); err != nil {
		t.Fatal(err)
	}
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(wrapped), &env); err != nil {
		t.Fatal(err)
	}
	kek, err := envelope.EnsureKeyRing(nil, wd.s.RootKEK).UnwrapOrgKEK(env, wd.org.ID, version)
	if err != nil {
		t.Fatal(err)
	}
	return kek
}

// The plan stops, with nothing staged, for an answer it cannot read
// exactly, two production rows with one key, a Coolify it does not
// support, or nothing that qualifies; only the read's audit event is kept.
func TestPlanStopsWithNothingStaged(t *testing.T) {
	for name, c := range map[string]struct {
		version, envs string
		reason, read  string
		requests      int
	}{
		"malformed":        {`"4.7.10"`, `[{"uuid":"u","key":"A","value":3}]`, "platform-read-failed", "malformed", 3},
		"duplicate key":    {`"4.7.10"`, "[" + envRow("A", `,"value":"1"`) + "," + envRow("A", `,"value":"2"`) + "]", "platform-read-failed", "ambiguous-key", 3},
		"unsupported":      {`"4.6.0"`, `[]`, "unsupported-version", "unsupported-version", 1},
		"nothing to adopt": {`"4.7.10"`, "[" + envRow("A", `,"value":""`) + "," + envRow("B", ``) + "]", "nothing-to-adopt", "", 3},
		"no variables":     {`"4.7.10"`, `[]`, "nothing-to-adopt", "", 3},
	} {
		t.Run(name, func(t *testing.T) {
			wd, f, connectionID := newMoveWorld(t, c.envs)
			f.version = c.version
			_, err := wd.plan("alice", connectionID)
			if code(err) != "VALIDATION_FAILED" || detail(err, "reason") != c.reason || (c.read != "" && detail(err, "readReason") != c.read) {
				t.Fatalf("got %v (%s, %s)", err, detail(err, "reason"), detail(err, "readReason"))
			}
			if got := f.requests(); !slices.Equal(got, planRequests[:c.requests]) {
				t.Fatalf("requests %v", got)
			}
			if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
				t.Fatalf("%d moves", n)
			}
			wd.nothingElse(t)
			if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.platform_values_read'`); n != 1 {
				t.Fatalf("%d read events", n)
			}
			if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'sync.move_planned'`); n != 0 {
				t.Fatalf("%d planned events", n)
			}
		})
	}
}

// detail is a refusal's detail, as a string.
func detail(err error, key string) string {
	var de *domainerr.Error
	if !errors.As(err, &de) {
		return ""
	}
	v, _ := de.Details.Get(key)
	s, _ := v.(string)
	return s
}

// Refusals before the read send nothing to Coolify and write nothing.
func TestPlanRefusalsBeforeTheRead(t *testing.T) {
	for name, c := range map[string]struct {
		setup func(wd *world, connectionID string)
		who   string
		code  string
	}{
		"no authority": {func(*world, string) {}, "bob", "PERMISSION_DENIED"},
		"name taken": {func(wd *world, _ string) {
			wd.exec(`INSERT INTO environments (id, project_id, name, kind, tier) VALUES ('env_p', ?, 'production', 'shared', 'production')`, moveProject)
		}, "alice", "VALIDATION_FAILED"},
		"project deleted":    {func(wd *world, _ string) { wd.exec(`UPDATE projects SET deleted_at = 1 WHERE id = ?`, moveProject) }, "alice", "RESOURCE_NOT_FOUND"},
		"connection revoked": {func(wd *world, id string) { wd.exec(`UPDATE platform_connections SET revoked_at = 1 WHERE id = ?`, id) }, "alice", "RESOURCE_NOT_FOUND"},
		"frozen": {func(wd *world, _ string) {
			if _, _, err := freeze.Freeze(context.Background(), wd.w, wd.approvals, freeze.FreezeInput{OrganizationID: wd.org.ID, Principal: alice, Reason: "drill", RequestID: "req_f"}, time.Now); err != nil {
				panic(err)
			}
		}, "alice", "ORGANIZATION_FROZEN"},
	} {
		t.Run(name, func(t *testing.T) {
			wd, f, connectionID := newMoveWorld(t, richEnvs)
			c.setup(wd, connectionID)
			_, err := wd.plan(c.who, connectionID)
			if code(err) != c.code {
				t.Fatalf("got %v", err)
			}
			if got := f.requests(); len(got) != 0 {
				t.Fatalf("requests %v", got)
			}
			if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
				t.Fatalf("%d moves", n)
			}
			if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.platform_values_read', 'sync.move_planned')`); n != 0 {
				t.Fatalf("%d move events", n)
			}
		})
	}
}

// blockedPlan runs a plan that blocks in its env-list GET until released.
func blockedPlan(t *testing.T, wd *world, f *fakeCoolify, connectionID string) (release func(), done chan error) {
	return blockedPlanBy(t, wd, f, connectionID, "alice")
}

func blockedPlanBy(t *testing.T, wd *world, f *fakeCoolify, connectionID, who string) (release func(), done chan error) {
	t.Helper()
	f.mu.Lock()
	f.block, f.reached = make(chan struct{}), make(chan struct{}, 1)
	block, reached := f.block, f.reached
	f.mu.Unlock()
	var once sync.Once
	release = func() { once.Do(func() { close(block) }) }
	done = make(chan error, 1)
	go func() {
		_, err := wd.plan(who, connectionID)
		done <- err
	}()
	select {
	case <-reached:
	case err := <-done:
		t.Fatalf("the plan ended before its read: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the plan never reached its read")
	}
	return release, done
}

// A freeze or a Security Control change racing a plan has two outcomes:
// taken first, the plan refuses before any request (above, "frozen"), or
// sees and obeys the new policy; taken while the plan's read is in flight,
// it waits until the plan's final job committed, then applies.
func TestFreezeAndControlChangesWaitForAPlansRead(t *testing.T) {
	for name, op := range map[string]func(wd *world) error{
		"freeze": func(wd *world) error {
			_, _, err := freeze.Freeze(context.Background(), wd.w, wd.approvals, freeze.FreezeInput{OrganizationID: wd.org.ID, Principal: alice, Reason: "drill", RequestID: "req_f"}, time.Now)
			return err
		},
		"control change": func(wd *world) error {
			mode := security.Report
			_, _, err := security.ChangeControl(context.Background(), wd.w, wd.approvals, security.ChangeInput{
				OrganizationID: wd.org.ID, Control: security.AdminStepUp, Mode: &mode, Config: security.ConfigChange{Keep: true},
				Principal: alice, RequestID: "req_s",
			}, time.Now)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			wd, f, connectionID := newMoveWorld(t, richEnvs)
			release, done := blockedPlan(t, wd, f, connectionID)
			defer release()
			waiting := make(chan struct{})
			var once sync.Once
			wd.w.Gates.Observe(func(event string, _ write.Gate) {
				if event == "waiting" {
					once.Do(func() { close(waiting) })
				}
			})
			defer wd.w.Gates.Observe(nil)
			finished := make(chan error, 1)
			go func() { finished <- op(wd) }()
			select {
			case <-waiting:
			case err := <-finished:
				t.Fatalf("finished during the plan's read: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("never waited for the plan")
			}
			release()
			if err := <-done; err != nil {
				t.Fatalf("the plan: %v", err)
			}
			if err := <-finished; err != nil {
				t.Fatalf("after the plan: %v", err)
			}
			if n := wd.count(`SELECT count(*) FROM sync_moves WHERE state = 'staged'`); n != 1 {
				t.Fatalf("%d staged moves", n)
			}
			// The plan's events come before the writer's.
			var planned, after int64
			if err := wd.store.Reader().QueryRow(`SELECT
				(SELECT event_order FROM audit_events WHERE event_type = 'sync.move_planned'),
				(SELECT max(event_order) FROM audit_events WHERE event_type IN ('organization.frozen', 'security_control.changed'))`).Scan(&planned, &after); err != nil {
				t.Fatal(err)
			}
			if planned >= after {
				t.Fatalf("the plan's event %d is not before the writer's %d", planned, after)
			}
		})
	}
	// A control change made first is the policy the plan sees: admin-step-up
	// at report does not cover a plan, which is permitted and staged.
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	mode := security.Report
	if _, _, err := security.ChangeControl(context.Background(), wd.w, wd.approvals, security.ChangeInput{
		OrganizationID: wd.org.ID, Control: security.AdminStepUp, Mode: &mode, Config: security.ConfigChange{Keep: true}, Principal: alice, RequestID: "req_s",
	}, time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := wd.plan("alice", connectionID); err != nil {
		t.Fatalf("after the change: %v", err)
	}
	if got := f.requests(); !slices.Equal(got, planRequests) {
		t.Fatalf("requests %v", got)
	}
	// passkey-verification put at enforce first: the plan, from a CLI
	// credential without a verified passkey, is refused under it before
	// any request, with nothing written.
	wd, f, connectionID = newMoveWorld(t, richEnvs)
	wd.exec(`INSERT INTO security_controls (organization_id, control, mode, version) VALUES (?, 'passkey-verification', 'enforce', 1)`, wd.org.ID)
	if _, err := wd.plan("alice", connectionID); code(err) != "PASSKEY_VERIFICATION_REQUIRED" {
		t.Fatalf("under enforce: %v", err)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("requests %v", got)
	}
	if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
		t.Fatalf("%d moves", n)
	}
}

// A credential replaced while the read is in flight: the final job sees
// another version and stages nothing.
func TestPlanRefusesWhenTheCredentialChangedDuringTheRead(t *testing.T) {
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	release, done := blockedPlan(t, wd, f, connectionID)
	if _, _, err := wd.s.ReplaceCredential(context.Background(), syncs.Request{Principal: alice, RequestID: "req_x"}, wd.org, connectionID,
		syncs.ReplaceInput{Credential: "coolify-test-token-2", ExpectedVersion: 1}, func(context.Context, query.DBTX, syncs.Target) (any, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	release()
	err := <-done
	if code(err) != "VALIDATION_FAILED" || detail(err, "reason") != "connection-changed" {
		t.Fatalf("got %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
		t.Fatalf("%d moves", n)
	}
	onlyGETs(t, f)
}

// The final job checks the requester's authority again: lost during the
// read, nothing is staged.
func TestPlanRefusesWhenTheAuthorityIsLostDuringTheRead(t *testing.T) {
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	wd.exec(`UPDATE org_memberships SET role = 'admin' WHERE identity_id = 'idn_b'`)
	release, done := blockedPlanBy(t, wd, f, connectionID, "bob")
	wd.exec(`UPDATE org_memberships SET role = 'member' WHERE identity_id = 'idn_b'`)
	release()
	if err := <-done; code(err) != "PERMISSION_DENIED" {
		t.Fatalf("got %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 0 {
		t.Fatalf("%d moves", n)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('sync.platform_values_read', 'sync.move_planned')`); n != 0 {
		t.Fatalf("%d move events", n)
	}
}

// A key is adopted only if the plan names it: a 201-character name is
// shown and adopted; a 257-character one (longer than any item name a
// Contract takes) is counted unnamed and appears nowhere: not adopted, not
// staged, not audited.
func TestAKeyThePlanCannotNameIsNeverAdopted(t *testing.T) {
	shown := "A" + strings.Repeat("B", 200)
	unnamed := "C" + strings.Repeat("D", 256)
	envs := "[" + envRow(shown, `,"value":"v-shown"`) + "," + envRow(unnamed, `,"value":"v-unnamed"`) + "," + envRow("OTHER", `,"value":"v-other"`) + "]"
	wd, _, connectionID := newMoveWorld(t, envs)
	out, err := wd.plan("alice", connectionID)
	if err != nil {
		t.Fatal(err)
	}
	answer := string(jsvalue.Stringify(out))
	if !strings.Contains(answer, `{"name":"`+shown+`","outcome":"adoptable"`) {
		t.Fatalf("the 201-character name is not adoptable: %s", answer)
	}
	if a, _ := out.Get("adoptable"); a != 2 {
		t.Errorf("adoptable %v", a)
	}
	if u, _ := out.Get("unnamedRows"); u != 1 {
		t.Errorf("unnamed rows %v", u)
	}
	var id, canonical, staged, fps, binding, plan string
	if err := wd.store.Reader().QueryRow(`SELECT id, canonical_destination, staged_ciphertext, row_fingerprints, binding, plan FROM sync_moves`).
		Scan(&id, &canonical, &staged, &fps, &binding, &plan); err != nil {
		t.Fatal(err)
	}
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(staged), &env); err != nil {
		t.Fatal(err)
	}
	plain, err := envelope.Open(wd.orgKEK(t), env, envelope.SyncMoveContext(envelope.PurposeSyncMoveStaged, wd.org.ID, id, canonical))
	if err != nil {
		t.Fatal(err)
	}
	var audits string
	if err := wd.store.Reader().QueryRow(`SELECT group_concat(coalesce(metadata, ''), ' ') FROM audit_events WHERE event_type IN ('sync.move_planned', 'sync.platform_values_read')`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{"answer": answer, "staged record": string(plain), "fingerprints": fps, "binding": binding, "plan": plan, "audit": audits} {
		if strings.Contains(text, unnamed[:200]) || strings.Contains(text, "v-unnamed") {
			t.Errorf("the unnamed row is in the %s", what)
		}
	}
	if !strings.Contains(string(plain), shown) || !strings.Contains(audits, shown) || !strings.Contains(audits, `"adoptedNames":"`+shown+`,OTHER"`) {
		t.Errorf("the shown name is missing: %s / %s", plain, audits)
	}
}

// One retry per GET, on a 5xx, inside the effect.
func TestPlanRetriesAGETOnce(t *testing.T) {
	defer func(d time.Duration) { vsync.MoveRetryDelay = d }(vsync.MoveRetryDelay)
	vsync.MoveRetryDelay = time.Millisecond
	wd, f, connectionID := newMoveWorld(t, richEnvs)
	f.status["/api/v1/applications/"+moveApp+"/envs"] = []int{502}
	if _, err := wd.plan("alice", connectionID); err != nil {
		t.Fatal(err)
	}
	want := append(slices.Clone(planRequests), planRequests[2])
	if got := f.requests(); !slices.Equal(got, want) {
		t.Fatalf("requests %v", got)
	}
	// Twice: stopped, nothing staged.
	f.status["/api/v1/applications/"+moveApp+"/envs"] = []int{503, 503}
	_, err := wd.plan("alice", connectionID)
	if detail(err, "readReason") != "unexpected-status" {
		t.Fatalf("got %v", err)
	}
	if n := wd.count(`SELECT count(*) FROM sync_moves`); n != 1 {
		t.Fatalf("%d moves", n)
	}
}

// A move record is read only while it lives: not expired, its Project not
// deleted.
func TestAMoveIsReadOnlyWhileItLives(t *testing.T) {
	wd, _, connectionID := newMoveWorld(t, richEnvs)
	out, err := wd.plan("alice", connectionID)
	if err != nil {
		t.Fatal(err)
	}
	idv, _ := out.Get("id")
	id := idv.(string)
	ctx := context.Background()
	now := time.Now()
	if _, err := syncs.GetMove(ctx, wd.store.Reader(), wd.org.ID, moveProject, id, now.UnixMicro()); err != nil {
		t.Fatal(err)
	}
	if _, err := syncs.GetMove(ctx, wd.store.Reader(), wd.org.ID, moveProject, id, now.Add(syncs.MoveLifetime+time.Minute).UnixMicro()); code(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("expired: %v", err)
	}
	if _, err := syncs.GetMove(ctx, wd.store.Reader(), "org_other", moveProject, id, now.UnixMicro()); code(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("another Organization: %v", err)
	}
	wd.exec(`UPDATE projects SET deleted_at = 1 WHERE id = ?`, moveProject)
	if _, err := syncs.GetMove(ctx, wd.store.Reader(), wd.org.ID, moveProject, id, now.UnixMicro()); code(err) != "RESOURCE_NOT_FOUND" {
		t.Fatalf("project deleted: %v", err)
	}
}
