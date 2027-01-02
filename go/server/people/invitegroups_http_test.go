// SPDX-License-Identifier: AGPL-3.0-or-later

package people_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/api/openapicheck"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/daemon"
	"github.com/varlatch/varlatch/go/server/httpserver"
	"github.com/varlatch/varlatch/go/server/values"
)

// The route: /v1/meta lists invitations.groups; POST …/invitations takes
// groups (at most 20, each once) and needs policy.manage for them, the
// denial audited; the answer and the listing name the groups; an
// invitation without groups answers as before. Every exchange is valid
// against the OpenAPI document.
func TestInvitationGroupsRoute(t *testing.T) {
	wd := groupWorld(t)
	ctx := context.Background()
	token := func(identity string) string {
		var issued auth.Issued
		if err := wd.store.Write(ctx, func(tx *storage.Tx) error {
			var err error
			issued, err = auth.IssueCredential(ctx, tx, time.Now().UnixMicro(), auth.Issue{IdentityID: identity, Kind: auth.KindCLI})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return issued.Token
	}
	admin, cleo := token("idn_b"), token("idn_c")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	public, _ := url.Parse("http://127.0.0.1:8686")
	vs := values.New(wd.store, wd.rootKEK, values.Options{Log: log, Approvals: wd.approvals, Gates: wd.w.Gates})
	t.Cleanup(vs.Settled)
	h, err := httpserver.New(httpserver.Options{Version: "0.0.0-test", Backend: daemon.NewBackend(wd.store, wd.rootKEK), Log: log, PublicURL: public,
		Auth: wd.approvals, Values: vs, Writer: wd.w, RootKEK: wd.rootKEK})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, bearer string, body any) (int, map[string]any) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		vs.Settled()
		openapicheck.Recorder{T: t}.Exchange(req, raw, rec)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, meta := do("GET", "/v1/meta", "", nil); code != 200 || !slices.Contains(meta["capabilities"].([]any), any("invitations.groups")) {
		t.Fatalf("meta: %d %v", code, meta)
	}
	path := "/v1/organizations/acme/invitations"

	code, out := do("POST", path, admin, map[string]any{"name": "Nina", "role": "member", "groups": []string{"grp_pay", "grp_back", "grp_pay"}})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	gs, _ := out["groups"].([]any)
	if len(gs) != 2 || gs[0].(map[string]any)["name"] != "Backend" || gs[1].(map[string]any)["kind"] != "team" {
		t.Fatalf("answered groups: %v", out["groups"])
	}
	if code, out := do("POST", path, admin, map[string]any{"name": "Omar", "role": "viewer"}); code != 201 || out["groups"] != nil {
		t.Fatalf("without groups: %d %v", code, out)
	}

	tooMany := make([]string, 21)
	for i := range tooMany {
		tooMany[i] = "grp_back"
	}
	if code, out := do("POST", path, admin, map[string]any{"name": "Pia", "role": "member", "groups": tooMany}); code != 422 {
		t.Fatalf("21 groups: %d %v", code, out)
	}
	if code, out := do("POST", path, admin, map[string]any{"name": "Pia", "role": "member", "groups": []any{""}}); code != 422 {
		t.Fatalf("an empty ID: %d %v", code, out)
	}
	if code, out := do("POST", path, admin, map[string]any{"name": "Pia", "role": "member", "groups": []string{"grp_none"}}); code != 404 {
		t.Fatalf("an unknown group: %d %v", code, out)
	}
	if code, out := do("POST", path, cleo, map[string]any{"name": "Pia", "role": "member", "groups": []string{"grp_back"}}); code != 403 {
		t.Fatalf("without policy.manage: %d %v", code, out)
	}
	if n := wd.count(`SELECT count(*) FROM audit_events WHERE event_type = 'authorization.denied' AND actor_identity_id = 'idn_c' AND action = 'policy.manage'`); n != 1 {
		t.Fatalf("%d denials audited", n)
	}
	if code, out := do("POST", path, cleo, map[string]any{"name": "Pia", "role": "member", "groups": []string{}}); code != 201 {
		t.Fatalf("Cleo with an empty list: %d %v", code, out)
	}

	code, listed := do("GET", path, admin, nil)
	if code != 200 || listed["groupsReported"] != true {
		t.Fatalf("list: %d %v", code, listed)
	}
	withGroups := 0
	for _, item := range listed["items"].([]any) {
		inv := item.(map[string]any)
		if gs, ok := inv["groups"].([]any); ok {
			withGroups++
			if inv["name"] != "Nina" || len(gs) != 2 || gs[0].(map[string]any)["outcome"] != nil {
				t.Fatalf("listed: %v", inv)
			}
		}
	}
	if withGroups != 1 {
		t.Fatalf("%d invitations listed with groups", withGroups)
	}

	// The listing's read snapshot is closed before the route settles, so a
	// reader pool of one connection answers rather than waiting for itself
	// until the request's deadline.
	wd.store.Reader().SetMaxOpenConns(1)
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req := httptest.NewRequest("GET", path+"?status=all", nil).WithContext(deadline)
	req.Header.Set("Authorization", "Bearer "+admin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	vs.Settled()
	if rec.Code != 200 || deadline.Err() != nil {
		t.Fatalf("listing with one reader connection: %d %s (%v)", rec.Code, rec.Body.String(), deadline.Err())
	}
}
