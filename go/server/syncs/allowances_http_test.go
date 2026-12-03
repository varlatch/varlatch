// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	vsync "github.com/varlatch/varlatch/go/lib/sync"
	"github.com/varlatch/varlatch/go/server/paritytest"
	"github.com/varlatch/varlatch/go/server/syncs"
)

// The allowance routes: creating one is a dashboard request, never a CLI
// one; a member holding config.sync.import on the Project plans with only
// the allowance's id, reads back the move it planned, and lists the
// Project's allowances with counts; revoking is an admin's.
func TestTheAllowanceRoutes(t *testing.T) {
	f, err := paritytest.Read(paritytest.Path("targets-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	const app = "app-moved-in"
	coolify := &fakeCoolify{app: app, version: `"4.7.10"`, envs: richEnvs, status: map[string][]int{}}
	h, store := movesServer(t, f, coolify)
	path := targetsPath(t, f)
	call := func(who, method, p, body string) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(path(body))
		}
		req := httptest.NewRequest(method, path(p), r)
		req.Header.Set("Authorization", "Bearer "+f.Tokens[who])
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	project := "/v1/organizations/acme/projects/api"
	body := `{"connectionId":"{coolify}","applicationUuid":"` + app + `","environmentName":"moved","environmentTier":"production"}`

	// A CLI credential, even an admin's, cannot create one.
	rec := call("alice", "POST", project+"/import-allowances", body)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "dashboard-only") {
		t.Fatalf("alice by CLI: %d %s", rec.Code, rec.Body)
	}
	if rec := call("dave", "POST", project+"/import-allowances", body); rec.Code != http.StatusForbidden {
		t.Fatalf("dave: %d %s", rec.Code, rec.Body)
	}

	// An allowance as the dashboard would have made it, for Dave.
	ctx := context.Background()
	var orgID, projectID, daveID, aliceID, base string
	if err := store.Reader().QueryRow(`SELECT o.id, p.id FROM organizations o JOIN projects p ON p.organization_id = o.id WHERE o.slug = 'acme' AND p.slug = 'api'`).Scan(&orgID, &projectID); err != nil {
		t.Fatal(err)
	}
	if err := store.Reader().QueryRow(`SELECT (SELECT id FROM identities WHERE name = 'dave'), (SELECT id FROM identities WHERE name = 'Alice'),
		(SELECT base_identity FROM platform_connections WHERE id = ?)`, path("{coolify}")).Scan(&daveID, &aliceID, &base); err != nil {
		t.Fatal(err)
	}
	canonical := vsync.CanonicalDestinationIdentity(vsync.Coolify, base, app)
	audience, err := syncs.ComputeAudience(ctx, store.Reader(), orgID, projectID, "production", canonical)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(audience)
	write := func(q string, args ...any) {
		t.Helper()
		if err := store.Write(ctx, func(tx *storage.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	write(`INSERT INTO sync_import_allowances (id, organization_id, connection_id, app_uuid, canonical_destination, project_id, environment_name,
		environment_tier, audience, audience_digest, approval_id, created_by, created_at, expires_at)
		VALUES ('sia_one', ?, ?, ?, ?, ?, 'moved', 'production', ?, ?, 'apr_x', ?, 0, 4611686018427387904)`,
		orgID, path("{coolify}"), app, canonical, projectID, string(text), audience.Digest(), aliceID)

	moves := project + "/moves"
	// Dave without config.sync.import: refused, nothing sent.
	if rec := call("dave", "POST", moves, `{"allowanceId":"sia_one"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("dave without the action: %d %s", rec.Code, rec.Body)
	}
	if rec := call("dave", "GET", project+"/import-allowances", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("dave's list without the action: %d %s", rec.Code, rec.Body)
	}
	write(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_dave_import', ?, ?, ?, '["config.sync.import"]')`,
		orgID, daveID, `{"kind":"project","projectId":"`+projectID+`"}`)
	if rec := call("dave", "POST", moves, body); rec.Code != http.StatusForbidden {
		t.Fatalf("dave's plan without an allowance: %d %s", rec.Code, rec.Body)
	}
	if got := coolify.requests(); len(got) != 0 {
		t.Fatalf("requests %v", got)
	}
	// Only the allowance's id counts: anything else in the body is ignored,
	// the record names the move.
	rec = call("dave", "POST", moves, `{"allowanceId":"sia_one","environmentName":"elsewhere","environmentTier":"development"}`)
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("dave's plan: %d %s", rec.Code, rec.Body)
	}
	onlyGETs(t, coolify)
	var planned map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &planned); err != nil {
		t.Fatal(err)
	}
	if planned["allowanceId"] != "sia_one" || planned["environmentName"] != "moved" || planned["environmentTier"] != "production" || strings.Contains(rec.Body.String(), secretOne) {
		t.Fatalf("plan %s", rec.Body)
	}
	id := planned["id"].(string)
	if rec := call("dave", "GET", moves+"/"+id, ""); rec.Code != http.StatusOK {
		t.Fatalf("dave's get: %d %s", rec.Code, rec.Body)
	}
	// Dave lists counts; Alice lists identities, and by Connection.
	rec = call("dave", "GET", project+"/import-allowances", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sia_one") || strings.Contains(rec.Body.String(), "identities") {
		t.Fatalf("dave's list: %d %s", rec.Code, rec.Body)
	}
	rec = call("alice", "GET", project+"/import-allowances", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "identities") {
		t.Fatalf("alice's list: %d %s", rec.Code, rec.Body)
	}
	rec = call("alice", "GET", "/v1/organizations/acme/platform-connections/{coolify}/import-allowances", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sia_one") {
		t.Fatalf("by Connection: %d %s", rec.Code, rec.Body)
	}
	if rec := call("dave", "GET", "/v1/organizations/acme/platform-connections/{coolify}/import-allowances", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("dave by Connection: %d %s", rec.Code, rec.Body)
	}
	// Revoking: never Dave; Alice, once.
	if rec := call("dave", "POST", project+"/import-allowances/sia_one/revoke", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("dave's revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := call("alice", "POST", project+"/import-allowances/sia_one/revoke", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"revoked"`) {
		t.Fatalf("alice's revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := call("dave", "POST", moves, `{"allowanceId":"sia_one"}`); rec.Code != http.StatusGone && rec.Code != http.StatusConflict {
		t.Fatalf("a revoked allowance: %d %s", rec.Code, rec.Body)
	}
}
