// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/daemon"
	"github.com/varlatch/varlatch/go/server/httpserver"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/paritytest"
	"github.com/varlatch/varlatch/go/server/values"
	"github.com/varlatch/varlatch/go/server/write"
)

// The move routes, on the targets fixture's rows: POST …/moves plans
// (201, never cached), GET …/moves/{move} reads it back, a staged move is
// discarded; a member without the plan's authority gets nothing and
// Coolify gets no request.
func TestTheMoveRoutes(t *testing.T) {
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
	moves := "/v1/organizations/acme/projects/api/moves"
	body := `{"connectionId":"{coolify}","applicationUuid":"` + app + `","environmentName":"moved","environmentTier":"production"}`

	// Without the authority: refused, nothing sent, nothing staged.
	if rec := call("bob", "POST", moves, body); rec.Code != http.StatusForbidden {
		t.Fatalf("bob: %d %s", rec.Code, rec.Body)
	}
	if got := coolify.requests(); len(got) != 0 {
		t.Fatalf("requests for bob: %v", got)
	}
	// A body the route does not take.
	if rec := call("alice", "POST", moves, `{"connectionId":"{coolify}","applicationUuid":"`+app+`","environmentName":"moved","environmentTier":"qa"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad tier: %d %s", rec.Code, rec.Body)
	}

	rec := call("alice", "POST", moves, body)
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	if got := coolify.requests(); !slices.Equal(got, []string{"GET /api/v1/version", "GET /api/v1/applications/" + app, "GET /api/v1/applications/" + app + "/envs"}) {
		t.Fatalf("requests %v", got)
	}
	onlyGETs(t, coolify)
	var planned map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &planned); err != nil {
		t.Fatal(err)
	}
	if planned["state"] != "staged" || planned["adoptable"] != 5.0 || planned["environmentName"] != "moved" {
		t.Fatalf("plan %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), secretOne) {
		t.Fatal("a value in the answer")
	}
	id := planned["id"].(string)

	if rec := call("alice", "GET", moves+"/"+id, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id":"`+id+`"`) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := call("bob", "GET", moves+"/"+id, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("bob's get: %d %s", rec.Code, rec.Body)
	}
	if rec := call("alice", "GET", moves+"/smv_none", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown move: %d %s", rec.Code, rec.Body)
	}
	// The plan created no environment and no Target.
	var envs, targets int
	if err := store.Reader().QueryRow(`SELECT (SELECT count(*) FROM environments WHERE name = 'moved'),
		(SELECT count(*) FROM sync_targets WHERE canonical_destination LIKE '%`+app+`%')`).Scan(&envs, &targets); err != nil || envs != 0 || targets != 0 {
		t.Fatalf("environments %d, targets %d, %v", envs, targets, err)
	}
	// A second plan of the same name is still possible (nothing was
	// created), and is a move of its own.
	rec = call("alice", "POST", moves, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("second plan: %d %s", rec.Code, rec.Body)
	}
	var second map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}

	// The list: both moves, newest first, never cached; nothing for bob.
	rec = call("alice", "GET", moves, "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Items      []map[string]any `json:"items"`
		NextCursor any              `json:"nextCursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 || list.NextCursor != nil || list.Items[1]["id"] != id ||
		(list.Items[0]["id"] != second["id"] && list.Items[0]["createdAt"] != list.Items[1]["createdAt"]) {
		t.Fatalf("list %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), secretOne) {
		t.Fatal("a value in the list")
	}
	if rec := call("bob", "GET", moves, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("bob's list: %d %s", rec.Code, rec.Body)
	}
	// A page at a time: limit 1, then the cursor to the second and last.
	rec = call("alice", "GET", moves+"?limit=1", "")
	var page1 struct {
		Items      []map[string]any `json:"items"`
		NextCursor *string          `json:"nextCursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page1); err != nil || rec.Code != http.StatusOK || len(page1.Items) != 1 || page1.NextCursor == nil {
		t.Fatalf("first page: %d %s", rec.Code, rec.Body)
	}
	rec = call("alice", "GET", moves+"?limit=1&cursor="+url.QueryEscape(*page1.NextCursor), "")
	var page2 struct {
		Items      []map[string]any `json:"items"`
		NextCursor *string          `json:"nextCursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page2); err != nil || rec.Code != http.StatusOK || len(page2.Items) != 1 || page2.NextCursor != nil ||
		page2.Items[0]["id"] == page1.Items[0]["id"] {
		t.Fatalf("second page: %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{"?limit=0", "?limit=501", "?cursor=nonsense"} {
		if rec := call("alice", "GET", moves+bad, ""); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}

	// The handover is a dashboard session's only: a CLI credential is
	// refused before any intent and any request; bob gets nothing.
	before := len(coolify.requests())
	rec = call("alice", "POST", moves+"/"+id+"/handover", "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "dashboard-only") {
		t.Fatalf("handover from the CLI: %d %s", rec.Code, rec.Body)
	}
	if rec := call("bob", "POST", moves+"/"+id+"/handover", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("bob's handover: %d %s", rec.Code, rec.Body)
	}
	if rec := call("alice", "POST", moves+"/smv_none/handover", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown move's handover: %d %s", rec.Code, rec.Body)
	}
	if len(coolify.requests()) != before {
		t.Fatalf("requests %v", coolify.requests())
	}
	var intents int
	if err := store.Reader().QueryRow(`SELECT count(*) FROM approval_intents WHERE operation = 'sync.move.handover'`).Scan(&intents); err != nil || intents != 0 {
		t.Fatalf("%d handover intents, %v", intents, err)
	}

	// Undo, removing the environment and discarding: bob gets nothing, an
	// unknown move is not found, a staged move is neither undone nor its
	// environment removed, and is discarded once (200, never cached).
	// None sends a request.
	for _, verb := range []string{"undo", "remove-environment", "discard"} {
		if rec := call("bob", "POST", moves+"/"+id+"/"+verb, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("bob's %s: %d %s", verb, rec.Code, rec.Body)
		}
		if rec := call("alice", "POST", moves+"/smv_none/"+verb, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("unknown move's %s: %d %s", verb, rec.Code, rec.Body)
		}
	}
	if rec := call("alice", "POST", moves+"/"+id+"/undo", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "move-not-adopted") {
		t.Fatalf("undo of a staged move: %d %s", rec.Code, rec.Body)
	}
	if rec := call("alice", "POST", moves+"/"+id+"/remove-environment", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "move-not-undone") {
		t.Fatalf("removal for a staged move: %d %s", rec.Code, rec.Body)
	}
	rec = call("alice", "POST", moves+"/"+id+"/discard", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"state":"discarded"`) {
		t.Fatalf("discard: %d %s", rec.Code, rec.Body)
	}
	if rec := call("alice", "POST", moves+"/"+id+"/discard", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "move-not-discardable") {
		t.Fatalf("discard again: %d %s", rec.Code, rec.Body)
	}

	// Undo's own permissions: config.sync.manage on the Organization and
	// config.value.write on the move's environment, without project.manage
	// or config.sync.import. Bob holds config.sync.manage; the second move
	// is made to look handed over, into an environment of its own.
	exec := func(q string, args ...any) {
		t.Helper()
		if err := store.Write(context.Background(), func(tx *storage.Tx) error { _, err := tx.ExecContext(context.Background(), q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	secondID := second["id"].(string)
	var orgID, projectID, bobID string
	if err := store.Reader().QueryRow(`SELECT organization_id, project_id, (SELECT id FROM identities WHERE name = 'bob') FROM sync_moves WHERE id = ?`, secondID).
		Scan(&orgID, &projectID, &bobID); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO environments (id, project_id, name, kind, tier, created_at) VALUES ('env_moved', ?, 'moved', 'shared', 'production', 1)`, projectID)
	exec(`INSERT INTO sync_targets (id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping, created_at)
		SELECT 'snt_moved', organization_id, project_id, 'env_moved', connection_id, '{"applicationUuid":"`+app+`"}', canonical_destination, '{"kind":"explicit","items":[]}', 1 FROM sync_moves WHERE id = ?`, secondID)
	exec(`UPDATE sync_moves SET state = 'adopted', version = 2, environment_id = 'env_moved', target_id = 'snt_moved', imported_versions = '{}' WHERE id = ?`, secondID)
	// Without the environment's write: refused, nothing revoked.
	for _, verb := range []string{"undo", "remove-environment"} {
		if rec := call("bob", "POST", moves+"/"+secondID+"/"+verb, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("bob's %s without the environment: %d %s", verb, rec.Code, rec.Body)
		}
	}
	exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_bob_write', ?, ?, ?, '["config.value.write"]')`,
		orgID, bobID, `{"kind":"environments","projectId":"`+projectID+`","selector":{"kind":"environments","environmentIds":["env_moved"]}}`)
	// Undo with exactly those: 200, never cached; the plan's permissions
	// are not asked for, and discard still needs them.
	if rec := call("bob", "POST", moves+"/"+secondID+"/discard", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("bob's discard: %d %s", rec.Code, rec.Body)
	}
	rec = call("bob", "POST", moves+"/"+secondID+"/undo", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"state":"undone"`) ||
		!strings.Contains(rec.Body.String(), `"environmentRemovable":true`) {
		t.Fatalf("bob's undo: %d %s", rec.Code, rec.Body)
	}
	// Removing the environment also needs project.manage.
	if rec := call("bob", "POST", moves+"/"+secondID+"/remove-environment", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("bob's removal without project.manage: %d %s", rec.Code, rec.Body)
	}
	exec(`INSERT INTO grants (id, organization_id, subject_identity_id, scope, actions) VALUES ('grt_bob_manage', ?, ?, ?, '["project.manage"]')`,
		orgID, bobID, `{"kind":"project","projectId":"`+projectID+`"}`)
	if rec := call("bob", "POST", moves+"/"+secondID+"/remove-environment", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("bob's removal: %d %s", rec.Code, rec.Body)
	}
	var removed int
	if err := store.Reader().QueryRow(`SELECT count(*) FROM environments WHERE id = 'env_moved' AND deleted_at IS NOT NULL`).Scan(&removed); err != nil || removed != 1 {
		t.Fatalf("the environment is not removed: %d %v", removed, err)
	}
	if len(coolify.requests()) != before {
		t.Fatalf("requests %v", coolify.requests())
	}
}

// movesServer is targetsServer with the fake Coolify as every platform.
func movesServer(t *testing.T, f paritytest.Fixture, platform http.RoundTripper) (http.Handler, *storage.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "varlatch.db")
	if err := paritytest.Prepare(path, f.Rows, targetsTables); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(context.Background(), storage.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	rootKEK, err := hex.DecodeString(f.RootKEK)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	policy := outbound.New(nil, outbound.Options{Log: log, Resolve: func(_ context.Context, name string) ([]outbound.Answer, error) {
		if a, ok := resolved[name]; ok {
			return []outbound.Answer{{Address: a, Family: 4}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}})
	t.Cleanup(policy.Close)
	public, _ := url.Parse(publicURL)
	w := &write.Writer{Store: store, Gates: write.NewGates()}
	now := paritytest.HourClock()
	approvals := auth.New(store, auth.Options{Log: log, RootKEK: rootKEK, PublicURL: public, PersonGate: w.Gates.PersonGate, Now: now})
	vs := values.New(store, rootKEK, values.Options{Log: log, Approvals: approvals, Gates: w.Gates, Now: now})
	h, err := httpserver.New(httpserver.Options{
		Version: f.Version(), Backend: daemon.NewBackend(store, rootKEK), Log: log, PublicURL: public,
		Auth: approvals, Values: vs, Writer: w, RootKEK: rootKEK, Now: now, Outbound: policy,
		Sync: true, SyncClient: &http.Client{Transport: platform},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		vs.Settled()
		_ = store.Close()
	})
	return h, store
}
