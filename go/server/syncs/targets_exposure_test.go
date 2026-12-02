// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/paritytest"
)

// A Coolify application Target's runtimeOnly and buildOnly options are
// taken through the API, stored canonical, and kept by every path that
// touches the Target: a destination patch that does not mention them (one
// that gives an option, even empty, decides it), a patch without a
// destination, a Connection re-point, a credential replacement, pause,
// resume and revoke. A patch that keeps them where they cannot be (with
// the Target-wide buildTime) is refused; a patch to a service drops them.
func TestCoolifyExposureOptionsAreKept(t *testing.T) {
	f, err := paritytest.Read(paritytest.Path("targets-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	h, store, _, _, sent, mu := targetsServer(t, f, true)
	path := targetsPath(t, f)
	ctx := context.Background()
	target := path("{tCoolify}")
	route := "/v1/organizations/acme/projects/api/environments/dev/sync-targets/" + target
	exec := func(q string, args ...any) {
		t.Helper()
		if err := store.Write(ctx, func(tx *storage.Tx) error {
			_, err := tx.ExecContext(ctx, q, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(q string, args ...any) (string, int64) {
		t.Helper()
		var s string
		var v int64
		if err := store.Reader().QueryRowContext(ctx, q, args...).Scan(&s, &v); err != nil {
			t.Fatal(err)
		}
		return s, v
	}
	stored := func() (string, int64) {
		t.Helper()
		return read(`SELECT destination, version FROM sync_targets WHERE id = ?`, target)
	}
	do := func(method, p, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, p, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.Tokens["alice"])
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	patch := func(fields string) *httptest.ResponseRecorder {
		t.Helper()
		_, v := stored()
		return do("PATCH", route, fmt.Sprintf(`{"expectedVersion":%d,%s}`, v, fields))
	}
	expect := func(step, want string) {
		t.Helper()
		if got, _ := stored(); got != want {
			t.Fatalf("%s: stored %s, want %s", step, got, want)
		}
	}
	const both = `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL","applicationUuid":"app-uuid-1"}`

	// Taken through the API, canonical, and answered.
	rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["DB_URL","API_KEY"],"buildOnly":"ASSET_TOKEN"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"runtimeOnly":"API_KEY,DB_URL"`) {
		t.Fatalf("setting them: %d %s", rec.Code, rec.Body.String())
	}
	expect("set", both)
	metadata, _ := read(`SELECT metadata, 0 FROM audit_events WHERE event_type = 'sync.target_updated' ORDER BY event_order DESC LIMIT 1`)
	if !strings.Contains(metadata, `"runtimeOnly":"API_KEY,DB_URL"`) || !strings.Contains(metadata, `"buildOnly":"ASSET_TOKEN"`) {
		t.Errorf("audited %s", metadata)
	}
	// A destination patch that does not mention them keeps them.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","deployAction":"restart"}`); rec.Code != http.StatusOK {
		t.Fatalf("a patch without them: %d %s", rec.Code, rec.Body.String())
	}
	expect("a patch without them", `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL","deployAction":"restart","applicationUuid":"app-uuid-1"}`)
	// So does one without a destination.
	if rec := patch(`"removeOrphans":true`); rec.Code != http.StatusOK {
		t.Fatalf("a patch without a destination: %d %s", rec.Code, rec.Body.String())
	}
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1"}`); rec.Code != http.StatusOK {
		t.Fatalf("dropping deployAction: %d %s", rec.Code, rec.Body.String())
	}
	expect("a patch without a destination", both)
	// Kept with buildTime is refused, and nothing changes.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","buildTime":true}`); rec.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rec.Body.String(), "cannot be combined with buildTime") {
		t.Fatalf("buildTime with kept options: %d %s", rec.Code, rec.Body.String())
	}
	expect("refused", both)

	// A Connection re-point (to a second Connection on the same instance).
	coolify := path("{coolify}")
	exec(`INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope, created_by, credential_kind)
	  SELECT 'pcn_second', organization_id, platform, base_identity, 'Coolify 2', credential_envelope, created_by, credential_kind FROM platform_connections WHERE id = ?`, coolify)
	if rec := patch(`"connectionId":"pcn_second"`); rec.Code != http.StatusOK {
		t.Fatalf("the re-point: %d %s", rec.Code, rec.Body.String())
	}
	expect("re-pointed", both)
	if rec := patch(`"connectionId":"` + coolify + `"`); rec.Code != http.StatusOK {
		t.Fatalf("the re-point back: %d %s", rec.Code, rec.Body.String())
	}
	// A credential replacement on its Connection.
	_, cv := read(`SELECT id, version FROM platform_connections WHERE id = ?`, coolify)
	if rec := do("POST", "/v1/organizations/acme/platform-connections/"+coolify+"/credential",
		fmt.Sprintf(`{"credential":"a-replacement-credential","expectedVersion":%d}`, cv)); rec.Code != http.StatusOK {
		t.Fatalf("the credential replacement: %d %s", rec.Code, rec.Body.String())
	}
	expect("credential replaced", both)
	// Pause, resume.
	for _, op := range []string{"pause", "resume"} {
		if rec := do("POST", route+"/"+op, "{}"); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", op, rec.Code, rec.Body.String())
		}
		expect(op, both)
	}
	// One option given empty clears it; the other is kept.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("clearing runtimeOnly: %d %s", rec.Code, rec.Body.String())
	}
	expect("runtimeOnly cleared", `{"buildOnly":"ASSET_TOKEN","applicationUuid":"app-uuid-1"}`)
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":"API_KEY"}`); rec.Code != http.StatusOK {
		t.Fatalf("setting runtimeOnly again: %d %s", rec.Code, rec.Body.String())
	}
	expect("runtimeOnly set again", `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}`)
	// Revoke.
	if rec := do("DELETE", route, ""); rec.Code >= 300 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	expect("revoked", `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}`)
	if _, revoked := read(`SELECT id, revoked_at IS NOT NULL FROM sync_targets WHERE id = ?`, target); revoked != 1 {
		t.Fatal("the Target was not revoked")
	}

	// A create takes them, canonical; and refuses them with buildTime, or
	// on a GitHub repository.
	targets := "/v1/organizations/acme/projects/api/environments/dev/sync-targets"
	rec = do("POST", targets, `{"connectionId":"`+coolify+`","destination":{"applicationUuid":"app-uuid-2","runtimeOnly":["B","A"],"buildOnly":"C"},"mapping":{"kind":"wildcard"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("the create: %d %s", rec.Code, rec.Body.String())
	}
	if created, _ := read(`SELECT destination, 0 FROM sync_targets WHERE canonical_destination LIKE '%app-uuid-2%'`); created != `{"buildOnly":"C","runtimeOnly":"A,B","applicationUuid":"app-uuid-2"}` {
		t.Fatalf("created %s", created)
	}
	if rec := do("POST", targets, `{"connectionId":"`+coolify+`","destination":{"applicationUuid":"app-uuid-3","buildTime":"false","buildOnly":["C"]},"mapping":{"kind":"wildcard"}}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a create with buildTime: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", targets, `{"connectionId":"`+path("{gh}")+`","destination":{"repo":"options","runtimeOnly":["A"]},"mapping":{"kind":"wildcard"}}`); rec.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rec.Body.String(), "takes no runtimeOnly option") {
		t.Fatalf("a GitHub create with runtimeOnly: %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*sent) > 0 {
		t.Errorf("sent %v; none of these calls a platform", *sent)
	}
}

// A destination patch to a service drops them: a service has no
// build-time flag, and keeping them would refuse the patch.
func TestCoolifyExposureOptionsGoWithAServiceDestination(t *testing.T) {
	f, err := paritytest.Read(paritytest.Path("targets-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	h, store, _, _, _, _ := targetsServer(t, f, true)
	path := targetsPath(t, f)
	ctx := context.Background()
	target := path("{tCoolify}")
	if err := store.Write(ctx, func(tx *storage.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sync_targets SET destination = '{"runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}' WHERE id = ?`, target)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var v int64
	if err := store.Reader().QueryRowContext(ctx, `SELECT version FROM sync_targets WHERE id = ?`, target).Scan(&v); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PATCH", "/v1/organizations/acme/projects/api/environments/dev/sync-targets/"+target,
		strings.NewReader(fmt.Sprintf(`{"expectedVersion":%d,"destination":{"serviceUuid":"svc-uuid-1"}}`, v)))
	req.Header.Set("Authorization", "Bearer "+f.Tokens["alice"])
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("to a service: %d %s", rec.Code, rec.Body.String())
	}
	var stored string
	if err := store.Reader().QueryRowContext(ctx, `SELECT destination FROM sync_targets WHERE id = ?`, target).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != `{"serviceUuid":"svc-uuid-1"}` {
		t.Fatalf("stored %s", stored)
	}
}
