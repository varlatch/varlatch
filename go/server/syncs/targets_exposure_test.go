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

// A Coolify application Target's runtimeOnly and buildOnly options cannot
// be set through the API in this release: a create or a patch that gives
// either is refused (a patch may send back the stored value unchanged).
// Held in storage, as varlatchd itself writes them, they are answered and
// kept by every path that touches the Target: a destination patch that
// changes other fields, a patch without a destination, a Connection
// re-point, a credential replacement, pause, resume and revoke. A patch
// that would keep them where they cannot be (with the Target-wide
// buildTime) is refused.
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
	refused := func(step string, rec *httptest.ResponseRecorder, option string) {
		t.Helper()
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "destination."+option+" is not available yet") {
			t.Fatalf("%s: %d %s", step, rec.Code, rec.Body.String())
		}
	}

	// The API cannot set them: a patch that gives either, even empty or
	// null, is refused, and nothing changes.
	for _, given := range []string{`"runtimeOnly":["API_KEY"]`, `"runtimeOnly":"API_KEY"`, `"runtimeOnly":[]`, `"runtimeOnly":""`, `"runtimeOnly":null`} {
		refused("a patch with "+given, patch(`"destination":{"applicationUuid":"app-uuid-1",`+given+`}`), "runtimeOnly")
	}
	for _, given := range []string{`"buildOnly":["ASSET_TOKEN"]`, `"buildOnly":[]`} {
		refused("a patch with "+given, patch(`"destination":{"applicationUuid":"app-uuid-1",`+given+`}`), "buildOnly")
	}
	expect("refused", `{"applicationUuid":"app-uuid-1"}`)

	// Seeded into storage, as varlatchd itself writes them: answered, and
	// a patch that changes other fields keeps them.
	exec(`UPDATE sync_targets SET destination = ? WHERE id = ?`, both, target)
	if rec := do("GET", route, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"runtimeOnly":"API_KEY,DB_URL"`) {
		t.Fatalf("the Target as read: %d %s", rec.Code, rec.Body.String())
	}
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","deployAction":"restart","platformExpands":["HOST"]}`); rec.Code != http.StatusOK {
		t.Fatalf("a patch without them: %d %s", rec.Code, rec.Body.String())
	}
	expect("a patch without them", `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL","deployAction":"restart","applicationUuid":"app-uuid-1","platformExpands":"HOST"}`)
	metadata, _ := read(`SELECT metadata, 0 FROM audit_events WHERE event_type = 'sync.target_updated' ORDER BY event_order DESC LIMIT 1`)
	if !strings.Contains(metadata, `"runtimeOnly":"API_KEY,DB_URL"`) || !strings.Contains(metadata, `"buildOnly":"ASSET_TOKEN"`) {
		t.Errorf("audited %s", metadata)
	}
	// A client that sends back the whole destination it read, the options
	// as they are stored, changes nothing of them.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":"API_KEY,DB_URL","buildOnly":"ASSET_TOKEN"}`); rec.Code != http.StatusOK {
		t.Fatalf("the destination sent back: %d %s", rec.Code, rec.Body.String())
	}
	expect("sent back", both)
	// But not in another order or form, nor changed, nor cleared.
	refused("reordered", patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":"DB_URL,API_KEY"}`), "runtimeOnly")
	refused("as a list", patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["API_KEY","DB_URL"]}`), "runtimeOnly")
	refused("cleared", patch(`"destination":{"applicationUuid":"app-uuid-1","buildOnly":[]}`), "buildOnly")
	refused("changed", patch(`"destination":{"applicationUuid":"app-uuid-1","buildOnly":"OTHER"}`), "buildOnly")
	expect("refused changes", both)
	// Patches without a destination: other fields and the mapping.
	if rec := patch(`"removeOrphans":true`); rec.Code != http.StatusOK {
		t.Fatalf("a patch without a destination: %d %s", rec.Code, rec.Body.String())
	}
	if rec := patch(`"mapping":{"kind":"explicit","items":[{"name":"PORT"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("a mapping patch: %d %s", rec.Code, rec.Body.String())
	}
	expect("patches without a destination", both)
	// Kept with buildTime is refused, and nothing changes.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","buildTime":true}`); rec.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rec.Body.String(), "cannot be combined with buildTime") {
		t.Fatalf("buildTime with kept options: %d %s", rec.Code, rec.Body.String())
	}
	expect("refused with buildTime", both)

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
	// Revoke.
	if rec := do("DELETE", route, ""); rec.Code >= 300 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	expect("revoked", both)
	if _, revoked := read(`SELECT id, revoked_at IS NOT NULL FROM sync_targets WHERE id = ?`, target); revoked != 1 {
		t.Fatal("the Target was not revoked")
	}

	// A create cannot set them either, on any platform, empty included;
	// nothing is created.
	targets := "/v1/organizations/acme/projects/api/environments/dev/sync-targets"
	for _, given := range []string{`"runtimeOnly":["A"]`, `"runtimeOnly":[]`, `"buildOnly":"C"`, `"buildOnly":null`} {
		option := strings.Split(given, `"`)[1]
		refused("a create with "+given, do("POST", targets, `{"connectionId":"`+coolify+`","destination":{"applicationUuid":"app-uuid-2",`+given+`},"mapping":{"kind":"wildcard"}}`), option)
	}
	refused("a GitHub create", do("POST", targets, `{"connectionId":"`+path("{gh}")+`","destination":{"repo":"options","runtimeOnly":["A"]},"mapping":{"kind":"wildcard"}}`), "runtimeOnly")
	if created, _ := read(`SELECT count(*), 0 FROM sync_targets WHERE canonical_destination LIKE '%app-uuid-2%' OR canonical_destination LIKE '%options%'`); created != "0" {
		t.Fatalf("%s Targets created", created)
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
