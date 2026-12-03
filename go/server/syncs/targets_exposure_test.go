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

// A Coolify application Target's runtimeOnly and buildOnly options are set
// on a create and by a destination patch (a list or a comma-separated
// string, stored canonical), refused where they cannot be (a name in both,
// with the Target-wide buildTime, an invalid name, too many names, a
// service, another platform), cleared when given empty or null, and kept by
// every path that does not give them: a destination patch that changes
// other fields, a patch without a destination, a Connection re-point, a
// credential replacement, pause, resume and revoke.
func TestCoolifyExposureOptionsAreSetAndKept(t *testing.T) {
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
	refused := func(step string, rec *httptest.ResponseRecorder, want string) {
		t.Helper()
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%s: %d %s", step, rec.Code, rec.Body.String())
		}
	}

	// The fixture records a run of this Target in progress (its row's
	// deadline far ahead): a change of the lists waits for it, and nothing
	// changes. Once it is gone, they can be set.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["API_KEY"]}`); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), `"reason":"push-in-progress"`) {
		t.Fatalf("during the fixture's run: %d %s", rec.Code, rec.Body.String())
	}
	expect("refused during a run", `{"applicationUuid":"app-uuid-1"}`)
	exec(`DELETE FROM sync_runs WHERE target_id = ?`, target)

	// Set by a destination patch: a list or a comma-separated string,
	// stored sorted and deduplicated, answered and audited.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["DB_URL","API_KEY","DB_URL"],"buildOnly":"ASSET_TOKEN"}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"runtimeOnly":"API_KEY,DB_URL"`) {
		t.Fatalf("set: %d %s", rec.Code, rec.Body.String())
	}
	expect("set", both)
	metadata, _ := read(`SELECT metadata, 0 FROM audit_events WHERE event_type = 'sync.target_updated' ORDER BY event_order DESC LIMIT 1`)
	if !strings.Contains(metadata, `"runtimeOnly":"API_KEY,DB_URL"`) || !strings.Contains(metadata, `"buildOnly":"ASSET_TOKEN"`) {
		t.Errorf("audited %s", metadata)
	}
	// Refused where they cannot be, and nothing changes.
	many := make([]string, 501)
	for i := range many {
		many[i] = fmt.Sprintf(`"N%d"`, i)
	}
	for _, tc := range []struct{ given, want string }{
		{`"runtimeOnly":["A"],"buildOnly":"A"`, "runtimeOnly and buildOnly both list"},
		{`"buildTime":"false","runtimeOnly":["A"]`, "runtimeOnly cannot be combined with buildTime"},
		{`"runtimeOnly":["1A"]`, "is not an env key"},
		{`"buildOnly":[` + strings.Join(many, ",") + `]`, "Coolify buildOnly lists at most 500 names"},
		{`"buildOnly":true`, "Coolify buildOnly must be a list of env keys"},
	} {
		refused(tc.given, patch(`"destination":{"applicationUuid":"app-uuid-1",`+tc.given+`}`), tc.want)
	}
	expect("refused", both)

	// A patch that changes other fields keeps them.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","deployAction":"restart","platformExpands":["HOST"]}`); rec.Code != http.StatusOK {
		t.Fatalf("a patch without them: %d %s", rec.Code, rec.Body.String())
	}
	expect("a patch without them", `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL","deployAction":"restart","applicationUuid":"app-uuid-1","platformExpands":"HOST"}`)
	// A client that sends back the whole destination it read changes
	// nothing of them; another order or form is the same options.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":"API_KEY,DB_URL","buildOnly":"ASSET_TOKEN"}`); rec.Code != http.StatusOK {
		t.Fatalf("the destination sent back: %d %s", rec.Code, rec.Body.String())
	}
	expect("sent back", both)
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["DB_URL","API_KEY"]}`); rec.Code != http.StatusOK {
		t.Fatalf("reordered: %d %s", rec.Code, rec.Body.String())
	}
	expect("reordered", both)
	// Given empty or null, an option is cleared; then set again.
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","buildOnly":[]}`); rec.Code != http.StatusOK {
		t.Fatalf("cleared: %d %s", rec.Code, rec.Body.String())
	}
	expect("buildOnly cleared", `{"runtimeOnly":"API_KEY,DB_URL","applicationUuid":"app-uuid-1"}`)
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":null}`); rec.Code != http.StatusOK {
		t.Fatalf("cleared: %d %s", rec.Code, rec.Body.String())
	}
	expect("runtimeOnly cleared", `{"applicationUuid":"app-uuid-1"}`)
	if rec := patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":"API_KEY,DB_URL","buildOnly":["ASSET_TOKEN"]}`); rec.Code != http.StatusOK {
		t.Fatalf("set again: %d %s", rec.Code, rec.Body.String())
	}
	expect("set again", both)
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

	// A create sets them.
	targets := "/v1/organizations/acme/projects/api/environments/dev/sync-targets"
	if rec := do("POST", targets, `{"connectionId":"`+coolify+`","destination":{"applicationUuid":"app-uuid-2","runtimeOnly":"B,A","buildOnly":["C"]},"mapping":{"kind":"wildcard"}}`); rec.Code != http.StatusCreated ||
		!strings.Contains(rec.Body.String(), `"runtimeOnly":"A,B"`) || !strings.Contains(rec.Body.String(), `"buildOnly":"C"`) {
		t.Fatalf("a create: %d %s", rec.Code, rec.Body.String())
	}
	if d, _ := read(`SELECT destination, 0 FROM sync_targets WHERE canonical_destination LIKE '%app-uuid-2%'`); d != `{"buildOnly":"C","runtimeOnly":"A,B","applicationUuid":"app-uuid-2"}` {
		t.Fatalf("created %s", d)
	}
	// A service, another platform, or options that cannot be: refused,
	// and nothing is created.
	for _, tc := range []struct{ connection, destination, want string }{
		{coolify, `{"serviceUuid":"svc-uuid-2","runtimeOnly":["A"]}`, "A Coolify service takes no runtimeOnly option"},
		{coolify, `{"applicationUuid":"app-uuid-3","runtimeOnly":["A"],"buildOnly":"A"}`, "runtimeOnly and buildOnly both list"},
		{coolify, `{"applicationUuid":"app-uuid-3","buildTime":"true","buildOnly":["A"]}`, "buildOnly cannot be combined with buildTime"},
		{path("{gh}"), `{"repo":"options","runtimeOnly":["A"]}`, "A GitHub destination takes no runtimeOnly option"},
	} {
		refused("a create with "+tc.destination, do("POST", targets, `{"connectionId":"`+tc.connection+`","destination":`+tc.destination+`,"mapping":{"kind":"wildcard"}}`), tc.want)
	}
	if created, _ := read(`SELECT count(*), 0 FROM sync_targets WHERE canonical_destination LIKE '%app-uuid-3%' OR canonical_destination LIKE '%svc-uuid-2%' OR canonical_destination LIKE '%options%'`); created != "0" {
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
