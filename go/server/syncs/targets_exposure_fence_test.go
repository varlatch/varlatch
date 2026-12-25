// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/paritytest"
	"github.com/varlatch/varlatch/go/server/syncs"
	"github.com/varlatch/varlatch/go/server/write"
)

// A destination patch decides what it keeps, and whether a Coolify
// application's exposure changed, against the row its write job reads,
// never the Target as the request read it before the job: a change that
// lands in between is neither overwritten by the options of the earlier
// read nor mistaken for no change.
func TestExposureIsComparedInTheWriteJob(t *testing.T) {
	f, err := paritytest.Read(paritytest.Path("targets-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "varlatch.db")
	if err := paritytest.Prepare(path, f.Rows, targetsTables); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	store, err := storage.Open(ctx, storage.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	rootKEK, err := hex.DecodeString(f.RootKEK)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sent []string
	w := &write.Writer{Store: store, Gates: write.NewGates()}
	h, _, _ := targetsHandler(t, f.Version(), store, rootKEK, w, true, platforms(&sent, &mu))
	ids := targetsPath(t, f)
	target, org := ids("{tCoolify}"), ids("{acmeId}")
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
	row := func() (destination string, version, generation int64) {
		t.Helper()
		if err := store.Reader().QueryRowContext(ctx, `SELECT destination, version, generation FROM sync_targets WHERE id = ?`, target).
			Scan(&destination, &version, &generation); err != nil {
			t.Fatal(err)
		}
		return destination, version, generation
	}
	// raced sends a destination patch whose job waits on the Organization's
	// gate while meanwhile writes the Target's destination (as varlatchd
	// itself does, without a version change); its answer.
	raced := func(destination, meanwhile string) *httptest.ResponseRecorder {
		t.Helper()
		_, v, _ := row()
		_, release, err := w.Gates.Acquire(ctx, write.Organization(org, write.Exclusive))
		if err != nil {
			t.Fatal(err)
		}
		answered := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			req := httptest.NewRequest("PATCH", route, strings.NewReader(fmt.Sprintf(`{"expectedVersion":%d,"destination":%s}`, v, destination)))
			req.Header.Set("Authorization", "Bearer "+f.Tokens["alice"])
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			answered <- rec
		}()
		waitForGate(t, w, write.Organization(org, write.Shared))
		exec(`UPDATE sync_targets SET destination = ? WHERE id = ?`, meanwhile, target)
		release()
		select {
		case rec := <-answered:
			return rec
		case <-time.After(10 * time.Second):
			t.Fatal("the patch never answered")
			return nil
		}
	}

	// The request reads runtimeOnly API_KEY; before its job, the Target
	// becomes buildOnly ASSET_TOKEN. A patch that does not mention them
	// keeps what the job reads, and that is no exposure change: no fence.
	exec(`UPDATE sync_targets SET destination = ? WHERE id = ?`, `{"runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}`, target)
	_, _, generation := row()
	rec := raced(`{"applicationUuid":"app-uuid-1","deployAction":"restart"}`, `{"buildOnly":"ASSET_TOKEN","applicationUuid":"app-uuid-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the patch: %d %s", rec.Code, rec.Body.String())
	}
	if d, _, g := row(); d != `{"buildOnly":"ASSET_TOKEN","deployAction":"restart","applicationUuid":"app-uuid-1"}` || g != generation {
		t.Fatalf("kept from the job's row: %s, generation %d (was %d)", d, g, generation)
	}

	// The request reads runtimeOnly API_KEY and gives the same; before its
	// job, the Target becomes runtimeOnly DB_URL. Against the earlier read
	// nothing changes; against the job's row it does: written, and fenced.
	exec(`UPDATE sync_targets SET destination = ? WHERE id = ?`, `{"runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}`, target)
	_, _, generation = row()
	rec = raced(`{"applicationUuid":"app-uuid-1","runtimeOnly":["API_KEY"]}`, `{"runtimeOnly":"DB_URL","applicationUuid":"app-uuid-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the patch: %d %s", rec.Code, rec.Body.String())
	}
	if d, _, g := row(); d != `{"runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}` || g != generation+1 {
		t.Fatalf("a change against the job's row: %s, generation %d (was %d)", d, g, generation)
	}

	// A patch that leaves the exposure as the job finds it fences nothing,
	// whatever form it gives it in.
	_, _, generation = row()
	rec = raced(`{"applicationUuid":"app-uuid-1","runtimeOnly":"API_KEY"}`, `{"runtimeOnly":"API_KEY","applicationUuid":"app-uuid-1"}`)
	if _, _, g := row(); rec.Code != http.StatusOK || g != generation {
		t.Fatalf("an unchanged exposure: %d %s, generation %d (was %d)", rec.Code, rec.Body.String(), g, generation)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sent) > 0 {
		t.Errorf("sent %v; none of these calls a platform", sent)
	}
}

// A change of a Coolify application's exposure fences the run in
// progress: a run leased before the change commits starts no further
// request (here the change commits while its first request, a read, is in
// flight, so it creates nothing); the next run creates each name as the
// new options say. (A request already past the run's last check may still
// create one variable with the previous lists, the same state as the
// change landing a moment later: the lists govern variables created after
// it.)
func TestAnExposureChangeFencesARunInProgress(t *testing.T) {
	w := newEngineWorld(t)
	const app = "/applications/app-uuid-1"
	w.fake.mu.Lock()
	w.fake.coolify[app] = []map[string]any{} // nothing there yet: the run creates PORT and DATABASE_URL
	w.fake.mu.Unlock()
	f, err := paritytest.Read(paritytest.Path("converge-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var unused []string
	api := &write.Writer{Store: w.store, Gates: write.NewGates()}
	h, _, _ := targetsHandler(t, f.Version(), w.store, g7Base.rootKEK, api, true, platforms(&unused, &mu))
	var target string
	if err := w.store.Reader().QueryRowContext(context.Background(), `SELECT id FROM sync_targets WHERE canonical_destination = ?`, appOne).Scan(&target); err != nil {
		t.Fatal(err)
	}
	patch := func() {
		var v int64
		if err := w.store.Reader().QueryRowContext(context.Background(), `SELECT version FROM sync_targets WHERE id = ?`, target).Scan(&v); err != nil {
			t.Error(err)
			return
		}
		req := httptest.NewRequest("PATCH", "/v1/organizations/acme/projects/api/environments/production/sync-targets/"+target,
			strings.NewReader(fmt.Sprintf(`{"expectedVersion":%d,"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["DATABASE_URL"],"buildOnly":["PORT"]}}`, v)))
		req.Header.Set("Authorization", "Bearer "+f.Tokens["alice"])
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("the patch: %d %s", rec.Code, rec.Body.String())
		}
	}
	// The run's first request to the application (its read) is in flight
	// when the change commits.
	changed := false
	w.fake.beforeSend = func(r *http.Request) {
		if !changed && strings.Contains(r.URL.String(), app+"/") {
			changed = true
			patch()
		}
	}
	w.engine.RunOnce(context.Background(), syncs.RunOptions{})
	if !changed {
		t.Fatal("the run never reached the application")
	}
	w.fake.beforeSend = nil
	creates := func() []string {
		var out []string
		for _, line := range w.fake.take() {
			if strings.HasPrefix(line, "POST ") && strings.Contains(line, app+"/envs") {
				out = append(out, line)
			}
		}
		return out
	}
	if c := creates(); len(c) > 0 {
		t.Fatalf("the fenced run created %v", c)
	}
	w.engine.RunOnce(context.Background(), syncs.RunOptions{})
	if c := creates(); len(c) != 2 {
		t.Fatalf("the next run created %v", c)
	}
	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	got := map[string]string{}
	for _, r := range w.fake.coolify[app] {
		got[fmt.Sprint(r["key"])] = fmt.Sprintf("build=%v runtime=%v", r["is_buildtime"], r["is_runtime"])
	}
	if got["DATABASE_URL"] != "build=false runtime=true" || got["PORT"] != "build=true runtime=false" || len(got) != 2 {
		t.Fatalf("created %v", got)
	}
}

// A run leased after the change commits reads the new lists: each name it
// creates gets the exposure they give.
func TestARunAfterAnExposureChangeUsesIt(t *testing.T) {
	w := newEngineWorld(t)
	const app = "/applications/app-uuid-1"
	w.fake.mu.Lock()
	w.fake.coolify[app] = []map[string]any{}
	w.fake.mu.Unlock()
	f, err := paritytest.Read(paritytest.Path("converge-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var unused []string
	api := &write.Writer{Store: w.store, Gates: write.NewGates()}
	h, _, _ := targetsHandler(t, f.Version(), w.store, g7Base.rootKEK, api, true, platforms(&unused, &mu))
	var target string
	var v int64
	if err := w.store.Reader().QueryRowContext(context.Background(), `SELECT id, version FROM sync_targets WHERE canonical_destination = ?`, appOne).Scan(&target, &v); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PATCH", "/v1/organizations/acme/projects/api/environments/production/sync-targets/"+target,
		strings.NewReader(fmt.Sprintf(`{"expectedVersion":%d,"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["DATABASE_URL"],"buildOnly":["PORT"]}}`, v)))
	req.Header.Set("Authorization", "Bearer "+f.Tokens["alice"])
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the change: %d %s", rec.Code, rec.Body.String())
	}
	w.engine.RunOnce(context.Background(), syncs.RunOptions{})
	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	got := map[string]string{}
	for _, r := range w.fake.coolify[app] {
		got[fmt.Sprint(r["key"])] = fmt.Sprintf("build=%v runtime=%v", r["is_buildtime"], r["is_runtime"])
	}
	if got["DATABASE_URL"] != "build=false runtime=true" || got["PORT"] != "build=true runtime=false" || len(got) != 2 {
		t.Fatalf("created %v", got)
	}
}

// waitForGate waits until a job waits for g.
func waitForGate(t *testing.T, w *write.Writer, g write.Gate) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, waiting := range w.Gates.Waiting() {
			if waiting == g {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("nothing waited for %v", g)
		}
		time.Sleep(time.Millisecond)
	}
}

// An operator fixes an existing variable's flags in Coolify while a push
// is under way, after the push read the rows and passed its last check
// before the update of that variable: the update lands, and the flags stay
// as the operator set them, because an update in the current vocabulary
// sends none (Coolify keeps a flag a PATCH omits, as the fake does). The
// remediation the lists' documentation gives (change an existing variable
// in Coolify itself) is never undone by a push.
func TestAPushNeverUndoesAFlagChangedInCoolify(t *testing.T) {
	w := newEngineWorld(t)
	const app = "/applications/app-uuid-1"
	w.fake.mu.Lock()
	for _, r := range w.fake.coolify[app] {
		r["is_buildtime"], r["is_runtime"] = true, true // Coolify's default
	}
	w.fake.mu.Unlock()
	fixed := ""
	w.fake.beforeSend = func(r *http.Request) {
		if fixed != "" || r.Method != "PATCH" || !strings.Contains(r.URL.String(), app+"/envs") {
			return
		}
		// The update is past the engine's check and on its way: the
		// operator makes the variable runtime-only in Coolify now.
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		var sent map[string]any
		_ = json.Unmarshal(b, &sent)
		fixed = fmt.Sprint(sent["key"])
		w.fake.mu.Lock()
		defer w.fake.mu.Unlock()
		for _, row := range w.fake.coolify[app] {
			if row["key"] == fixed {
				row["is_buildtime"], row["is_runtime"] = false, true
			}
		}
	}
	w.engine.RunOnce(context.Background(), syncs.RunOptions{})
	w.fake.beforeSend = nil
	if fixed == "" {
		t.Fatal("the run updated nothing")
	}
	for _, line := range w.fake.take() {
		if strings.HasPrefix(line, "PATCH ") && strings.Contains(line, app+"/envs") &&
			(strings.Contains(line, "is_buildtime") || strings.Contains(line, "is_runtime")) {
			t.Errorf("an update sent an exposure flag: %s", line)
		}
	}
	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	for _, r := range w.fake.coolify[app] {
		if r["key"] == fixed {
			if r["is_buildtime"] != false || r["is_runtime"] != true {
				t.Fatalf("%s after the push: build=%v runtime=%v, want the operator's build=false runtime=true", fixed, r["is_buildtime"], r["is_runtime"])
			}
			return
		}
	}
	t.Fatalf("%s is gone", fixed)
}

// The fake Coolify models what every Coolify with the current vocabulary
// does with an update: a flag the PATCH omits keeps its stored value, and
// a flag it sends replaces it.
func TestTheFakeCoolifyKeepsAnOmittedFlag(t *testing.T) {
	fake := newFakePlatforms()
	const app = "/applications/app-uuid-1"
	fake.coolify[app][0]["is_buildtime"], fake.coolify[app][0]["is_runtime"] = false, true
	send := func(body string) {
		req, _ := http.NewRequest("PATCH", "https://coolify.public.example/api/v1"+app+"/envs", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer coolify-token")
		res, err := fake.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != 201 {
			t.Fatalf("%s: %d", body, res.StatusCode)
		}
	}
	key := fake.coolify[app][0]["key"]
	send(fmt.Sprintf(`{"key":%q,"value":"v1"}`, key))
	if r := fake.coolify[app][0]; r["is_buildtime"] != false || r["is_runtime"] != true || r["value"] != "v1" {
		t.Fatalf("after an update without flags: %v", r)
	}
	send(fmt.Sprintf(`{"key":%q,"value":"v2","is_buildtime":true}`, key))
	if r := fake.coolify[app][0]; r["is_buildtime"] != true || r["is_runtime"] != true || r["value"] != "v2" {
		t.Fatalf("after an update with one flag: %v", r)
	}
}
