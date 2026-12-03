// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"encoding/hex"
	"fmt"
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
	h, _, _ := targetsHandler(t, f.Version(), store, rootKEK, w, true, platforms(&sent, &mu), nil)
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

	// The fixture records a run of this Target in progress; with it gone,
	// no run blocks a change of the lists here.
	exec(`DELETE FROM sync_runs WHERE target_id = ?`, target)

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

// exposureWorld is the converge world with the API over its database, on
// the engine's clock, and Coolify's application app-uuid-1 emptied, so a
// run creates PORT and DATABASE_URL there.
type exposureWorld struct {
	*engineWorld
	h      http.Handler
	token  string
	target string
}

const exposureApp = "/applications/app-uuid-1"

func newExposureWorld(t *testing.T) *exposureWorld {
	t.Helper()
	w := newEngineWorld(t)
	w.fake.mu.Lock()
	w.fake.coolify[exposureApp] = []map[string]any{}
	w.fake.mu.Unlock()
	f, err := paritytest.Read(paritytest.Path("converge-v0.22.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var unused []string
	api := &write.Writer{Store: w.store, Gates: write.NewGates()}
	h, _, _ := targetsHandler(t, f.Version(), w.store, g7Base.rootKEK, api, true, platforms(&unused, &mu), w.engine.Now)
	x := &exposureWorld{engineWorld: w, h: h, token: f.Tokens["alice"]}
	if err := w.store.Reader().QueryRowContext(context.Background(), `SELECT id FROM sync_targets WHERE canonical_destination = ?`, appOne).Scan(&x.target); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *exposureWorld) route() string {
	return "/v1/organizations/acme/projects/api/environments/production/sync-targets/" + x.target
}

func (x *exposureWorld) do(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+x.token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, req)
	return rec
}

// stored is the Target's destination and version.
func (x *exposureWorld) stored() (string, int64) {
	var d string
	var v int64
	if err := x.store.Reader().QueryRowContext(context.Background(), `SELECT destination, version FROM sync_targets WHERE id = ?`, x.target).Scan(&d, &v); err != nil {
		x.t.Fatal(err)
	}
	return d, v
}

// patch sends fields as a PATCH at the Target's current version.
func (x *exposureWorld) patch(fields string) *httptest.ResponseRecorder {
	_, v := x.stored()
	return x.do("PATCH", x.route(), fmt.Sprintf(`{"expectedVersion":%d,%s}`, v, fields))
}

// creates is the requests creating a variable in the application since
// the last call.
func (x *exposureWorld) creates() []string {
	var out []string
	for _, line := range x.fake.take() {
		if strings.HasPrefix(line, "POST ") && strings.Contains(line, exposureApp+"/envs") {
			out = append(out, line)
		}
	}
	return out
}

// flags is each variable of the application's build-time and runtime flags.
func (x *exposureWorld) flags() map[string]string {
	x.fake.mu.Lock()
	defer x.fake.mu.Unlock()
	got := map[string]string{}
	for _, r := range x.fake.coolify[exposureApp] {
		got[fmt.Sprint(r["key"])] = fmt.Sprintf("build=%v runtime=%v", r["is_buildtime"], r["is_runtime"])
	}
	return got
}

const newExposure = `"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["DATABASE_URL"],"buildOnly":["PORT"]}`

// refusedWhileBusy: a 409 that says a push is running.
func refusedWhileBusy(t *testing.T, step string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"STATE_CHANGED"`) || !strings.Contains(rec.Body.String(), `"reason":"push-in-progress"`) {
		t.Fatalf("%s: %d %s", step, rec.Code, rec.Body.String())
	}
}

// A change of a Coolify application's runtimeOnly or buildOnly is refused
// while a run of the Target holds its lease: here the run is past its last
// check, its first create about to be sent. Nothing changes, the run
// creates its variables with the lists it read (none: Coolify's default),
// and once it has finished the change goes through and the next run that
// creates a variable uses the new lists.
func TestAnExposureChangeWaitsForARunningPush(t *testing.T) {
	x := newExposureWorld(t)
	var refused *httptest.ResponseRecorder
	var during string
	before, version := x.stored()
	x.fake.beforeSend = func(r *http.Request) {
		if refused == nil && r.Method == "POST" && strings.Contains(r.URL.String(), exposureApp+"/envs") {
			refused = x.patch(newExposure)
			d, v := x.stored()
			during = fmt.Sprintf("%s v%d", d, v)
		}
	}
	x.engine.RunOnce(context.Background(), syncs.RunOptions{})
	x.fake.beforeSend = nil
	if refused == nil {
		t.Fatal("the run never created a variable")
	}
	refusedWhileBusy(t, "during the push", refused)
	if want := fmt.Sprintf("%s v%d", before, version); during != want {
		t.Fatalf("the refused change wrote: %s, was %s", during, want)
	}
	if c := x.creates(); len(c) != 2 || strings.Contains(strings.Join(c, "\n"), "is_buildtime") {
		t.Fatalf("the run, with the lists it read, created %v", c)
	}
	if rec := x.patch(newExposure); rec.Code != http.StatusOK {
		t.Fatalf("after the push: %d %s", rec.Code, rec.Body.String())
	}
	// Deleted in Coolify: the next run creates them with the new lists.
	x.fake.mu.Lock()
	x.fake.coolify[exposureApp] = []map[string]any{}
	x.fake.mu.Unlock()
	x.later()
	x.engine.RunOnce(context.Background(), syncs.RunOptions{})
	if got := x.flags(); got["DATABASE_URL"] != "build=false runtime=true" || got["PORT"] != "build=true runtime=false" || len(got) != 2 {
		t.Fatalf("recreated %v", got)
	}
}

// A run leased after the change commits reads the new lists.
func TestARunAfterAnExposureChangeUsesIt(t *testing.T) {
	x := newExposureWorld(t)
	if rec := x.patch(newExposure); rec.Code != http.StatusOK {
		t.Fatalf("the change: %d %s", rec.Code, rec.Body.String())
	}
	x.engine.RunOnce(context.Background(), syncs.RunOptions{})
	if c := x.creates(); len(c) != 2 {
		t.Fatalf("created %v", c)
	}
	if got := x.flags(); got["DATABASE_URL"] != "build=false runtime=true" || got["PORT"] != "build=true runtime=false" || len(got) != 2 {
		t.Fatalf("created %v", got)
	}
}

// A pause clears the lease of a run whose last create is in flight; that
// request may still land, so a change of the lists is still refused while
// the run's row stands, and goes through once the run has finished.
func TestAPausedRunsLastRequestStillBlocksAnExposureChange(t *testing.T) {
	x := newExposureWorld(t)
	posts := 0
	var paused, refused *httptest.ResponseRecorder
	x.fake.beforeSend = func(r *http.Request) {
		if r.Method != "POST" || !strings.Contains(r.URL.String(), exposureApp+"/envs") {
			return
		}
		if posts++; posts == 2 { // the run's last create, past its last check
			paused = x.do("POST", x.route()+"/pause", "{}")
			refused = x.patch(newExposure)
		}
	}
	x.engine.RunOnce(context.Background(), syncs.RunOptions{})
	x.fake.beforeSend = nil
	if paused == nil || paused.Code != http.StatusOK {
		t.Fatalf("the pause: %v", paused)
	}
	refusedWhileBusy(t, "after the pause, during the last request", refused)
	if rec := x.patch(newExposure); rec.Code != http.StatusOK {
		t.Fatalf("after the run: %d %s", rec.Code, rec.Body.String())
	}
}

// Only a live lease, or a run row within its deadline and the settle
// allowance, blocks a change; an expired lease and a run row past that
// point (a crashed run's) do not. Updates that leave the lists as they are
// are never refused.
func TestOnlyALiveLeaseOrRunRowBlocksAnExposureChange(t *testing.T) {
	x := newExposureWorld(t)
	now := x.engine.Now().UnixMicro()
	second := time.Second.Microseconds()
	x.exec(`UPDATE sync_targets SET lease_expires_at = ? WHERE id = ?`, now+60*second, x.target)
	refusedWhileBusy(t, "a live lease", x.patch(newExposure))
	for _, fields := range []string{`"destination":{"applicationUuid":"app-uuid-1"}`, `"destination":{"applicationUuid":"app-uuid-1","deployAction":"restart"}`, `"removeOrphans":true`} {
		if rec := x.patch(fields); rec.Code != http.StatusOK {
			t.Fatalf("%s under a live lease: %d %s", fields, rec.Code, rec.Body.String())
		}
	}
	x.exec(`UPDATE sync_targets SET lease_expires_at = ? WHERE id = ?`, now-second, x.target)
	if rec := x.patch(`"destination":{"applicationUuid":"app-uuid-1","runtimeOnly":["A"]}`); rec.Code != http.StatusOK {
		t.Fatalf("an expired lease: %d %s", rec.Code, rec.Body.String())
	}
	settle := syncs.PushSettle().Microseconds()
	x.exec(`INSERT INTO sync_runs (target_id, generation, started_at, deadline) VALUES (?, 999, ?, ?)`, x.target, now-300*second, now-second)
	refusedWhileBusy(t, "a run row just past its deadline", x.patch(newExposure))
	x.exec(`UPDATE sync_runs SET deadline = ? WHERE target_id = ? AND generation = 999`, now-settle-second, x.target)
	if rec := x.patch(newExposure); rec.Code != http.StatusOK {
		t.Fatalf("a run row past its deadline and the settle allowance: %d %s", rec.Code, rec.Body.String())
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
