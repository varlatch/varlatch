// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/varlatch/varlatch/go/server/syncs"
)

// The engine honours a Coolify application Target's stored runtimeOnly and
// buildOnly: after rows are deleted in Coolify, the repair that creates
// them again sends each name's exposure (runtime-only: is_buildtime false,
// is_runtime true; build-only: the reverse), and a name in neither is sent
// no flag, Coolify's default, as before.
func TestARepairRecreatesARowWithItsStoredExposure(t *testing.T) {
	w := newEngineWorld(t)
	w.exec(`UPDATE sync_targets SET destination = ? WHERE canonical_destination = ?`,
		`{"buildOnly":"PORT","runtimeOnly":"DATABASE_URL","applicationUuid":"app-uuid-1"}`, appOne)
	w.engine.RunOnce(context.Background(), syncs.RunOptions{})
	w.recover()
	const app = "/applications/app-uuid-1"
	w.fake.mu.Lock()
	names := map[string]bool{}
	for _, r := range w.fake.coolify[app] {
		names[fmt.Sprint(r["key"])] = true
	}
	w.fake.coolify[app] = []map[string]any{} // deleted in Coolify
	w.fake.mu.Unlock()
	if !names["DATABASE_URL"] || !names["PORT"] {
		t.Fatalf("the application holds %v before the deletion", names)
	}
	w.later()
	w.engine.RunOnce(context.Background(), syncs.RunOptions{})

	w.fake.mu.Lock()
	defer w.fake.mu.Unlock()
	recreated := map[string]map[string]any{}
	for _, r := range w.fake.coolify[app] {
		recreated[fmt.Sprint(r["key"])] = r
	}
	for name := range names {
		r, ok := recreated[name]
		if !ok {
			t.Fatalf("%s was not recreated: %v", name, w.fake.coolify[app])
		}
		build, hasBuild := r["is_buildtime"]
		runtime, hasRuntime := r["is_runtime"]
		switch name {
		case "DATABASE_URL":
			if build != false || runtime != true {
				t.Errorf("%s (runtime-only) recreated with is_buildtime %v, is_runtime %v", name, build, runtime)
			}
		case "PORT":
			if build != true || runtime != false {
				t.Errorf("%s (build-only) recreated with is_buildtime %v, is_runtime %v", name, build, runtime)
			}
		default:
			if hasBuild || hasRuntime {
				t.Errorf("%s (neither) recreated with flags: %v", name, r)
			}
		}
	}
}
