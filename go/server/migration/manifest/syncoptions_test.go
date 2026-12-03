// SPDX-License-Identifier: AGPL-3.0-or-later

package manifest

import (
	"testing"

	"github.com/varlatch/varlatch/go/server/migration/canonical"
)

// A Sync Target's destination crosses a migration as a whole jsonb value,
// copied: a Coolify application's runtimeOnly and buildOnly options, like
// every other option in it, arrive as they were, never dropped by a column
// list or a transformation.
func TestTheManifestCopiesATargetsDestinationWhole(t *testing.T) {
	m := load(t)
	var found bool
	for _, table := range m.Tables {
		if table.Source != "sync_targets" {
			continue
		}
		if table.Action != Copy || table.Target != "sync_targets" || table.Transformation != "" {
			t.Fatalf("sync_targets: %s to %s, transformation %q", table.Action, table.Target, table.Transformation)
		}
		for _, c := range table.Columns {
			if c.Source == "destination" {
				found = true
				if c.Type != "jsonb" || c.Target != "destination" || c.LeftOut != nil {
					t.Fatalf("destination: %+v", c)
				}
			}
		}
	}
	if !found {
		t.Fatal("the manifest has no sync_targets.destination")
	}
	const want = `{"buildOnly":"ASSET_TOKEN","runtimeOnly":"API_KEY,DB_URL","applicationUuid":"app-1"}`
	got, err := canonical.JsonbText([]byte(`{"applicationUuid": "app-1", "runtimeOnly": "API_KEY,DB_URL", "buildOnly": "ASSET_TOKEN"}`))
	if err != nil || got != want {
		t.Fatalf("the destination as copied: %s, %v", got, err)
	}
}
