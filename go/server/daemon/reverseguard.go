// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"fmt"

	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/migration/manifest"
)

// reverseTestBuild lets a reverse migration start from a varlatchd whose
// data does not go back to the TypeScript release: true in the test builds
// that reverse this release's varlatchd on purpose (G5 and the rehearsals:
// the crashpoint, rehearsal and reversetest tags, reverseguard_testbuild.go)
// and in this package's own tests (reverseguard_init_test.go). A release
// build never sets it.
var reverseTestBuild bool

// reverseRefusal is why this varlatchd starts no reverse migration (ADR-0068
// Decision 8): its schema holds data a reverse does not carry back to the
// TypeScript release (manifest.LastReversibleSchema; from schema 11 the
// viewer role, which the TypeScript membership CHECK refuses). It is held
// before a reverse barrier opens and before any reverse export, live or on
// a stopped varlatchd's database, whatever the migration's journal says (a
// journal an older varlatch opened records no end of its window). nil when
// the data goes back.
func reverseRefusal() error {
	if db.SchemaVersion <= manifest.LastReversibleSchema || reverseTestBuild {
		return nil
	}
	return fmt.Errorf("this varlatchd's database is of schema %d, whose data a reverse migration does not carry back to the TypeScript release (schema %d and earlier only): no reverse migration starts from it", db.SchemaVersion, manifest.LastReversibleSchema)
}
