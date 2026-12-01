// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"go/build/constraint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/migration/manifest"
)

// releaseBuild runs the rest of a test as a release build does: the reverse
// refused from a schema whose data does not go back.
func releaseBuild(t *testing.T) {
	t.Helper()
	was := reverseTestBuild
	reverseTestBuild = false
	t.Cleanup(func() { reverseTestBuild = was })
}

// openJournal writes an open migration's journal as an older varlatch
// leaves it: no end of the rollback window recorded.
func openJournal(t *testing.T, in install, id string) {
	t.Helper()
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	doc := `{"format":1,"id":"` + id + `","phase":"open","history":[{"phase":"switched","at":"` + at + `"},{"phase":"open","at":"` + at + `"}]}` + "\n"
	if err := os.WriteFile(filepath.Join(in.data, JournalFile), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// From schema 11 (the viewer role, ADR-0068) a release's varlatchd starts
// no reverse migration, whatever its journal says: the barrier is refused
// before it opens (the service keeps serving), and the reverse export is
// refused before it writes anything, live or on a stopped varlatchd.
func TestAReleaseBuildRefusesTheReverseOfDataThatDoesNotGoBack(t *testing.T) {
	if db.SchemaVersion <= manifest.LastReversibleSchema {
		t.Skip("this varlatchd's data goes back to the TypeScript release")
	}
	releaseBuild(t)
	const id = "mig_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	in := newInstall(t, "backup_interval = off\n")
	start(t, in).stop(t)
	openJournal(t, in, id)
	// Its window reads closed, though the journal records no end of it.
	if open, err := migrationWindowOpen(in.data, time.Now()); err != nil || open {
		t.Fatalf("the window of an older open journal: %v %v", open, err)
	}

	// A stopped varlatchd's database.
	out := filepath.Join(t.TempDir(), "reverse.bundle")
	code, _, errOut := runAdmin(t, "migrate", "export", "--reverse", "--out", out, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "no reverse migration starts from it") || !strings.Contains(errOut, "nothing was written") {
		t.Fatalf("the stopped export: %d %q", code, errOut)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("the stopped export wrote %s: %v", out, err)
	}

	// The running varlatchd: no barrier, no export.
	r := start(t, in)
	defer r.stop(t)
	code, _, errOut = runAdmin(t, "migrate", "barrier", "--id", id, "--drain-seconds", "1", "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "no reverse migration starts from it") || !strings.Contains(errOut, "no barrier was opened") {
		t.Fatalf("the barrier: %d %q", code, errOut)
	}
	assertReadyz(t, r.addr)
	code, _, errOut = runAdmin(t, "migrate", "export", "--reverse", "--out", out, "--config", in.conf)
	if code != ExitFailure || !strings.Contains(errOut, "no reverse migration starts from it") {
		t.Fatalf("the live export: %d %q", code, errOut)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("the live export wrote %s: %v", out, err)
	}
}

// The override is in the test builds only: reverseguard_testbuild.go's
// constraint holds for none of the release's platforms without tags
// (go/release/build-assets.sh builds with none, GOFLAGS cleared).
func TestTheReverseOverrideIsNotInARelease(t *testing.T) {
	src, err := os.ReadFile("reverseguard_testbuild.go")
	if err != nil {
		t.Fatal(err)
	}
	var expr constraint.Expr
	for _, line := range strings.Split(string(src), "\n") {
		if constraint.IsGoBuild(line) {
			if expr, err = constraint.Parse(line); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if expr == nil {
		t.Fatal("reverseguard_testbuild.go has no //go:build line")
	}
	for _, p := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}, {"windows", "amd64"}} {
		if expr.Eval(func(tag string) bool {
			return tag == p[0] || tag == p[1] || tag == "unix" && p[0] != "windows" || strings.HasPrefix(tag, "go1.")
		}) {
			t.Fatalf("a build without tags for %s/%s includes the reverse override", p[0], p[1])
		}
	}
	for _, tag := range []string{"crashpoint", "rehearsal", "reversetest"} {
		if !expr.Eval(func(t string) bool { return t == tag || t == "linux" }) {
			t.Fatalf("the %s build lacks the reverse override", tag)
		}
	}
}
