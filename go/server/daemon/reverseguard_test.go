// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"encoding/json"
	"go/build/constraint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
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
func TestReleaseRefusesReverse(t *testing.T) {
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
	for _, tag := range []string{"rehearsal", "reversetest"} {
		if !expr.Eval(func(t string) bool { return t == tag || t == "linux" }) {
			t.Fatalf("the %s build lacks the reverse override", tag)
		}
	}
	// The crash points alone do not reverse (G5's forward interruptions).
	if expr.Eval(func(t string) bool { return t == "crashpoint" || t == "linux" }) {
		t.Fatal("the crashpoint build includes the reverse override")
	}
}

// What an older varlatch does to an open migration into data that does not
// go back, one admin migrate state --write after another: varlatchd records
// that the migration has no rollback window as the journal is written open,
// keeps that record when a journal comes without it,
// refuses another, refuses the journal going on to the reverse (nothing
// written, open still), and takes the finished journal with the same
// record (--finish).
func TestOlderCLIReverseRefused(t *testing.T) {
	if db.SchemaVersion <= manifest.LastReversibleSchema {
		t.Skip("this varlatchd's data goes back to the TypeScript release")
	}
	releaseBuild(t)
	const id = "mig_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	in := newInstall(t, "backup_interval = off\n")
	start(t, in).stop(t)
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	journal := func(phase, window string) []byte {
		steps := `{"phase":"switched","at":"` + at + `"},{"phase":"open","at":"` + at + `"}`
		if phase != "open" {
			steps += `,{"phase":"` + phase + `","at":"` + at + `"}`
		}
		return []byte(`{"format":1,"id":"` + id + `","phase":"` + phase + `"` + window + `,"history":[` + steps + `]}`)
	}
	state := func() (string, string) {
		t.Helper()
		code, out, errOut := migrateWith(t, in.conf, nil, "state", "--config", in.conf)
		if code != ExitOK {
			t.Fatalf("state: %d %q", code, errOut)
		}
		var doc struct {
			Journal struct {
				Phase       string `json:"phase"`
				WindowEnded *struct {
					Release, At string
				} `json:"windowEnded"`
			} `json:"journal"`
			Reversible bool `json:"reversible"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Reversible {
			t.Fatalf("state: %q %v", out, err)
		}
		if doc.Journal.WindowEnded == nil {
			return doc.Journal.Phase, ""
		}
		return doc.Journal.Phase, `,"windowEnded":{"release":"` + doc.Journal.WindowEnded.Release + `","at":"` + doc.Journal.WindowEnded.At + `"}`
	}

	if code, _, errOut := migrateWith(t, in.conf, journal("open", ""), "state", "--write", "--config", in.conf); code != ExitOK {
		t.Fatalf("the open journal: %d %q", code, errOut)
	}
	phase, record := state()
	if phase != "open" || !strings.Contains(record, `"release":"`+buildinfo.Version+`"`) {
		t.Fatalf("after the open journal: %s %q", phase, record)
	}
	// Written again without it: kept as it was.
	if code, _, errOut := migrateWith(t, in.conf, journal("open", ""), "state", "--write", "--config", in.conf); code != ExitOK {
		t.Fatalf("the open journal again: %d %q", code, errOut)
	}
	if _, again := state(); again != record {
		t.Fatalf("the record changed: %q, was %q", again, record)
	}
	// Another record is refused.
	other := `,"windowEnded":{"release":"0.50.0","at":"` + at + `"}`
	if code, _, errOut := migrateWith(t, in.conf, journal("open", other), "state", "--write", "--config", in.conf); code != ExitFailure || !strings.Contains(errOut, "does not change") {
		t.Fatalf("another record: %d %q", code, errOut)
	}
	// The reverse's first phase, as an older varlatch writes it: refused.
	if code, _, errOut := migrateWith(t, in.conf, journal("rollback", ""), "state", "--write", "--config", in.conf); code != ExitFailure || !strings.Contains(errOut, "no reverse migration starts from it") {
		t.Fatalf("the reverse: %d %q", code, errOut)
	}
	if phase, _ := state(); phase != "open" {
		t.Fatalf("after the refused reverse: %s", phase)
	}
	// --finish, with Go's record.
	if code, _, errOut := migrateWith(t, in.conf, journal("finished", record), "state", "--write", "--config", in.conf); code != ExitOK {
		t.Fatalf("finished: %d %q", code, errOut)
	}
	if phase, _ := state(); phase != "finished" {
		t.Fatalf("after finished: %s", phase)
	}
}

// The reverse's phases and rolled back are entered only from a reverse
// under way, or by the reverse's start (rollback, over the same
// migration's open journal): never straight from open into a later
// reverse phase or rolled back, from another phase, or without a journal.
// A test build, so the reverse itself may start.
func TestTheReverseIsEnteredOnlyFromItsStart(t *testing.T) {
	const id = "mig_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	in := newInstall(t, "backup_interval = off\n")
	start(t, in).stop(t)
	write := func(phase string) (int, string) {
		t.Helper()
		code, _, errOut := migrateWith(t, in.conf, journalText(id, phase), "state", "--write", "--config", in.conf)
		return code, errOut
	}
	phase := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(in.data, JournalFile))
		if os.IsNotExist(err) {
			return ""
		}
		h, err := parseJournal(b)
		if err != nil {
			t.Fatal(err)
		}
		return h.Phase
	}
	// No journal yet.
	for _, p := range []string{"rollback", "rollback-exported", "rolled-back"} {
		if code, errOut := write(p); code != ExitFailure || !strings.Contains(errOut, "only from a reverse under way") {
			t.Fatalf("%s over no journal: %d %q", p, code, errOut)
		}
		if got := phase(); got != "" {
			t.Fatalf("%s over no journal wrote %s", p, got)
		}
	}
	// Switched, not open yet.
	if code, errOut := write("switched"); code != ExitOK {
		t.Fatalf("switched: %d %q", code, errOut)
	}
	if code, errOut := write("rollback"); code != ExitFailure || !strings.Contains(errOut, "in phase switched") {
		t.Fatalf("rollback over switched: %d %q", code, errOut)
	}
	// Open: only the reverse's first phase.
	openJournal(t, in, id)
	for _, p := range []string{"rollback-exported", "rollback-checked", "rollback-transfer", "rolled-back"} {
		if code, errOut := write(p); code != ExitFailure || !strings.Contains(errOut, "only from a reverse under way") {
			t.Fatalf("%s over open: %d %q", p, code, errOut)
		}
		if got := phase(); got != "open" {
			t.Fatalf("%s over open wrote %s", p, got)
		}
	}
	// Open with the window's end recorded (an upgrade's record): no reverse
	// starts, whether the record is Go's alone or the journal written
	// carries it too.
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	window := `"windowEnded":{"release":"0.50.1","at":"` + at + `"}`
	ended := `{"format":1,"id":"` + id + `","phase":"open",` + window + `,"history":[{"phase":"switched","at":"` + at + `"},{"phase":"open","at":"` + at + `"}]}` + "\n"
	if err := os.WriteFile(filepath.Join(in.data, JournalFile), []byte(ended), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, errOut := write("rollback"); code != ExitFailure || !strings.Contains(errOut, "rollback window ended with varlatchd 0.50.1") {
		t.Fatalf("rollback over an open journal whose window ended: %d %q", code, errOut)
	}
	// Over a plain open journal, the journal written carrying the record.
	openJournal(t, in, id)
	withRecord := []byte(`{"format":1,"id":"` + id + `","phase":"rollback",` + window + `,"source":{"dir":"/srv/old"},"history":[]}`)
	if code, _, errOut := migrateWith(t, in.conf, withRecord, "state", "--write", "--config", in.conf); code != ExitFailure || !strings.Contains(errOut, "rollback window ended") {
		t.Fatalf("rollback carrying the record: %d %q", code, errOut)
	}
	if got := phase(); got != "open" {
		t.Fatalf("after the refused reverses: %s", got)
	}
	if w, err := journalWindow(mustRead(t, filepath.Join(in.data, JournalFile))); err != nil || w != nil {
		t.Fatalf("the refused reverse wrote the record: %+v %v", w, err)
	}
	// The reverse started goes on, to rolled back, and stays there.
	openJournal(t, in, id)
	for _, p := range []string{"rollback", "rollback-exported", "rollback-imported", "rollback-checked", "rollback-transfer", "rolled-back", "rolled-back"} {
		if code, errOut := write(p); code != ExitOK {
			t.Fatalf("%s in the reverse: %d %q", p, code, errOut)
		}
	}
	if got := phase(); got != "rolled-back" {
		t.Fatalf("after the reverse: %s", got)
	}
}

// From schema 11 the reverse is refused by varlatchd itself, not by the
// record of the window's end: an open journal without one (as an older
// varlatch opened it) is refused the reverse's first phase, offline and
// beside the running varlatchd, and is left byte for byte as it was.
func TestTheReverseIsRefusedWithoutTheWindowRecord(t *testing.T) {
	if db.SchemaVersion <= manifest.LastReversibleSchema {
		t.Skip("this varlatchd's data goes back to the TypeScript release")
	}
	releaseBuild(t)
	const id = "mig_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	in := newInstall(t, "backup_interval = off\n")
	start(t, in).stop(t)
	openJournal(t, in, id)
	path := filepath.Join(in.data, JournalFile)
	before := mustRead(t, path)
	refused := func(where string) {
		t.Helper()
		if code, _, errOut := migrateWith(t, in.conf, journalText(id, "rollback"), "state", "--write", "--config", in.conf); code != ExitFailure || !strings.Contains(errOut, "no reverse migration starts from it") {
			t.Fatalf("rollback %s: %d %q", where, code, errOut)
		}
		if after := mustRead(t, path); string(after) != string(before) {
			t.Fatalf("rollback %s changed the journal: %s", where, after)
		}
	}
	refused("offline")
	r := start(t, in)
	defer r.stop(t)
	refused("beside the running varlatchd")
}

// admin migrate state reading never writes: not the window's end on an
// open journal whose data does not go back, offline, with the data
// directory's lock held by another command, or beside the running
// varlatchd.
func TestAReadNeverWritesTheJournal(t *testing.T) {
	if db.SchemaVersion <= manifest.LastReversibleSchema {
		t.Skip("this varlatchd's data goes back to the TypeScript release")
	}
	releaseBuild(t)
	const id = "mig_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	in := newInstall(t, "backup_interval = off\n")
	start(t, in).stop(t)
	openJournal(t, in, id)
	path := filepath.Join(in.data, JournalFile)
	before := mustRead(t, path)
	read := func(where string) {
		t.Helper()
		code, out, errOut := migrateWith(t, in.conf, nil, "state", "--config", in.conf)
		if code != ExitOK || !strings.Contains(out, `"reversible":false`) {
			t.Fatalf("state %s: %d %q %q", where, code, out, errOut)
		}
		if after := mustRead(t, path); string(after) != string(before) {
			t.Fatalf("state %s wrote the journal: %s", where, after)
		}
	}
	read("offline")
	unlock, err := lockDataDir(in.data)
	if err != nil {
		t.Fatal(err)
	}
	read("with the lock held elsewhere")
	unlock()
	r := start(t, in)
	defer r.stop(t)
	read("beside the running varlatchd")
}
