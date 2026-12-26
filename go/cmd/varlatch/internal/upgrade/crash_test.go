// SPDX-License-Identifier: Apache-2.0

//go:build linux

package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/release"
	journal "github.com/varlatch/varlatch/go/lib/upgradejournal"
)

// The upgrade's crash safety, tried at every point of it: a host whose
// releases are stand-ins (text files) and whose databases are small text
// files, so that thousands of interrupted upgrades run in a minute. A run is
// killed after each change it makes (or the power is cut: what was not
// synced is lost), the host reboots, and the next run finishes or undoes
// it. Whatever happened, one whole database of known identity is served at
// the end, with every write a client was told was stored.
//
// A database is a file of lines: "db <identity>", "schema <n>" and a
// "write <n>" for each client's write; its log, "wal <identity>" and more
// writes.

const (
	standFrom, standTo = "0.50.0-rc.4", "0.50.0-rc.5"
	oldFrom            = "0.50.0-rc.3" // reads no journal
)

type standHost struct {
	t              *testing.T
	dir, bin, data string
	conf           string
	from, to       string
	badTo          bool // To fails its health checks
	badFrom        bool // From does, once it is not the first installed
	keeps          bool // To is rollback-safe: From opens its database
	// limited is what schema identity adds: its count of limited OIDC
	// bindings (`,"limitedOidcBindings":1`), or nothing.
	limited string
	crash   func(string) bool
	// The writes the pre-upgrade snapshot holds, and those made when a
	// rollback restored it.
	snapshot, rolled int
	svc              *standService
	boots            int
	shadow           *shadow
}

// standIn is a release's varlatchd: its version and schema, and what it
// answers as its status.
func standIn(version string, schema int, status string) string {
	return fmt.Sprintf("release %s schema %d\n%s", version, schema, status)
}

// run is a stand-in run: what its varlatchd admin would do.
func (h *standHost) run(binary string, args ...string) ([]byte, error) {
	var version string
	var schema int
	head, status, _ := strings.Cut(h.read(binary), "\n")
	if n, _ := fmt.Sscanf(head, "release %s schema %d", &version, &schema); n != 2 {
		return nil, fmt.Errorf("%s is no varlatchd: %q", binary, head)
	}
	switch strings.Join(args[1:3], " ") {
	case "backup run":
		archive := filepath.Join(h.data, "backups", "a.vltbak")
		if err := os.MkdirAll(filepath.Dir(archive), 0o700); err != nil {
			return nil, err
		}
		h.put(archive, h.database(), 0o600)
		h.snapshot = h.svc.writes + 1
		return fmt.Appendf(nil, `{"path":%q,"createdAt":"2026-11-24T00:00:00Z","archiveId":"archive-1","capture":{"dumpBytes":100}}`, archive), nil
	case "backup restore":
		if slices.Contains(args, "--json") {
			archive := h.read(args[len(args)-1])
			return fmt.Appendf(nil, `{"archiveId":"archive-1","installation":"inst_original","history":%d,"sessions":0}`, strings.Count(archive, "write ")), nil
		}
		return nil, h.restore(args)
	case "changes --after":
		after, _ := strconv.Atoi(args[3])
		return fmt.Appendf(nil, `{"after":%d,"total":%d,"byType":{},"latest":[],"revocationsTotal":0,"revocations":[]}`, after, strings.Count(h.database(), "write ")-after), nil
	case "schema status":
		content, database := h.database(), "null"
		n := 0
		if _, err := fmt.Sscanf(content, "db original\nschema %d\n", &n); err == nil {
			database = fmt.Sprintf(`{"schemaVersion":%d}`, n)
		}
		return fmt.Appendf(nil, `{"opens":%v,"dataDir":%q,"database":%s}`, n == schema || n > schema && h.keeps || n == 0, h.data, database), nil
	case "schema upgrade":
		f := args[len(args)-1]
		content, log := h.read(f), h.read(f+walSuffix)
		if log != "" {
			if !strings.HasPrefix(log, walHead(content)) {
				h.svc.fault("a copy with another's log: %q beside %q", log, content)
			}
			content += log[strings.Index(log, "\n")+1:]
			_ = os.Remove(f + walSuffix)
		}
		h.put(f, strings.Replace(content, "schema 1\n", fmt.Sprintf("schema %d\n", schema), 1), 0o600)
		return fmt.Appendf(nil, `{"to":%d}`, schema), nil
	case "schema identity":
		// Whose, by its first line, and how far, by its writes.
		content, log := h.read(args[len(args)-1]), h.read(args[len(args)-1]+walSuffix)
		if log != "" && !strings.HasPrefix(log, walHead(content)) {
			return nil, errors.New("another's log")
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(content, "db "), "\n")
		of := h.from
		if !strings.Contains(content, "schema 1\n") {
			of = h.to
		}
		return fmt.Appendf(nil, `{"installation":"inst_%s","history":%d,"release":%q%s}`, name, strings.Count(content+log, "write "), of, h.limited), nil
	case "status --json":
		if h.svc.running != version {
			return nil, errors.New("it is not running")
		}
		return []byte(status), nil
	}
	return nil, fmt.Errorf("no stand-in for %q", args)
}

// database is the database with what its log holds.
func (h *standHost) database() string {
	content, log := h.read(filepath.Join(h.data, databaseFile)), h.read(filepath.Join(h.data, databaseFile+walSuffix))
	return content + log[strings.Index(log, "\n")+1:]
}

// restore is `admin backup restore` as varlatchd does it: a gate, the log
// removed, the database replaced by one rename, the hold, the gate removed;
// killed and cut at each.
func (h *standHost) restore(args []string) error {
	archive := h.read(args[len(args)-1])
	if !strings.HasPrefix(archive, "db original\n") {
		return fmt.Errorf("not an archive: %q", archive)
	}
	if slices.Contains(args, "--check") {
		return nil
	}
	if h.svc.running != "" {
		return errors.New("varlatchd is running")
	}
	db := filepath.Join(h.data, databaseFile)
	for _, step := range []struct {
		name string
		do   func()
	}{
		{"gate", func() {
			h.put(filepath.Join(h.data, "maintenance.json"), `{"id":"x","kind":"restore","phase":"paused","archiveId":"archive-1"}`, 0o600)
			h.shadow.stored(h.data, filepath.Join(h.data, "maintenance.json"))
		}},
		{"opened", func() {
			_ = os.Mkdir(filepath.Join(h.data, ".restore-work"), 0o700)
			h.put(filepath.Join(h.data, ".restore-work", "database"), archive, 0o600)
			h.shadow.entries(h.data)
		}},
		{"staged", func() {
			h.put(db+".restore", archive, 0o600)
			h.shadow.stored(h.data, db+".restore")
		}},
		{"log", func() {
			_ = os.Remove(db + walSuffix)
			h.shadow.stored(h.data, db+walSuffix)
		}},
		{"renamed", func() {
			h.rolled = h.svc.writes + 1
			_ = os.Rename(db+".restore", db)
			h.shadow.stored(h.data, db)
			h.shadow.stored(h.data, db+".restore")
		}},
		{"reconciled", func() { h.svc.log("restored\n") }},
		{"held", func() {
			h.put(filepath.Join(h.data, backup.HoldFile), `{"archiveId":"archive-1","restoredAt":"t"}`, 0o600)
			h.shadow.stored(h.data, filepath.Join(h.data, backup.HoldFile))
		}},
		{"done", func() {
			_ = os.RemoveAll(filepath.Join(h.data, ".restore-work"))
			_ = os.Remove(filepath.Join(h.data, "maintenance.json"))
			h.shadow.entries(h.data)
		}},
	} {
		step.do()
		if h.crash != nil && h.crash("restore:"+step.name) {
			return errKilled
		}
	}
	return nil
}

func standStatus(version string, schema int) string {
	return fmt.Sprintf(`{"version":"%s","schemaVersion":%d,"serving":true,"installation":"inst_original","ready":{"schema":true,"rootKek":true,"installation":true}}`, version, schema)
}

func newStandHost(t *testing.T, from string, badTo, wal bool) *standHost {
	t.Helper()
	// In memory where there is one: thousands of syncs.
	base := "/dev/shm"
	dir, err := os.MkdirTemp(base, "vl-upgrade-")
	if err != nil {
		if dir, err = os.MkdirTemp("", "vl-upgrade-"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	h := &standHost{t: t, keeps: true, dir: dir, bin: filepath.Join(dir, "usr", "bin"), data: filepath.Join(dir, "data"), conf: filepath.Join(dir, "etc", "varlatchd.conf"), from: from, to: standTo, badTo: badTo, boots: 1}
	for _, d := range []string{h.bin, h.data, filepath.Dir(h.conf)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.put(h.conf, "data_dir = "+h.data+"\n", 0o600)
	h.put(filepath.Join(h.bin, "varlatchd"), standIn(from, 1, standStatus(from, 1)), 0o755)
	h.put(filepath.Join(h.bin, "varlatch"), "varlatch "+from, 0o755)
	h.put(filepath.Join(h.data, lockFile), "", 0o600)
	h.put(filepath.Join(h.data, databaseFile), "db original\nschema 1\nwrite 1\n", 0o600)
	h.svc = &standService{h: h, killed: wal}
	if err := h.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.svc.write()
	h.shadow = newShadow(t, h.dir)
	return h
}

func (h *standHost) put(path, content string, mode os.FileMode) {
	h.t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *standHost) read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (h *standHost) release() Release {
	d := release.Declaration{SchemaVersion: 2, CompatibleFrom: 2, Previous: &release.Previous{Version: h.from, SchemaVersion: 1}, ReversibleTo: &reversible}
	if h.keeps {
		d.CompatibleFrom, d.RollbackSafe = 1, true
	}
	m, err := release.NewManifest(standTo, d)
	if err != nil {
		h.t.Fatal(err)
	}
	status := standStatus(standTo, 2)
	if h.badTo {
		status = strings.Replace(status, `"rootKek":true`, `"rootKek":false`, 1)
	}
	return Release{Version: standTo, Varlatch: []byte("varlatch " + standTo), Varlatchd: []byte(standIn(standTo, 2, status)), Manifest: m}
}

func (h *standHost) installed() Installed {
	return Installed{Version: h.from, Schema: 1, DataDir: h.data}
}

func (h *standHost) upgrader(crash func(string) bool) *Upgrader {
	// A client writes all the while, as it can.
	point := func(p string) bool {
		h.svc.write()
		return crash != nil && crash(p)
	}
	h.crash = point
	return &Upgrader{BinDir: h.bin, ConfigPath: h.conf, Service: h.svc, HealthTimeout: time.Nanosecond, Crash: point,
		trace: h.shadow.event, run: h.run, version: h.read, free: func(string) (uint64, uint64, error) { return 1 << 40, 1, nil }, boot: func() string { return fmt.Sprint("boot", h.boots) }}
}

func (h *standHost) journal() *journal.Journal {
	j, err := journal.Read(filepath.Dir(h.conf))
	if err != nil {
		h.t.Fatal(err)
	}
	return j
}

// standService is the unit: it starts what is in place, as serve would.
type standService struct {
	h       *standHost
	running string // the release that runs, "" for none
	writes  int    // clients' writes accepted
	killed  bool   // a stop kills: the log stays
	hold    bool   // it was started held
	config  string // its unit's, "" for the host's
	fresh   bool   // an earlier release made a database of its own
	faults  []string
}

func (s *standService) fault(format string, a ...any) {
	s.faults = append(s.faults, fmt.Sprintf(format, a...))
}

// refusal is why varlatchd of version does not start: the upgrade journal
// (slice A3), for a release that reads it.
func (s *standService) refusal(version string) error {
	s.hold = false
	if order, _ := release.CompareVersions(version, journal.FormatSince); order < 0 {
		return nil
	}
	j, boot := s.h.journal(), fmt.Sprint("boot", s.h.boots)
	if !j.Holds() || j.Settled(boot) {
		return nil
	}
	formatOne := j.Format == journal.FormatOne && j.State == journal.InProgress && j.To == version && (j.Step == journal.Swapped || j.Step == journal.Started || j.Step == journal.Checked)
	if !j.Allows(version, boot) && !formatOne {
		return errors.New("an upgrade is not over")
	}
	s.hold = true
	return nil
}

// held is whether the running varlatchd answers 503: started as the journal
// allows, which is not over (as far as it can see: a name may not be durable).
func (s *standService) held() bool {
	if s.hold && !s.h.journal().Holds() {
		s.hold = false
	}
	return s.hold
}

// Config is the unit's: the host's.
func (s *standService) Config(context.Context) (string, error) {
	if s.config != "" {
		return s.config, nil
	}
	return s.h.conf, nil
}

func (s *standService) Start(context.Context) error {
	if s.running != "" {
		return nil
	}
	var version string
	var schema int
	if n, _ := fmt.Sscanf(s.h.read(filepath.Join(s.h.bin, "varlatchd")), "release %s schema %d", &version, &schema); n != 2 {
		s.fault("no varlatchd in place")
		return errors.New("no varlatchd")
	}
	if err := s.refusal(version); err != nil {
		return err
	}
	db, wal := filepath.Join(s.h.data, databaseFile), filepath.Join(s.h.data, databaseFile+walSuffix)
	content := s.h.read(db)
	if order, _ := release.CompareVersions(version, journal.FormatSince); content == "" && order < 0 {
		// A release that reads no journal makes a new one.
		content, s.fresh = fmt.Sprintf("db fresh\nschema %d\n", schema), true
		s.h.put(db, content, 0o600)
		if s.h.shadow != nil {
			s.h.shadow.stored(s.h.data, db)
		}
	}
	if content == "" {
		s.fault("%s started without a database: it would make an empty one", version)
		return errors.New("no database")
	}
	if s.fresh && strings.HasPrefix(content, "db fresh\n") {
		// That release's own fault.
	} else if !strings.HasPrefix(content, "db original\n") || !strings.HasSuffix(content, "\n") {
		s.fault("%s started on a database that is not the installation's: %q", version, content)
	}
	if log := s.h.read(wal); log != "" && !strings.HasPrefix(log, walHead(content)) {
		s.fault("%s started on a database with another's log: %q beside %q", version, log, content)
	}
	if !strings.Contains(content, fmt.Sprintf("schema %d\n", schema)) && !(schema == 1 && s.h.keeps) {
		return errors.New("the schema is not this release's")
	}
	s.running = version
	// Whatever starts, at any time, starts on every write that was accepted.
	if !s.fresh {
		all := s.h.database()
		for n := 1; n <= s.writes+1; n++ {
			// (But what a restored snapshot lost.)
			want := 1
			if strings.Contains(all, "restored\n") && n > s.h.snapshot && n <= s.h.rolled {
				want = 0
			}
			if strings.Count(all, fmt.Sprintf("write %d\n", n)) != want {
				s.fault("%s started on a database where write %d of %d is not there once: %q", version, n, s.writes+1, all)
				break
			}
		}
	}
	// What a server writes as it starts, held or not.
	s.log("started " + version + "\n")
	return nil
}

// write is a client's write, stored in the log, when it is accepted.
func (s *standService) write() {
	if s.running == "" || s.held() || s.fresh {
		return // (what a fresh database takes is another installation's)
	}
	s.writes++
	s.log(fmt.Sprintf("write %d\n", s.writes+1))
}

// log adds a line to the database's log, whose head says which database it
// is of.
func (s *standService) log(line string) {
	wal := filepath.Join(s.h.data, databaseFile+walSuffix)
	log := s.h.read(wal)
	if log == "" {
		log = walHead(s.h.read(filepath.Join(s.h.data, databaseFile)))
	}
	s.h.put(wal, log+line, 0o600)
	if s.h.shadow != nil {
		s.h.shadow.stored(s.h.data, wal)
	}
}

// walHead is the head of the log of a database of this content.
func walHead(database string) string {
	schema := "none"
	if i := strings.Index(database, "schema "); i >= 0 {
		schema, _, _ = strings.Cut(database[i+len("schema "):], "\n")
	}
	return fmt.Sprintf("wal original %d %s\n", strings.Count(database, "\n"), schema)
}

func (s *standService) Stop(context.Context) error {
	if s.running == "" {
		return nil
	}
	s.running = ""
	db, wal := filepath.Join(s.h.data, databaseFile), filepath.Join(s.h.data, databaseFile+walSuffix)
	if log := s.h.read(wal); log != "" && !s.killed {
		// Stopped, it writes its log back, in place, and removes it.
		f, err := os.OpenFile(db, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		_, _ = f.WriteString(log[strings.Index(log, "\n")+1:])
		f.Close()
		_ = os.Remove(wal)
		if s.h.shadow != nil {
			s.h.shadow.keep(db)
			s.h.shadow.stored(s.h.data, wal)
		}
	}
	return nil
}

// canGoOn fails when an upgrade is not over and the varlatch installed, the
// one an operator runs, could not read its journal.
func (h *standHost) canGoOn(what string) {
	h.t.Helper()
	j := h.journal()
	version := strings.TrimPrefix(h.read(filepath.Join(h.bin, "varlatch")), "varlatch ")
	if order, _ := release.CompareVersions(version, journal.FormatSince); j.Pending() && j.Format != journal.FormatOne && order < 0 {
		h.t.Fatalf("%s: varlatch %s is installed, and cannot read the journal\n%s", what, version, h.tree())
	}
}

// byHand runs the commands printed, but systemctl's.
func (h *standHost) byHand(lines []string) {
	h.t.Helper()
	for _, line := range lines {
		line = strings.TrimPrefix(line, "sudo ")
		if !strings.HasPrefix(line, "systemctl ") {
			if out, err := exec.Command("sh", "-c", line).CombinedOutput(); err != nil {
				h.t.Fatalf("%s: %v %s", line, err, out)
			}
		}
	}
}

// reboot is the power coming back: nothing runs, and the enabled unit
// starts what it may.
func (h *standHost) reboot() {
	// What is read after it is what the disk has, cut or not.
	h.shadow.gone()
	h.shadow.absorb()
	h.boots++
	h.svc.running = ""
	_ = h.svc.Start(context.Background())
	h.svc.write()
}

// ends checks that the host ended as it must: want's release serving the
// installation's one whole database, with every accepted write.
func (h *standHost) ends(what string) {
	h.t.Helper()
	fail := func(format string, a ...any) {
		h.t.Helper()
		h.t.Fatalf("%s: %s\njournal %+v\nfaults %q\n%s", what, fmt.Sprintf(format, a...), h.journal(), h.svc.faults, h.tree())
	}
	if len(h.svc.faults) > 0 {
		fail("the server met what it must not")
	}
	h.svc.write()
	j := h.journal()
	version, schema := h.from, 1
	if j != nil && j.State == journal.Done && j.Kind == journal.Upgrade || j != nil && j.State == journal.Done && j.RollbackSafe {
		version, schema = h.to, 2
	}
	// What a rollback that restored the snapshot lost.
	lost := func(int) bool { return false }
	if j != nil && j.Kind == journal.Rollback {
		version = j.To
		if !j.RollbackSafe {
			lost = func(n int) bool { return n > h.snapshot && n <= h.rolled }
		}
		if got := exists(filepath.Join(h.data, backup.HoldFile)); got == j.RollbackSafe {
			fail("held: %v", got)
		}
	} else if exists(filepath.Join(h.data, backup.HoldFile)) {
		fail("held")
	}
	if j.Pending() {
		fail("not over")
	}
	for _, name := range []string{"maintenance.json", ".restore-work", databaseFile + ".restore"} {
		if exists(filepath.Join(h.data, name)) {
			fail("%s is left", name)
		}
	}
	if h.svc.running != version {
		fail("%q serves, not %s", h.svc.running, version)
	}
	content := h.read(filepath.Join(h.data, databaseFile)) + h.read(filepath.Join(h.data, databaseFile+walSuffix))
	if !strings.HasPrefix(content, fmt.Sprintf("db original\nschema %d\n", schema)) {
		fail("the database is %q", content)
	}
	for n := 1; n <= h.svc.writes+1; n++ {
		if want := map[bool]int{false: 1}[lost(n)]; strings.Count(content, fmt.Sprintf("write %d\n", n)) != want {
			fail("write %d of %d is not there once: %q", n, h.svc.writes+1, content)
		}
	}
	// An undo to a release that reads no journal ends with the journal set
	// aside: what it tidies after, and the older varlatch, are not missed.
	if j == nil && h.from == oldFrom {
		return
	}
	if j != nil && j.State == journal.Undone && h.from == oldFrom && j.Format != journal.FormatOne {
		fail("%s's varlatch could not read the journal left", h.from)
	}
	if got := h.read(filepath.Join(h.bin, "varlatch")); got != "varlatch "+version {
		fail("varlatch is %q", got)
	}
	for _, name := range workDirs {
		left, _ := filepath.Glob(filepath.Join(h.data, "upgrades", "*", name))
		if j != nil && j.Kind == journal.Rollback && !j.RollbackSafe && name == originalDir {
			// The database it replaced.
			if len(left) != 1 || left[0] != filepath.Join(j.Work, originalDir) {
				fail("kept: %q", left)
			}
			continue
		}
		if len(left) > 0 {
			fail("%s is left", left)
		}
	}
}

func (h *standHost) tree() string {
	var b strings.Builder
	_ = filepath.WalkDir(h.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.Contains(p, "/usr/") {
			fmt.Fprintf(&b, "  %s: %.120q\n", strings.TrimPrefix(p, h.dir), h.read(p))
		}
		return nil
	})
	return b.String()
}

// shadow is what of the data directory a power cut would leave: the
// entries of each directory as last synced, and the content of each file as
// last synced.
type shadow struct {
	t       *testing.T
	root    string
	ids     map[uint64]int // a live inode's identity here
	next    int
	dirs    map[int]map[string]int
	content map[int]string
	isDir   map[int]bool
}

func newShadow(t *testing.T, root string) *shadow {
	s := &shadow{t: t, root: root, ids: map[uint64]int{}, dirs: map[int]map[string]int{}, content: map[int]string{}, isDir: map[int]bool{}}
	s.absorb()
	return s
}

func inode(path string) (uint64, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	return info.Sys().(*syscall.Stat_t).Ino, true
}

func (s *shadow) id(path string) int {
	ino, ok := inode(path)
	if !ok {
		return -1
	}
	id, ok := s.ids[ino]
	if !ok {
		s.next++
		id = s.next
		s.ids[ino] = id
		info, _ := os.Lstat(path)
		s.isDir[id] = info.IsDir()
	}
	return id
}

// absorb takes the whole directory as it is now as durable.
func (s *shadow) absorb() {
	_ = filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			s.entries(p)
		} else {
			s.keep(p)
		}
		return nil
	})
}

func (s *shadow) entries(dir string) {
	m := map[string]int{}
	list, _ := os.ReadDir(dir)
	for _, e := range list {
		m[e.Name()] = s.id(filepath.Join(dir, e.Name()))
	}
	s.dirs[s.id(dir)] = m
}

func (s *shadow) keep(path string) {
	b, _ := os.ReadFile(path)
	s.content[s.id(path)] = string(b)
}

// stored is what a server stored in a file of the data directory: its
// content, and its name, or that it is gone. Nothing else's name.
func (s *shadow) stored(dir string, path string) {
	s.gone()
	m := s.dirs[s.id(dir)]
	if id := s.id(path); id >= 0 {
		s.keep(path)
		m[filepath.Base(path)] = id
	} else {
		delete(m, filepath.Base(path))
	}
}

// gone forgets the inodes that are no more: their numbers are given again.
func (s *shadow) gone() {
	live := map[uint64]bool{}
	_ = filepath.WalkDir(s.root, func(p string, _ fs.DirEntry, err error) error {
		if ino, ok := inode(p); err == nil && ok {
			live[ino] = true
		}
		return nil
	})
	for ino := range s.ids {
		if !live[ino] {
			delete(s.ids, ino)
		}
	}
}

func (s *shadow) event(e fsEvent) {
	if !strings.HasPrefix(e.path, s.root) && !strings.HasPrefix(e.to, s.root) {
		return
	}
	switch e.op {
	case "remove", "remove-all", "rename":
		s.gone()
	case "create", "mkdir":
		if ino, ok := inode(e.path); ok {
			delete(s.ids, ino)
			s.id(e.path)
		}
	case "sync":
		s.keep(e.path)
	case "sync-dir":
		s.entries(e.path)
	}
}

// cut is the power going: the directory becomes what was durable.
func (s *shadow) cut() {
	s.t.Helper()
	root := s.id(s.root)
	list, _ := os.ReadDir(s.root)
	dirs, content, isDir := s.dirs, s.content, s.isDir
	for _, e := range list {
		_ = os.RemoveAll(filepath.Join(s.root, e.Name()))
	}
	made := map[int]string{}
	var build func(dir string, id int)
	build = func(dir string, id int) {
		names := make([]string, 0, len(dirs[id]))
		for name := range dirs[id] {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			child, path := dirs[id][name], filepath.Join(dir, name)
			switch {
			case isDir[child]:
				_ = os.Mkdir(path, 0o700)
				build(path, child)
			case made[child] != "":
				_ = os.Link(made[child], path)
			default:
				_ = os.WriteFile(path, []byte(content[child]), 0o600)
				made[child] = path
			}
		}
	}
	build(s.root, root)
	s.ids, s.dirs, s.content, s.isDir = map[uint64]int{}, map[int]map[string]int{}, map[int]string{}, map[int]bool{}
	s.absorb()
}

// interrupted runs work with a kill after its nth point (counted over the
// run), and returns the point, "" when it ended before.
func interrupted(n int, work func(crash func(string) bool)) string {
	i, at := 0, ""
	work(func(p string) bool {
		if at != "" {
			return true
		}
		if i++; i == n {
			at = p
			return true
		}
		return false
	})
	return at
}

// Every point of an upgrade, and of its undo, killed and cut, with the
// reboot before the next run and without: the next run finishes or undoes
// it.
func TestAnUpgradeInterruptedAnywhere(t *testing.T) {
	for _, c := range []struct {
		name       string
		from       string
		badTo, wal bool
	}{
		{"done", standFrom, false, false},
		{"done, the old server killed", standFrom, false, true},
		{"undone", standFrom, true, false},
		{"undone, the servers killed", standFrom, true, true},
		{"from a release that reads no journal", oldFrom, false, false},
		{"from one, the old server killed", oldFrom, false, true},
		{"from one, undone", oldFrom, true, false},
		{"from one, undone, the servers killed", oldFrom, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			// Each point in each way, or every second point in one of them.
			step := oneIn(6)
			for i, how := range []struct {
				name        string
				cut, reboot bool
			}{{"killed", false, false}, {"killed, rebooted", false, true}, {"cut", true, true}} {
				points := 0
				for n := 1 + 2*i%step; ; n += step {
					h := newStandHost(t, c.from, c.badTo, c.wal)
					at := interrupted(n, func(crash func(string) bool) {
						_, _ = h.upgrader(crash).Run(context.Background(), h.installed(), h.release())
					})
					if at == "" {
						// No such point: the run ended by itself.
						h.ends(how.name + ", not interrupted")
						if want := "varlatch " + map[bool]string{true: c.from, false: h.to}[c.badTo]; h.read(filepath.Join(h.bin, "varlatch")) != want {
							t.Fatalf("%s: not %s\n%s", how.name, want, h.tree())
						}
						break
					}
					points++
					what := fmt.Sprintf("%s at point %d (%s)", how.name, n, at)
					h.svc.write()
					if how.cut {
						h.shadow.cut()
					}
					if how.reboot {
						h.reboot()
					}
					h.canGoOn(what)
					// Read back after a reboot, Checked is for good: it serves.
					if j := h.journal(); how.reboot && j.Pending() && j.Reached(journal.Checked) && (h.svc.running != h.to || h.svc.held()) {
						t.Fatalf("%s: %q runs, held %v", what, h.svc.running, h.svc.held())
					}
					if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
						t.Fatalf("%s: %v\nfaults %q\n%s", what, err, h.svc.faults, h.tree())
					}
					h.ends(what)
					os.RemoveAll(h.dir)
				}
				if points < 25/step {
					h := newStandHost(t, c.from, c.badTo, c.wal)
					_, err := h.upgrader(nil).Run(context.Background(), h.installed(), h.release())
					t.Fatalf("%s: only %d points; a run: %v", how.name, points, err)
				}
			}
		})
	}
}

// Interrupted, and the recovery interrupted too, at random points, up to
// four times.
func TestARecoveryInterruptedAnywhere(t *testing.T) {
	seed := time.Now().UnixNano()
	if !everything() {
		seed = 1
	}
	for w := range 4 {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewSource(seed + int64(w)))
			for range 400 / oneIn(10) {
				h := newStandHost(t, []string{standFrom, oldFrom}[r.Intn(2)], r.Intn(2) == 0, r.Intn(2) == 0)
				var story []string
				again := func(work func(crash func(string) bool)) bool {
					at := interrupted(1+r.Intn(45), work)
					story = append(story, at)
					h.svc.write()
					if at != "" && r.Intn(2) == 0 {
						story = append(story, "cut")
						h.shadow.cut()
						h.reboot()
					} else if at != "" && r.Intn(2) == 0 {
						story = append(story, "reboot")
						h.reboot()
					}
					h.canGoOn(fmt.Sprintf("seed %d, %q", seed+int64(w), story))
					return at != ""
				}
				for i := 0; again(func(crash func(string) bool) {
					if i == 0 {
						_, _ = h.upgrader(crash).Run(context.Background(), h.installed(), h.release())
					} else {
						_, _ = h.upgrader(crash).Recover(context.Background())
					}
				}) && i < 3; i++ {
				}
				if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
					t.Fatalf("seed %d, %q: %v\nfaults %q\n%s", seed+int64(w), story, err, h.svc.faults, h.tree())
				}
				h.ends(fmt.Sprintf("seed %d, %q", seed+int64(w), story))
				os.RemoveAll(h.dir)
			}
		})
	}
}

// Where the file system has no hard links, the original's set is a synced
// copy, and what is put back too.
func TestAnUpgradeWithoutHardLinks(t *testing.T) {
	defer func(f func(fsys, string, string) error) { linkFile = f }(linkFile)
	linkFile = func(fsys, string, string) error {
		return &os.LinkError{Op: "link", Err: syscall.EPERM}
	}
	for _, c := range []struct {
		from  string
		badTo bool
	}{{standFrom, false}, {standFrom, true}, {oldFrom, false}, {oldFrom, true}} {
		for n := 1; ; n += oneIn(6) {
			h := newStandHost(t, c.from, c.badTo, true)
			at := interrupted(n, func(crash func(string) bool) {
				_, _ = h.upgrader(crash).Run(context.Background(), h.installed(), h.release())
			})
			if at != "" {
				h.shadow.cut()
				h.reboot()
				if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
					t.Fatalf("at %s: %v\n%s", at, err, h.tree())
				}
			}
			h.ends("without hard links, cut at " + at)
			os.RemoveAll(h.dir)
			if at == "" {
				break
			}
		}
	}
}

// The original's set gone when it must be there: nothing is put in its
// place, nothing is started, and the operator is told; with the set back,
// the next run undoes.
func TestAnUndoWithoutItsOriginal(t *testing.T) {
	h := newStandHost(t, standFrom, true, false)
	_ = interrupted(1, func(crash func(string) bool) {
		_, _ = h.upgrader(func(p string) bool { return p == "swapped" }).Run(context.Background(), h.installed(), h.release())
	})
	sets, _ := filepath.Glob(filepath.Join(h.data, "upgrades", "*", originalDir))
	if len(sets) != 1 {
		t.Fatalf("sets %q", sets)
	}
	aside := filepath.Join(h.dir, "aside")
	if err := os.Rename(sets[0], aside); err != nil {
		t.Fatal(err)
	}
	database := h.read(filepath.Join(h.data, databaseFile))
	j, err := h.upgrader(nil).Recover(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Nothing was put in its place") || !strings.Contains(err.Error(), "Put the original database's files back into "+sets[0]) || j.State != journal.Failed {
		t.Fatalf("%+v, %v", j, err)
	}
	if h.svc.running != "" || h.read(filepath.Join(h.data, databaseFile)) != database {
		t.Fatalf("%s runs", h.svc.running)
	}
	h.reboot()
	if h.svc.running != "" {
		t.Fatalf("%s started on a database that is not its", h.svc.running)
	}
	if err := os.Rename(aside, sets[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.ends("with its original back")
}

// A restore made since is not undone over: the journal stays, and nothing
// changes.
func TestARestoreIsNotUndoneOver(t *testing.T) {
	for _, point := range []string{"stopped", "kept", "swapped"} {
		h := newStandHost(t, standFrom, false, false)
		_, _ = h.upgrader(func(p string) bool { return p == point }).Run(context.Background(), h.installed(), h.release())
		h.put(filepath.Join(h.data, backup.HoldFile), "{}", 0o644)
		before := h.tree()
		step := h.journal().Step
		j, err := h.upgrader(nil).Recover(context.Background())
		if point == "swapped" && (err == nil || !strings.Contains(err.Error(), "was restored from an archive") || !strings.Contains(err.Error(), "Nothing was changed")) {
			t.Fatalf("%s: %+v, %v", point, j, err)
		}
		if point == "swapped" && (!h.journal().Pending() || h.journal().Step != step || before != h.tree()) {
			t.Fatalf("%s: something changed:\n%s\n%s", point, before, h.tree())
		}
	}
}

// The start allowed is for its one start: an undo, whatever stopped it,
// leaves none allowed.
func TestAStartIsAllowedOnce(t *testing.T) {
	for point, want := range map[string]bool{"start:" + standTo: true, "started": true, "checked": true, "undo:stopped": false, "undo:files-back": false, "undo:binaries-back": false, "start:" + standFrom: true} {
		h := newStandHost(t, standFrom, point != "checked", false)
		_, err := h.upgrader(func(p string) bool { return p == point }).Run(context.Background(), h.installed(), h.release())
		if !errors.Is(err, errKilled) {
			t.Fatalf("%s: %v", point, err)
		}
		j := h.journal()
		if (j.Start != nil) != want || want && !j.Allows(strings.TrimPrefix(strings.NewReplacer("started", standTo, "checked", standTo).Replace(point), "start:"), "boot1") {
			t.Errorf("%s: %+v", point, j.Start)
		}
		if j.Allows(standTo, "boot2") || j.Allows(standFrom, "boot2") {
			t.Errorf("%s: a start after a reboot", point)
		}
	}
}

// Kept binaries that are not the ones recorded are neither run nor put in
// place; a cached one that is not the release's is replaced when staged.
func TestKeptBinariesAreTheRecordedOnes(t *testing.T) {
	h := newStandHost(t, standFrom, true, false)
	u := h.upgrader(nil)
	cached := filepath.Join(u.Releases(), standFrom, "varlatchd")
	if err := os.MkdirAll(filepath.Dir(cached), 0o755); err != nil {
		t.Fatal(err)
	}
	h.put(cached, "another", 0o755)
	_, _ = h.upgrader(func(p string) bool { return p == "swapped" }).Run(context.Background(), h.installed(), h.release())
	if got := h.read(cached); got != standIn(standFrom, 1, standStatus(standFrom, 1)) {
		t.Fatalf("the cached binary stayed: %q", got)
	}
	h.put(cached, "another", 0o755)
	j, err := h.upgrader(nil).Recover(context.Background())
	if err == nil || !strings.Contains(err.Error(), "is not the one the upgrade recorded") || j.State != journal.Failed || strings.Contains(h.read(filepath.Join(h.bin, "varlatchd")), "another") {
		t.Fatalf("%+v, %v", j, err)
	}
	if h.svc.running != "" {
		t.Fatalf("%s runs", h.svc.running)
	}
}

// A directory of binaries others may write is refused before anything.
func TestBinariesOthersMayWriteAreRefused(t *testing.T) {
	for _, what := range []string{"bin", "releases"} {
		h := newStandHost(t, standFrom, false, false)
		dir := h.bin
		if what == "releases" {
			dir = h.upgrader(nil).Releases()
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := h.upgrader(nil).Run(context.Background(), h.installed(), h.release()); err == nil || !strings.Contains(err.Error(), "may be written by others") || !strings.Contains(err.Error(), "nothing was changed") || h.journal() != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
}

// A journal that cannot be made durable is an error; at Checked, whose
// record is there, the upgrade is finished, never undone.
func TestAnUpgradeItsEndCannotBeRecorded(t *testing.T) {
	for _, point := range []string{"started", "checked"} {
		h := newStandHost(t, standFrom, false, false)
		armed := false
		u := h.upgrader(func(p string) bool {
			armed = armed || p == point
			return false
		})
		u.Fault = func(path string) error {
			if armed && filepath.Base(path) == journal.File {
				return &os.PathError{Op: "write", Path: path, Err: syscall.ENOSPC}
			}
			return nil
		}
		j, err := u.Run(context.Background(), h.installed(), h.release())
		if point == "checked" {
			if err == nil || !strings.Contains(err.Error(), "its end could not be recorded") && !strings.Contains(err.Error(), "end could not be recorded") || j.State != journal.InProgress {
				t.Fatalf("%s: %+v, %v", point, j, err)
			}
			if h.svc.running != standTo {
				t.Fatalf("%s runs", h.svc.running)
			}
		}
		if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.ends(point)
	}
}

// A directory's sync that fails, each of them in turn, in an upgrade and in
// its undo (a name in place that a power cut may take back), then nothing, a
// reboot, or the cut: the next run finishes or undoes it.
func TestAnUpgradeWhoseSyncsFail(t *testing.T) {
	for _, c := range []struct {
		from  string
		badTo bool
	}{{standFrom, false}, {standFrom, true}, {oldFrom, false}, {oldFrom, true}} {
		for i, how := range []string{"left", "reboot", "cut"} {
			t.Run(fmt.Sprint(c.from, " undone ", c.badTo, " ", how), func(t *testing.T) {
				t.Parallel()
				step := oneIn(6)
				for n := 1 + 2*i%step; ; n += step {
					h := newStandHost(t, c.from, c.badTo, true)
					syncs, at := 0, ""
					u := h.upgrader(nil)
					u.Fault = func(path string) error {
						if !strings.HasSuffix(path, "/") {
							return nil
						}
						if syncs++; syncs == n {
							at = strings.TrimPrefix(path, h.dir)
							return syscall.EIO
						}
						return nil
					}
					_, err := u.Run(context.Background(), h.installed(), h.release())
					if at == "" {
						break
					}
					what := fmt.Sprintf("sync %d (%s), %v", n, at, err)
					h.svc.write()
					switch how {
					case "cut":
						h.shadow.cut()
						h.reboot()
					case "reboot":
						h.reboot()
					}
					h.canGoOn(what)
					if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
						t.Fatalf("%s: %v\nfaults %q\n%s", what, err, h.svc.faults, h.tree())
					}
					h.ends(what)
					os.RemoveAll(h.dir)
				}
			})
		}
	}
}

// A record that is not known to be durable ends the run there: no step that
// relies on it, nor its undo, until it is.
func TestARecordThatIsNotDurableEndsTheRun(t *testing.T) {
	for _, step := range []journal.Step{journal.Stopping, journal.Kept, journal.Installed, journal.Swapped, journal.Started} {
		h := newStandHost(t, standFrom, false, true)
		u := h.upgrader(nil)
		armed := false
		u.Fault = func(path string) error {
			if path == filepath.Dir(h.conf)+"/" && h.journal() != nil && h.journal().Step == step {
				armed = true
			}
			if armed && path == filepath.Dir(h.conf)+"/" {
				return syscall.EIO
			}
			return nil
		}
		database := ""
		j, err := u.Run(context.Background(), h.installed(), h.release())
		if err == nil || !strings.Contains(err.Error(), "could not be made durable") || !strings.Contains(err.Error(), "run sudo varlatch upgrade") || j.Reached(step) {
			t.Fatalf("%s: %+v, %v", step, j, err)
		}
		// Nothing of an undo either: what is in place is what the run had put
		// there, and the record is the one it made.
		schema := map[bool]string{true: "schema 2\n", false: "schema 1\n"}[step == journal.Swapped || step == journal.Started]
		if !strings.Contains(h.read(filepath.Join(h.data, databaseFile)), schema) || h.journal().Step != step || h.journal().Undo != journal.UndoNone {
			t.Fatalf("%s: %+v\n%s", step, h.journal(), h.tree())
		}
		database = h.read(filepath.Join(h.data, databaseFile)) + h.read(filepath.Join(h.data, databaseFile+walSuffix))
		// Nor does a recovery, until it can make it durable.
		u = h.upgrader(nil)
		u.Fault = func(path string) error {
			if path == filepath.Dir(h.conf)+"/" {
				return syscall.EIO
			}
			return nil
		}
		if _, err := u.Recover(context.Background()); err == nil || !strings.Contains(err.Error(), "could not be made durable") {
			t.Fatalf("%s: a recovery: %v", step, err)
		}
		if now := h.read(filepath.Join(h.data, databaseFile)) + h.read(filepath.Join(h.data, databaseFile+walSuffix)); !strings.HasPrefix(now, database) || step != journal.Stopping && now != database {
			// (A server that was not stopped yet takes writes.)
			t.Fatalf("%s: the database changed: %q, %q", step, database, now)
		}
		if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		h.ends(string(step))
	}
}

// What a killed run started holds the upgrade lock until it has ended: no
// recovery goes on beside it.
func TestWhatAKilledRunStartedHoldsTheLock(t *testing.T) {
	h := newStandHost(t, standFrom, false, false)
	u := &Upgrader{BinDir: h.bin, ConfigPath: h.conf, Service: h.svc}
	programs := t.TempDir() // /dev/shm may run none
	program := func(name, text string) string {
		p := filepath.Join(programs, name)
		h.put(p, "#!/bin/sh\n"+text, 0o755)
		return p
	}
	if _, err := u.hold(context.Background()); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(filepath.Dir(h.conf), "upgrade.lock")
	end := filepath.Join(h.dir, "end")
	cmd := exec.Command(program("slow", "while [ ! -e "+end+" ]; do sleep 0.02; done\n"))
	u.bind(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// So does a varlatchd (the data directory's child is bound as this is).
	out, err := u.admin(context.Background(), program("varlatchd", "readlink /proc/self/fd/3\n"), "admin")
	if err != nil || strings.TrimSpace(string(out)) != locked {
		t.Fatalf("%q, %v", out, err)
	}
	// The run is killed: its own descriptor goes.
	u.held.Close()
	if _, err := lock(filepath.Dir(h.conf)); err == nil || !strings.Contains(err.Error(), "a command that a killed one started") {
		t.Fatalf("the lock is free: %v", err)
	}
	h.put(end, "", 0o600)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	f, err := lock(filepath.Dir(h.conf))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// Nothing is run, and nothing made, where another than root could have
// changed what it is.
func TestNothingIsRunThatOthersMayChange(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(h *standHost)
	}{
		{"varlatchd is a link to what others may replace", func(h *standHost) {
			open := filepath.Join(h.dir, "open")
			if err := os.Mkdir(open, 0o700); err != nil {
				t.Fatal(err)
			}
			h.put(filepath.Join(open, "varlatchd"), "#!/bin/sh\n: >"+filepath.Join(h.dir, "ran")+"\n", 0o755)
			if err := os.Chmod(open, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(h.bin, "varlatchd")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(open, "varlatchd"), filepath.Join(h.bin, "varlatchd")); err != nil {
				t.Fatal(err)
			}
		}},
		{"varlatchd may be written by others", func(h *standHost) { _ = os.Chmod(filepath.Join(h.bin, "varlatchd"), 0o777) }},
		{"the releases' parent may be", func(h *standHost) {
			_ = os.Mkdir(filepath.Join(h.dir, "usr", "lib"), 0o700)
			_ = os.Chmod(filepath.Join(h.dir, "usr", "lib"), 0o777)
		}},
		{"the journal's directory may be", func(h *standHost) { _ = os.Chmod(filepath.Dir(h.conf), 0o777) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newStandHost(t, standFrom, false, false)
			c.make(h)
			before := h.tree()
			for what, run := range map[string]func(u *Upgrader) error{
				"inspect": func(u *Upgrader) error { _, err := u.Inspect(context.Background()); return err },
				"run":     func(u *Upgrader) error { _, err := u.Run(context.Background(), h.installed(), h.release()); return err },
				"recover": func(u *Upgrader) error { _, err := u.Recover(context.Background()); return err },
			} {
				u := h.upgrader(nil)
				u.run = nil
				if err := run(u); err == nil || !strings.Contains(err.Error(), "may be written by others") {
					t.Errorf("%s: %v", what, err)
				}
			}
			if after := h.tree(); after != before || exists(filepath.Join(h.dir, "ran")) || exists(filepath.Join(h.dir, "usr", "lib", "varlatch")) || exists(filepath.Join(filepath.Dir(h.conf), "upgrade.lock")) {
				t.Errorf("something was run or made:\n%s", after)
			}
		})
	}
}

// An upgrade an earlier release's varlatch left pending (format 1), at each
// place its swap could have stopped: undone while the original is in its
// place, and, once another database is, which that engine's start may have
// had serve, finished.
func TestAPendingUpgradeOfFormatOne(t *testing.T) {
	copyOf := "db original\nschema 2\nwrite 1\nwrite 2\n"
	aside := func(h *standHost, work string, names ...string) {
		_ = os.MkdirAll(filepath.Join(work, "original"), 0o700)
		for _, n := range names {
			_ = os.Rename(filepath.Join(h.data, n), filepath.Join(work, "original", n))
		}
	}
	swapped := func(h *standHost, work string) {
		aside(h, work, databaseFile, databaseFile+walSuffix)
		h.put(filepath.Join(h.data, databaseFile), copyOf, 0o600)
	}
	installed := func(h *standHost) {
		h.put(filepath.Join(h.bin, "varlatchd"), standIn(h.to, 2, standStatus(h.to, 2)), 0o755)
		h.put(filepath.Join(h.bin, "varlatch"), "varlatch "+h.to, 0o755)
	}
	for _, c := range []struct {
		name string
		step journal.Step
		make func(h *standHost, work string)
		done bool
	}{
		{"stopped", journal.Stopped, func(*standHost, string) {}, false},
		{"prepared", journal.Prepared, func(h *standHost, work string) {
			_ = os.MkdirAll(filepath.Join(work, "db"), 0o700)
			h.put(filepath.Join(work, "db", databaseFile), copyOf, 0o600)
		}, false},
		{"the database aside, its log not", journal.Prepared, func(h *standHost, work string) { aside(h, work, databaseFile) }, false},
		{"both aside, the host rebooted", journal.Prepared, func(h *standHost, work string) {
			aside(h, work, databaseFile, databaseFile+walSuffix)
			h.reboot()
		}, false},
		{"both aside", journal.Prepared, func(h *standHost, work string) { aside(h, work, databaseFile, databaseFile+walSuffix) }, false},
		{"a move left with both names", journal.Prepared, func(h *standHost, work string) {
			aside(h, work, databaseFile, databaseFile+walSuffix)
			for _, n := range []string{databaseFile, databaseFile + walSuffix} {
				_ = os.Link(filepath.Join(work, "original", n), filepath.Join(h.data, n))
			}
		}, false},
		{"an undo stopped after the database", journal.Started, func(h *standHost, work string) {
			aside(h, work, databaseFile+walSuffix)
			installed(h)
		}, false},
		{"swapped, not recorded, the old binaries in place", journal.Prepared, swapped, true},
		{"swapped, not recorded, one binary in place", journal.Prepared, func(h *standHost, work string) {
			swapped(h, work)
			h.put(filepath.Join(h.bin, "varlatchd"), standIn(h.to, 2, standStatus(h.to, 2)), 0o755)
		}, true},
		{"swapped", journal.Swapped, func(h *standHost, work string) { swapped(h, work); installed(h) }, true},
		{"started, writes taken, the server killed", journal.Started, func(h *standHost, work string) {
			swapped(h, work)
			installed(h)
			_ = h.svc.Start(context.Background())
			h.svc.write()
			h.svc.write()
			h.svc.running = ""
		}, true},
		{"started, writes taken, the server stopped", journal.Started, func(h *standHost, work string) {
			swapped(h, work)
			installed(h)
			_ = h.svc.Start(context.Background())
			h.svc.write()
			h.svc.killed = false
			_ = h.svc.Stop(context.Background())
		}, true},
		{"started and serving", journal.Started, func(h *standHost, work string) {
			swapped(h, work)
			installed(h)
			_ = h.svc.Start(context.Background())
			h.svc.write()
		}, true},
	} {
		// To a release that holds still for the journal, and to one that does
		// not (it takes writes whenever it runs).
		for _, to := range []string{standTo, oldFrom} {
			t.Run(c.name+", to "+to, func(t *testing.T) {
				from := "0.50.0-rc.2"
				build := func() (*standHost, string) {
					h := newStandHost(t, from, false, true)
					h.to = to
					_ = h.svc.Stop(context.Background())
					u := h.upgrader(nil)
					work := filepath.Join(h.data, "upgrades", "0011223344556677")
					if err := os.MkdirAll(work, 0o700); err != nil {
						t.Fatal(err)
					}
					for v, schema := range map[string]int{from: 1, to: 2} {
						kept := filepath.Join(u.Releases(), v)
						if err := os.MkdirAll(kept, 0o755); err != nil {
							t.Fatal(err)
						}
						h.put(filepath.Join(kept, "varlatchd"), standIn(v, schema, standStatus(v, schema)), 0o755)
						h.put(filepath.Join(kept, "varlatch"), "varlatch "+v, 0o755)
					}
					if err := journal.Write(filepath.Dir(h.conf), &journal.Journal{Format: journal.FormatOne, ID: "0011223344556677", From: from, To: to, FromSchema: 1, ToSchema: 2,
						State: journal.InProgress, Step: c.step, StartedAt: "2026-11-24T10:00:00Z", BinDir: h.bin, Releases: u.Releases(), DataDir: h.data, Work: work, Snapshot: "/s"}); err != nil {
						t.Fatal(err)
					}
					c.make(h, work)
					h.shadow.absorb()
					return h, work
				}
				// stopped: both databases are kept, whichever is whose, and the
				// commands printed put the original back.
				stopped := func(h *standHost, j *journal.Journal, err error) {
					t.Helper()
					work := filepath.Join(h.data, "upgrades", "0011223344556677")
					if err == nil || j.State != journal.Failed || !strings.Contains(err.Error(), "Both databases are kept") || h.svc.running != "" {
						t.Fatalf("%+v, %v, %s runs\n%s", j, err, h.svc.running, h.tree())
					}
					original := h.read(filepath.Join(work, "original", databaseFile)) + h.read(filepath.Join(work, "original", databaseFile+walSuffix))
					inPlace := h.database()
					h.byHand(h.upgrader(nil).backByHand(h.journal()))
					if h.journal() != nil || h.read(filepath.Join(h.data, databaseFile))+h.read(filepath.Join(h.data, databaseFile+walSuffix)) != original {
						t.Fatalf("by hand:\n%s", h.tree())
					}
					if kept := h.read(filepath.Join(work, "replaced", databaseFile)); kept == "" || !strings.HasPrefix(inPlace, kept) {
						t.Fatalf("the replaced one: %q of %q", kept, inPlace)
					}
					h.svc.fresh = false
					if err := h.svc.Start(context.Background()); err != nil || h.svc.running != from {
						t.Fatalf("%v, %s runs", err, h.svc.running)
					}
					os.RemoveAll(h.dir)
				}
				// Recovered, at once and with the recovery interrupted
				// anywhere, killed or cut.
				step := oneIn(6)
				for n, i := 0, 0; ; n, i = n+step, i+1 {
					h, _ := build()
					at := ""
					if n > 0 {
						if at = interrupted(n, func(crash func(string) bool) { _, _ = h.upgrader(crash).Recover(context.Background()) }); at == "" {
							break
						}
						if i%2 == 0 {
							h.shadow.cut()
						}
						// (That release makes an empty database where it finds
						// none.)
						h.reboot()
					}
					j, err := h.upgrader(nil).Recover(context.Background())
					if h.svc.fresh {
						stopped(h, j, err)
						continue
					}
					if forward := c.done && to == standTo; c.done && !forward {
						stopped(h, j, err)
						continue
					}
					if err != nil {
						t.Fatalf("at %s: %+v, %v\n%s", at, j, err, h.tree())
					}
					if on := h.journal(); on.Format != journal.FormatOne || (on.State == journal.Done) != c.done {
						t.Fatalf("at %s: %+v", at, on)
					}
					h.ends("at " + at)
					os.RemoveAll(h.dir)
				}
				if !c.done || to != standTo {
					return
				}
				// A new release that does not serve: nothing of either database
				// goes, and the way back, by hand, is the one printed.
				h, work := build()
				bad := standIn(to, 2, strings.Replace(standStatus(to, 2), `"rootKek":true`, `"rootKek":false`, 1))
				h.put(filepath.Join(h.upgrader(nil).Releases(), to, "varlatchd"), bad, 0o755)
				h.put(filepath.Join(h.bin, "varlatchd"), bad, 0o755)
				_ = h.svc.Stop(context.Background())
				inPlace, original := h.database(), h.read(filepath.Join(work, "original", databaseFile))+h.read(filepath.Join(work, "original", databaseFile+walSuffix))
				for range 2 {
					j, err := h.upgrader(nil).Recover(context.Background())
					if err == nil || j.State != journal.Failed || !strings.Contains(err.Error(), "Both databases are kept") || !strings.Contains(err.Error(), "sudo systemctl enable --now varlatchd") {
						t.Fatalf("%+v, %v", j, err)
					}
					if !strings.HasPrefix(h.database(), inPlace) || h.read(filepath.Join(work, "original", databaseFile))+h.read(filepath.Join(work, "original", databaseFile+walSuffix)) != original {
						t.Fatalf("a database changed: %q\n%s", inPlace, h.tree())
					}
					if h.svc.running != "" {
						t.Fatalf("%s runs", h.svc.running)
					}
				}
				h.byHand(h.upgrader(nil).backByHand(h.journal()))
				if h.journal() != nil || h.read(filepath.Join(h.data, databaseFile))+h.read(filepath.Join(h.data, databaseFile+walSuffix)) != original {
					t.Fatalf("by hand:\n%s", h.tree())
				}
				if err := h.svc.Start(context.Background()); err != nil || h.svc.running != from {
					t.Fatalf("%v, %s runs", err, h.svc.running)
				}
			})
		}
	}
}

// newUpgradedHost is a host upgraded from standFrom to standTo, with a
// write after it.
func newUpgradedHost(t *testing.T, keeps, badFrom, wal bool) *standHost {
	t.Helper()
	h := newStandHost(t, standFrom, false, wal)
	h.keeps = keeps
	if badFrom {
		// What it answers is asked for the first time after its rollback.
		_ = h.svc.Stop(context.Background())
		h.put(filepath.Join(h.bin, "varlatchd"), standIn(standFrom, 1, strings.Replace(standStatus(standFrom, 1), `"rootKek":true`, `"rootKek":false`, 1)), 0o755)
		_ = h.svc.Start(context.Background())
		h.shadow.absorb()
	}
	if j, err := h.upgrader(nil).Run(context.Background(), h.installed(), h.release()); err != nil || j.State != journal.Done {
		t.Fatalf("the upgrade: %+v, %v\n%s", j, err, h.tree())
	}
	h.svc.write()
	// Long ago, to a power cut now.
	h.shadow.absorb()
	return h
}

// rollback plans and runs a rollback.
func (h *standHost) rollback(crash func(string) bool) (*journal.Journal, error) {
	plan, err := h.upgrader(nil).PlanRollback(context.Background())
	if err != nil {
		return nil, err
	}
	if plan.Safe != h.keeps {
		h.t.Fatalf("plan %+v", plan)
	}
	// More writes than the plan lists are made before the stop, as a rule.
	return h.upgrader(crash).Rollback(context.Background(), plan, func(*Changes) (bool, error) { return true, nil })
}

// Every point of a rollback, and of its undo, killed and cut, with the
// reboot before the next run and without: the next run finishes or undoes
// it, and an undone one can be run again.
func TestARollbackInterruptedAnywhere(t *testing.T) {
	for _, c := range []struct {
		name                string
		keeps, badFrom, wal bool
	}{
		{"the database kept", true, false, false},
		{"the database kept, the servers killed", true, false, true},
		{"the database kept, undone", true, true, true},
		{"the snapshot restored", false, false, false},
		{"the snapshot restored, the servers killed", false, false, true},
		{"the snapshot restored, undone", false, true, false},
		{"the snapshot restored, undone, the servers killed", false, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			// Each point in each way, or every second point in one of them.
			step := oneIn(6)
			for i, how := range []struct {
				name        string
				cut, reboot bool
			}{{"killed", false, false}, {"killed, rebooted", false, true}, {"cut", true, true}} {
				points := 0
				for n := 1 + 2*i%step; ; n += step {
					h := newUpgradedHost(t, c.keeps, c.badFrom, c.wal)
					at := interrupted(n, func(crash func(string) bool) {
						if j, err := h.rollback(crash); err != nil && !errors.Is(err, errKilled) && !c.badFrom {
							t.Fatalf("%+v, %v\n%s", j, err, h.tree())
						}
					})
					if at == "" {
						h.ends(how.name + ", not interrupted")
						if undone := h.journal().Kind == journal.Upgrade; undone != c.badFrom {
							t.Fatalf("%s: %+v", how.name, h.journal())
						}
						break
					}
					points++
					what := fmt.Sprintf("%s at point %d (%s)", how.name, n, at)
					h.svc.write()
					if how.cut {
						h.shadow.cut()
					}
					if how.reboot {
						h.reboot()
					}
					h.canGoOn(what)
					if j := h.journal(); how.reboot && j.Pending() && j.Reached(journal.Checked) && (h.svc.running != j.To || h.svc.held()) {
						t.Fatalf("%s: %q runs, held %v", what, h.svc.running, h.svc.held())
					}
					if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
						t.Fatalf("%s: %v\nfaults %q\n%s", what, err, h.svc.faults, h.tree())
					}
					h.ends(what)
					if j := h.journal(); j.Kind == journal.Upgrade && !c.badFrom {
						if j, err := h.rollback(nil); err != nil || j.State != journal.Done {
							t.Fatalf("%s: again: %+v, %v\n%s", what, j, err, h.tree())
						}
						h.ends(what + ", again")
					}
					os.RemoveAll(h.dir)
				}
				if least := map[bool]int{true: 12, false: 26}[c.keeps]; points < least/step {
					t.Fatalf("%s: only %d points", how.name, points)
				}
			}
		})
	}
}

// Interrupted, and the recovery interrupted too, at random points, then
// rolled back again.
func TestARollbacksRecoveryInterruptedAnywhere(t *testing.T) {
	seed := time.Now().UnixNano()
	if !everything() {
		seed = 1
	}
	for w := range 4 {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewSource(seed + int64(w)))
			for range 300 / oneIn(10) {
				bad := r.Intn(2) == 0
				h := newUpgradedHost(t, r.Intn(3) == 0, bad, r.Intn(2) == 0)
				var story []string
				for i := 0; i < 4; i++ {
					at := interrupted(1+r.Intn(50), func(crash func(string) bool) {
						if j := h.journal(); j.Kind == journal.Upgrade && j.State == journal.Done {
							_, _ = h.rollback(crash)
						} else {
							_, _ = h.upgrader(crash).Recover(context.Background())
						}
					})
					story = append(story, at)
					h.svc.write()
					if at != "" && r.Intn(2) == 0 {
						story = append(story, "cut")
						h.shadow.cut()
						h.reboot()
					} else if at != "" && r.Intn(2) == 0 {
						story = append(story, "reboot")
						h.reboot()
					}
				}
				if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
					t.Fatalf("seed %d, %q: %v\nfaults %q\n%s", seed+int64(w), story, err, h.svc.faults, h.tree())
				}
				h.ends(fmt.Sprintf("seed %d, %q", seed+int64(w), story))
				os.RemoveAll(h.dir)
			}
		})
	}
}

// A rollback whose stop cannot be recorded stops nothing, and leaves the
// upgrade's record.
func TestARollbackThatCannotRecordTheStopChangesNothing(t *testing.T) {
	h := newUpgradedHost(t, false, false, false)
	plan, err := h.upgrader(nil).PlanRollback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u := h.upgrader(nil)
	u.Fault = func(path string) error {
		if filepath.Base(path) == journal.File {
			return &os.PathError{Op: "write", Path: path, Err: syscall.ENOSPC}
		}
		return nil
	}
	if _, err := u.Rollback(context.Background(), plan, nil); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatal(err)
	}
	if h.svc.running != standTo || h.journal().ID != plan.Last.ID || h.journal().LastRollback != nil {
		t.Fatalf("%s runs, %+v", h.svc.running, h.journal())
	}
	h.ends("a stop that cannot be recorded")
}

// A rollback to a release before limits (ADR-0060) is refused while the
// installed varlatchd counts a live limited OIDC binding: when it is
// planned, before the stop, and after it (undone then). Once there is none,
// it runs.
func TestARollbackBelowLimitsWaitsForLimitedBindings(t *testing.T) {
	ctx := context.Background()
	h := newUpgradedHost(t, false, false, false)
	h.limited = `,"limitedOidcBindings":2`
	if _, err := h.upgrader(nil).PlanRollback(ctx); err == nil || !strings.Contains(err.Error(), "2 limited OIDC bindings are live") || !strings.Contains(err.Error(), "revoke them first") {
		t.Fatalf("planned: %v", err)
	}
	h.limited = `,"limitedOidcBindings":0`
	plan, err := h.upgrader(nil).PlanRollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.limited = `,"limitedOidcBindings":1`
	if _, err := h.upgrader(nil).Rollback(ctx, plan, nil); err == nil || !strings.Contains(err.Error(), "1 limited OIDC binding is live") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("before the stop: %v", err)
	}
	if h.svc.running != standTo || h.journal().ID != plan.Last.ID {
		t.Fatalf("%s runs, %+v", h.svc.running, h.journal())
	}
	h.limited = ""
	stopped := func(p string) bool {
		if p == "stop:done" {
			h.limited = `,"limitedOidcBindings":1`
		}
		return false
	}
	accept := func(*Changes) (bool, error) { return true, nil }
	if _, err := h.upgrader(stopped).Rollback(ctx, plan, accept); err == nil || !strings.Contains(err.Error(), "1 limited OIDC binding is live") || !strings.Contains(err.Error(), "it was undone") {
		t.Fatalf("after the stop: %v", err)
	}
	if j := h.journal(); h.svc.running != standTo || j.Kind != journal.Upgrade {
		t.Fatalf("%s runs, %+v", h.svc.running, j)
	}
	// None: the count, or a varlatchd before limits that gives none.
	h.limited = ""
	if j, err := h.rollback(nil); err != nil || j.State != journal.Done {
		t.Fatalf("with none: %+v, %v", j, err)
	}
	h.ends("a rollback once no limited binding is live")
}

// A directory's sync that fails in a rollback, or in its undo, each in turn.
func TestARollbackWhoseSyncsFail(t *testing.T) {
	for _, c := range []struct{ keeps, badFrom bool }{{true, false}, {true, true}, {false, false}, {false, true}} {
		for i, how := range []string{"left", "reboot", "cut"} {
			t.Run(fmt.Sprint("keeps ", c.keeps, " undone ", c.badFrom, " ", how), func(t *testing.T) {
				t.Parallel()
				step := oneIn(6)
				for n := 1 + 2*i%step; ; n += step {
					h := newUpgradedHost(t, c.keeps, c.badFrom, true)
					plan, err := h.upgrader(nil).PlanRollback(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					syncs, at := 0, ""
					u := h.upgrader(nil)
					u.Fault = func(path string) error {
						if !strings.HasSuffix(path, "/") {
							return nil
						}
						if syncs++; syncs == n {
							at = strings.TrimPrefix(path, h.dir)
							return syscall.EIO
						}
						return nil
					}
					_, err = u.Rollback(context.Background(), plan, func(*Changes) (bool, error) { return true, nil })
					if at == "" {
						break
					}
					what := fmt.Sprintf("sync %d (%s), %v", n, at, err)
					h.svc.write()
					switch how {
					case "cut":
						h.shadow.cut()
						h.reboot()
					case "reboot":
						h.reboot()
					}
					h.canGoOn(what)
					if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
						t.Fatalf("%s: %v\nfaults %q\n%s", what, err, h.svc.faults, h.tree())
					}
					h.ends(what)
					os.RemoveAll(h.dir)
				}
			})
		}
	}
}

// What an upgrade rests on is asked for before anything is changed.
func TestWhatAnUpgradeRestsOn(t *testing.T) {
	for _, c := range []struct {
		name, want string
		make       func(h *standHost, u *Upgrader)
	}{
		{"no boot id", "this host's boot id cannot be read", func(_ *standHost, u *Upgrader) { u.boot = func() string { return "" } }},
		{"another configuration than the unit's", "is not the configuration varlatchd's unit starts it with, which is ", func(h *standHost, _ *Upgrader) {
			h.svc.config = filepath.Join(h.dir, "other.conf")
			h.put(h.svc.config, "", 0o600)
		}},
		{"the journal's directory cannot be synced", "cannot be made durable", func(h *standHost, u *Upgrader) { u.Fault = unsynced(filepath.Dir(h.conf)) }},
		{"the binaries'", "cannot be made durable", func(h *standHost, u *Upgrader) { u.Fault = unsynced(h.bin) }},
		{"the releases'", "cannot be made durable", func(h *standHost, u *Upgrader) { u.Fault = unsynced(filepath.Join(h.dir, "usr")) }},
		{"the data directory", "cannot be made durable", func(h *standHost, u *Upgrader) { u.Fault = unsynced(h.data) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newStandHost(t, standFrom, false, false)
			u := h.upgrader(nil)
			c.make(h, u)
			before := h.read(filepath.Join(h.bin, "varlatch"))
			if _, err := u.Run(context.Background(), h.installed(), h.release()); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("%v", err)
			}
			if h.journal() != nil || h.svc.running != standFrom || h.read(filepath.Join(h.bin, "varlatch")) != before || exists(u.Releases()) {
				t.Fatalf("something changed:\n%s", h.tree())
			}
		})
	}
	// The unit's by another name of the same file.
	h := newStandHost(t, standFrom, false, false)
	h.svc.config = filepath.Join(h.dir, "link.conf")
	if err := os.Symlink(h.conf, h.svc.config); err != nil {
		t.Fatal(err)
	}
	if j, err := h.upgrader(nil).Run(context.Background(), h.installed(), h.release()); err != nil || j.State != journal.Done {
		t.Fatalf("%+v, %v", j, err)
	}
}

// unsynced is a Fault whose directory dir cannot be synced.
func unsynced(dir string) func(string) error {
	return func(path string) error {
		if path == dir+"/" {
			return syscall.EINVAL
		}
		return nil
	}
}

func TestConfigOfTheUnit(t *testing.T) {
	for shown, want := range map[string]string{
		"{ path=/usr/local/bin/varlatchd ; argv[]=/usr/local/bin/varlatchd serve --config /etc/varlatch/varlatchd.conf ; ignore_errors=no ; start_time=[n/a] ; pid=0 }\n": "/etc/varlatch/varlatchd.conf",
		"{ path=/x ; argv[]=/x serve --config=/srv/v.conf ; ignore_errors=no }":                                                                                           "/srv/v.conf",
		"{ path=/x ; argv[]=/x serve ; ignore_errors=no }":                                                                                                                defaultConfig,
		"": "", "\n": "", "{ path=/x ; argv[]= ; ignore_errors=no }": "",
	} {
		if got, ok := configOf(shown); got != want && want != "" || ok != (want != "") {
			t.Errorf("%q: %q %v", shown, got, ok)
		}
	}
}

// A journal that cannot be read: both ways are printed, the one that keeps
// the database in place first, and the commands of each do what it says,
// whatever was kept and whatever is missing. Nothing is overwritten.
func TestADamagedJournal(t *testing.T) {
	upgradedTo := func(point string) func(t *testing.T) *standHost {
		return func(t *testing.T) *standHost {
			h := newStandHost(t, standFrom, false, true)
			_, _ = h.upgrader(func(p string) bool { return p == point }).Run(context.Background(), h.installed(), h.release())
			return h
		}
	}
	// What rc.3's swap leaves, cut, and what its undo does.
	earlier := func(installed string, names ...string) func(t *testing.T) *standHost {
		return func(t *testing.T) *standHost {
			h := newStandHost(t, oldFrom, false, true)
			_ = h.svc.Stop(context.Background())
			original := filepath.Join(h.data, "upgrades", "0011223344556677", originalDir)
			if err := os.MkdirAll(original, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, n := range names {
				if err := os.Rename(filepath.Join(h.data, n), filepath.Join(original, n)); err != nil {
					t.Fatal(err)
				}
			}
			for v, schema := range map[string]int{oldFrom: 1, standTo: 2} {
				dirs := []string{filepath.Join(h.upgrader(nil).Releases(), v)}
				if v == installed {
					dirs = append(dirs, h.bin)
				}
				for _, dir := range dirs {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
					h.put(filepath.Join(dir, "varlatchd"), standIn(v, schema, standStatus(v, schema)), 0o755)
					h.put(filepath.Join(dir, "varlatch"), "varlatch "+v, 0o755)
				}
			}
			return h
		}
	}
	for _, c := range []struct {
		name string
		make func(t *testing.T) *standHost
		on   string // the release that serves when gone on with, "" when that is not printed
		back string // when gone back, "" when that is not printed
		only bool   // no other database is kept
		// What was kept is another database, so that what was in place is
		// moved beside it; loses: and has less than what was accepted.
		moved, loses bool
		log          bool // a log without its database is what is kept
	}{
		{name: "before the stop", make: upgradedTo("snapshot"), on: standFrom, only: true},
		{name: "the original kept, in place", make: upgradedTo("kept"), on: standFrom},
		{name: "installed", make: upgradedTo("installed"), on: standFrom},
		{name: "swapped", make: upgradedTo("swapped"), on: standTo, back: standFrom, moved: true},
		{name: "a rollback done, from the snapshot", make: func(t *testing.T) *standHost {
			h := newUpgradedHost(t, false, false, true)
			if j, err := h.rollback(nil); err != nil || j.State != journal.Done {
				t.Fatalf("%+v, %v", j, err)
			}
			return h
		}, on: standFrom, back: standTo, moved: true, loses: true},
		{name: "an earlier release's, the database aside, its log not", make: earlier(oldFrom, databaseFile), back: oldFrom},
		{name: "an earlier release's, both aside", make: earlier(oldFrom, databaseFile, databaseFile+walSuffix), back: oldFrom},
		{name: "an earlier release's, the copy in, the binaries not", make: func(t *testing.T) *standHost {
			h := earlier(oldFrom, databaseFile, databaseFile+walSuffix)(t)
			h.keeps = false
			h.put(filepath.Join(h.data, databaseFile), "db original\nschema 2\nwrite 1\nwrite 2\n", 0o600)
			return h
		}, on: standTo, back: oldFrom, moved: true},
		{name: "an earlier release's undo, the log still aside", make: earlier(standTo, databaseFile+walSuffix), back: oldFrom, log: true},
	} {
		// printed is the text, and its commands by way.
		printed := func(t *testing.T, h *standHost) (text string, identity, on, back []string) {
			t.Helper()
			h.put(filepath.Join(filepath.Dir(h.conf), journal.File), "{", 0o644)
			_ = h.svc.Stop(context.Background())
			_, err := h.upgrader(nil).Recover(context.Background())
			if err == nil || strings.Contains(err.Error(), "run sudo varlatch upgrade") || !strings.Contains(err.Error(), "is damaged") {
				t.Fatal(err)
			}
			way := &identity
			for _, line := range strings.Split(err.Error(), "\n") {
				switch {
				case strings.HasPrefix(line, "  sudo "):
					*way = append(*way, strings.TrimPrefix(line, "  "))
				case strings.HasPrefix(line, "To go back"), strings.HasPrefix(line, "In "):
					way = &back
				}
				if strings.Contains(line, "To go on with the database in place") {
					way = &on
				}
			}
			return err.Error(), identity, on, back
		}
		whole := func(h *standHost, dir string) string {
			return h.read(filepath.Join(dir, databaseFile)) + h.read(filepath.Join(dir, databaseFile+walSuffix))
		}
		serves := func(t *testing.T, h *standHost, want string, loses bool) {
			t.Helper()
			if exists(filepath.Join(filepath.Dir(h.conf), journal.File)) {
				t.Fatalf("the journal stays\n%s", h.tree())
			}
			if err := h.svc.Start(context.Background()); err != nil || h.svc.running != want {
				t.Fatalf("%v, %q runs\n%s", err, h.svc.running, h.tree())
			}
			// (Start looked for every write that was accepted.)
			if len(h.svc.faults) > 0 && !loses {
				t.Fatalf("%q\n%s", h.svc.faults, h.tree())
			}
		}
		t.Run(c.name+", gone on with", func(t *testing.T) {
			h := c.make(t)
			text, identity, on, _ := printed(t, h)
			if c.on == "" {
				want := "would make an empty one"
				if c.log {
					want = "start no varlatchd before"
				}
				if len(on) > 0 || !strings.Contains(text, want) {
					t.Fatal(text)
				}
				return
			}
			if len(on) < 3 || !strings.HasPrefix(on[len(on)-1], "sudo systemctl ") {
				t.Fatalf("%q\n%s", on, text)
			}
			if c.only {
				if len(identity) > 0 || !strings.Contains(text, "is the only one") {
					t.Fatal(text)
				}
			} else if warned := strings.Index(text, "Replace nothing until you know which is which"); len(identity) == 0 || warned < 0 || strings.Index(text, identity[0]) < warned || strings.Index(text, "To go on with") < strings.Index(text, identity[0]) || c.back != "" && strings.Index(text, "To go back") < strings.Index(text, "To go on with") {
				t.Fatal(text)
			}
			before := whole(h, h.data)
			h.byHand(on)
			if whole(h, h.data) != before {
				t.Fatalf("the database changed\n%s", h.tree())
			}
			serves(t, h, c.on, false)
		})
		if c.back == "" {
			continue
		}
		t.Run(c.name+", gone back", func(t *testing.T) {
			h := c.make(t)
			text, identity, _, back := printed(t, h)
			live, dirs := filepath.Join(h.data, databaseFile), keptSets(h.data)
			if len(dirs) != 1 {
				t.Fatalf("%+v", dirs)
			}
			// Whose each is, asked before anything is replaced; with its date.
			want := 0
			for _, db := range []string{live, filepath.Join(dirs[0].dir, databaseFile)} {
				if exists(db) {
					want++
					if want > len(identity) || !strings.HasSuffix(identity[want-1], " admin schema identity --database "+db+" --config "+h.conf) {
						t.Fatalf("%q\n%s", identity, text)
					}
				}
			}
			if len(identity) != want || !strings.Contains(text, dirs[0].date) || (c.moved || !exists(live)) && !strings.Contains(text, "it may be an earlier one's copy") {
				t.Fatalf("%q\n%s", identity, text)
			}
			kept, inPlace, accepted := whole(h, dirs[0].dir), whole(h, h.data), whole(h, h.data)
			switch {
			case c.moved:
				accepted = kept
			case !exists(live):
				accepted = kept
				if !exists(filepath.Join(dirs[0].dir, databaseFile+walSuffix)) {
					accepted += h.read(live + walSuffix)
				}
			case c.log:
				accepted = inPlace + kept
			}
			h.byHand(back)
			if got := whole(h, h.data); got != accepted {
				t.Fatalf("in place: %q, not %q", got, accepted)
			}
			if got := whole(h, dirs[0].dir); got != kept {
				t.Fatalf("what was kept: %q, not %q", got, kept)
			}
			replaced := filepath.Join(dirs[0].work, "replaced")
			if got := whole(h, replaced); c.moved && got != inPlace || !c.moved && got != "" {
				t.Fatalf("replaced: %q, not %q", got, inPlace)
			}
			// The same command again stops, and changes nothing; printed
			// again, it has another place.
			for _, line := range back {
				if strings.Contains(line, "sudo sh ") {
					if out, err := exec.Command("sh", "-c", strings.TrimPrefix(line, "sudo ")).CombinedOutput(); err == nil || whole(h, h.data) != accepted || c.moved && whole(h, replaced) != inPlace {
						t.Fatalf("again: %v %s\n%s", err, out, h.tree())
					}
					if again := h.upgrader(nil).placeByHand(h.data, dirs[0].work); !strings.HasSuffix(again, "/replaced-2") {
						t.Fatal(again)
					}
				} else if c.moved && strings.Contains(line, "cp ") {
					t.Fatal(line)
				}
			}
			serves(t, h, c.back, c.loses)
		})
	}
}

// A record that ends an upgrade is made durable before anything goes.
func TestAnEndIsDurableBeforeAnythingGoes(t *testing.T) {
	h := newStandHost(t, standFrom, false, false)
	_, err := h.upgrader(func(p string) bool { return p == "done" }).Run(context.Background(), h.installed(), h.release())
	if !errors.Is(err, errKilled) {
		t.Fatal(err)
	}
	u := h.upgrader(nil)
	u.Fault = unsynced(filepath.Dir(h.conf))
	if _, err := u.Recover(context.Background()); err == nil || !strings.Contains(err.Error(), "could not be made durable") {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(h.data, "upgrades", "*", originalDir)); len(left) != 1 {
		t.Fatalf("the original went: %v", left)
	}
	if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.ends("done")
}

// Every pair: an upgrade or a rollback cut at each point, then its recovery
// cut at each of its own, the host rebooted after both, and recovered.
func TestEveryPairOfInterruptions(t *testing.T) {
	// Each in turn is too long under the race detector, whatever is asked.
	step := oneIn(23)
	if raceDetector {
		step = 23
	}
	for _, c := range []struct {
		name     string
		rollback bool
		bad      bool
	}{{"an upgrade", false, false}, {"an upgrade, undone", false, true}, {"a rollback", true, false}, {"a rollback, undone", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			pairs := 0
			for n := 1; ; n++ {
				first, ended := "", false
				for m := 1 + (n % step); !ended; m += step {
					var h *standHost
					if c.rollback {
						h = newUpgradedHost(t, false, c.bad, true)
					} else {
						h = newStandHost(t, standFrom, c.bad, true)
					}
					first = interrupted(n, func(crash func(string) bool) {
						if c.rollback {
							_, _ = h.rollback(crash)
						} else {
							_, _ = h.upgrader(crash).Run(context.Background(), h.installed(), h.release())
						}
					})
					if first == "" {
						break
					}
					h.shadow.cut()
					h.reboot()
					h.canGoOn(first)
					second := interrupted(m, func(crash func(string) bool) { _, _ = h.upgrader(crash).Recover(context.Background()) })
					if ended = second == ""; !ended {
						pairs++
						h.shadow.cut()
						h.reboot()
						h.canGoOn(first + ", " + second)
						if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
							t.Fatalf("cut at %s, then at %s: %v\nfaults %q\n%s", first, second, err, h.svc.faults, h.tree())
						}
					}
					h.ends("cut at " + first + ", then at " + second)
					os.RemoveAll(h.dir)
				}
				if first == "" {
					break
				}
			}
			// 914 at the least when this was written.
			if pairs < 700/step {
				t.Fatalf("only %d pairs", pairs)
			}
			t.Logf("%d pairs", pairs)
		})
	}
}

// An attempt cut short once it had put the new varlatch in place (before any
// record), then another cut short and undone: the varlatch that comes back is
// the previous release's, kept by the first.
func TestAnAttemptAfterOneCutShort(t *testing.T) {
	for _, second := range []string{"verified", "stopped", "kept", "swapped"} {
		h := newStandHost(t, oldFrom, false, false)
		if _, err := h.upgrader(func(p string) bool { return p == "install:"+standTo+":varlatch" }).Run(context.Background(), h.installed(), h.release()); !errors.Is(err, errKilled) || h.journal() != nil {
			t.Fatalf("%v, %+v", err, h.journal())
		}
		if got := h.read(filepath.Join(h.bin, "varlatch")); got != "varlatch "+standTo {
			t.Fatalf("%q", got)
		}
		if _, err := h.upgrader(func(p string) bool { return p == second }).Run(context.Background(), h.installed(), h.release()); !errors.Is(err, errKilled) {
			t.Fatal(err)
		}
		if _, err := h.upgrader(nil).Recover(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.ends(second)
		if got := h.read(filepath.Join(h.bin, "varlatch")); got != "varlatch "+oldFrom {
			t.Fatalf("%s: varlatch is %q", second, got)
		}
	}
}
