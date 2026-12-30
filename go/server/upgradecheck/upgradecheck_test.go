// SPDX-License-Identifier: AGPL-3.0-or-later

package upgradecheck

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// checked is a release check that ran at, and found version.
func checked(at time.Time, version string) *release.ReleaseCheck {
	rc := &release.ReleaseCheck{}
	rc.LastAttempt.CheckedAt, rc.LastAttempt.Repo = iso(at), release.Repository
	rc.LastSuccess = &struct {
		CheckedAt  string         `json:"checkedAt"`
		Repo       string         `json:"repo"`
		Latest     release.Latest `json:"latest"`
		ReleaseSet bool           `json:"releaseSet"`
	}{iso(at), release.Repository, release.Latest{Version: version}, true}
	return rc
}

func target(at time.Time, previous string) *release.Target {
	return &release.Target{Version: "0.52.0", CheckedAt: iso(at), Verified: &release.VerifiedTarget{
		SchemaVersion: 8, CompatibleFrom: 7, RollbackSafe: true, Previous: &release.Previous{Version: previous, SchemaVersion: 7},
		Image: "ghcr.io/varlatch/varlatchd:0.52.0@sha256:" + strings.Repeat("0123456789abcdef", 4),
	}}
}

// ready is an installation on 0.51.0 (schema 7) that passes every line for
// 0.52.0.
func ready() Input {
	return Input{Now: now, Running: "0.51.0", Check: checked(now.Add(-3*time.Hour), "0.52.0"), Target: target(now.Add(-3*time.Hour), "0.51.0"),
		Host: Host{Deployment: Systemd, Schema: 7,
			Backups: Backups{Destination: "offsite", Last: now.Add(-2 * time.Hour), Delivered: now.Add(-2 * time.Hour)},
			Custody: Custody{RootKEKVersion: 1, RootKEK: true, BackupKey: true},
			Disk:    Disk{Free: 10 << 30, Database: 100 << 20},
			Helper:  Helper{Present: true, Enabled: true, Version: "0.51.0", At: now.Add(-3*time.Hour + time.Minute)}}}
}

func line(t *testing.T, r Report, id string) Line {
	t.Helper()
	for _, l := range r.Lines {
		if l.ID == id {
			return l
		}
	}
	t.Fatalf("no line %s in %+v", id, r.Lines)
	return Line{}
}

func TestEveryLinePasses(t *testing.T) {
	r := Judge(ready())
	if r.Target == nil || r.RollbackSafe == nil || !*r.RollbackSafe || len(r.Lines) != 7 || !r.All() {
		t.Fatalf("%+v", r)
	}
	for _, l := range r.Lines {
		if l.Status != Pass || l.Remedy != "" {
			t.Errorf("%s: %s %q %q", l.ID, l.Status, l.Detail, l.Remedy)
		}
	}
	if got := line(t, r, LineRollbackSafe).Detail; got != "0.52.0 declares itself rollback-safe for 0.51.0, which opens the upgraded database: going back needs no restore." {
		t.Errorf("one release's step: %q", got)
	}
}

func TestNoChecklistWithoutANewerRelease(t *testing.T) {
	in := ready()
	in.Check = checked(now, "0.51.0")
	if r := Judge(in); r.Lines != nil || r.Target != nil || r.RollbackSafe != nil {
		t.Errorf("nothing newer: %+v", r)
	}
	in.Check = nil
	if r := Judge(in); r.Lines != nil {
		t.Errorf("never checked: %+v", r)
	}
}

// Decision 4: a jump that skips releases is never rollback-safe, even when
// the release declares itself so for the one before it.
func TestASkippedReleaseFails(t *testing.T) {
	in := ready()
	in.Target = target(now.Add(-time.Hour), "0.51.1")
	r := Judge(in)
	l := line(t, r, LineRollbackSafe)
	if l.Status != Fail || l.Detail != "0.52.0 was checked against 0.51.1, not 0.51.0: upgrade one release at a time." || !strings.Contains(l.Remedy, "one release at a time") {
		t.Errorf("a jump: %+v", l)
	}
	if r.RollbackSafe == nil || *r.RollbackSafe {
		t.Errorf("the judgement of a jump: %v", r.RollbackSafe)
	}

	in = ready()
	in.Target.Verified.RollbackSafe, in.Target.Verified.CompatibleFrom = false, 8
	if l := line(t, Judge(in), LineRollbackSafe); l.Status != Fail || !strings.Contains(l.Detail, "does not declare itself rollback-safe for 0.51.0") {
		t.Errorf("not declared: %+v", l)
	}
	in = ready()
	in.Host.Schema = 6
	if l := line(t, Judge(in), LineRollbackSafe); l.Status != Fail || !strings.Contains(l.Detail, "schema 7 or later, which 0.51.0 (schema 6) is not") {
		t.Errorf("a schema below compatibleFrom: %+v", l)
	}
	in = ready()
	in.Target = nil
	if l := line(t, Judge(in), LineRollbackSafe); l.Status != Unknown {
		t.Errorf("no target: %+v", l)
	}
}

// Decision 8, line 1: a check that never ran, or ran 36 hours ago or more,
// fails, and says how to fix it.
func TestStaleAndNeverRunChecks(t *testing.T) {
	in := ready()
	in.Check.LastAttempt.CheckedAt = iso(now.Add(-72 * time.Hour))
	l := line(t, Judge(in), LineReleaseCheck)
	if l.Status != Fail || l.Detail != "The release check last ran 3 days ago." || !strings.Contains(l.Remedy, "timer and service units, or its cron line") {
		t.Errorf("3 days ago: %+v", l)
	}
	in.Check.LastAttempt.CheckedAt = iso(now.Add(-37 * time.Hour))
	if l := line(t, Judge(in), LineReleaseCheck); l.Status != Fail || l.Detail != "The release check last ran 37 hours ago." {
		t.Errorf("37 hours ago: %+v", l)
	}
	in.Host.Deployment = Image
	if l := line(t, Judge(in), LineReleaseCheck); !strings.Contains(l.Remedy, "docker exec <container> varlatch upgrade --check on the Docker host") {
		t.Errorf("in the image: %+v", l)
	}

	// Never run: the record has no attempt.
	in = ready()
	in.Check.LastAttempt.CheckedAt = ""
	if l := line(t, Judge(in), LineReleaseCheck); l.Status != Fail || l.Detail != "The release check has never run on this host." {
		t.Errorf("never run: %+v", l)
	}

	// Recent, but the last attempt failed, or verified nothing, or
	// verified another release, or failed to verify.
	in = ready()
	failed := "unreachable"
	in.Check.LastAttempt.Failed = &failed
	if l := line(t, Judge(in), LineReleaseCheck); l.Status != Fail || l.Detail != "The last release check, 3 hours ago, failed: GitHub could not be reached." {
		t.Errorf("failed: %+v", l)
	}
	in = ready()
	in.Target = nil
	if l := line(t, Judge(in), LineReleaseCheck); l.Status != Fail || !strings.Contains(l.Detail, "recorded no verification") {
		t.Errorf("no target: %+v", l)
	}
	in.Target = target(now, "0.51.0")
	in.Target.Version = "0.51.5"
	if r := Judge(in); line(t, r, LineReleaseCheck).Status != Fail || r.Target != nil {
		t.Errorf("another release's target: %+v", r)
	}
	in = ready()
	notVerified := "not-verified"
	in.Target.Verified, in.Target.Failed = nil, &notVerified
	if l := line(t, Judge(in), LineReleaseCheck); l.Status != Fail || !strings.Contains(l.Detail, "is NOT signed by the release workflow") || !strings.Contains(l.Remedy, "Verifying a release") {
		t.Errorf("not verified: %+v", l)
	}
	in = ready()
	in.TargetErr = errors.New("unreadable")
	if l := line(t, Judge(in), LineReleaseCheck); l.Status != Fail {
		t.Errorf("an unreadable target: %+v", l)
	}
}

func TestBackupCustodyAndDisk(t *testing.T) {
	in := ready()
	in.Host.Backups.Destination = ""
	if l := line(t, Judge(in), LineBackup); l.Status != Fail || l.Detail != "No backup destination is configured (backup_destination)." || !strings.Contains(l.Remedy, "S3-compatible") {
		t.Errorf("no destination: %+v", l)
	}
	in = ready()
	in.Host.Backups.Delivered = time.Time{}
	if l := line(t, Judge(in), LineBackup); l.Status != Fail || l.Detail != "The last backup, 2 hours ago, was not delivered to offsite." || !strings.Contains(l.Remedy, "sudo varlatch admin backup test-bucket") {
		t.Errorf("not delivered: %+v", l)
	}
	in = ready()
	in.Host.Backups.Last, in.Host.Backups.Delivered = now.Add(-50*time.Hour), now.Add(-50*time.Hour)
	if l := line(t, Judge(in), LineBackup); l.Status != Fail || l.Detail != "The last delivery to offsite was 2 days ago." {
		t.Errorf("an old delivery: %+v", l)
	}
	in = ready()
	in.Host.Backups.Last = time.Time{}
	if l := line(t, Judge(in), LineBackup); l.Status != Fail || l.Detail != "No backup has been taken yet." {
		t.Errorf("no backup: %+v", l)
	}

	in = ready()
	in.Host.Custody.BackupKey = false
	if l := line(t, Judge(in), LineCustody); l.Status != Fail || !strings.HasPrefix(l.Detail, "The Backup Encryption Key has no Custody Attestation") {
		t.Errorf("one key: %+v", l)
	}
	in.Host.Custody.RootKEK = false
	if l := line(t, Judge(in), LineCustody); l.Status != Fail || !strings.HasPrefix(l.Detail, "The Root KEK (version 1) and the Backup Encryption Key have no") {
		t.Errorf("both keys: %+v", l)
	}

	in = ready()
	in.Host.Disk = Disk{Free: 200 << 20, Database: 100 << 20}
	if l := line(t, Judge(in), LineDisk); l.Status != Fail || !strings.Contains(l.Detail, "about twice that") {
		t.Errorf("too little space: %+v", l)
	}
	in.Host.Disk = Disk{Err: errors.New("not measured on this system")}
	if l := line(t, Judge(in), LineDisk); l.Status != Unknown {
		t.Errorf("unmeasured: %+v", l)
	}
}

func TestInTheWay(t *testing.T) {
	in := ready()
	in.Host.Upgrade = &upgradejournal.Journal{ID: "a", From: "0.50.2", To: "0.51.0", State: upgradejournal.InProgress, Step: upgradejournal.Swapped}
	if l := line(t, Judge(in), LineInTheWay); l.Status != Fail || l.Detail != `The upgrade from 0.50.2 to 0.51.0 is not over (its last step is "swapped").` {
		t.Errorf("an upgrade under way: %+v", l)
	}
	in.Host.Upgrade.State = upgradejournal.Done
	if l := line(t, Judge(in), LineInTheWay); l.Status != Pass {
		t.Errorf("an upgrade over: %+v", l)
	}
	in = ready()
	in.Host.RestoreHeld, in.Host.Maintenance = true, true
	if l := line(t, Judge(in), LineInTheWay); l.Status != Fail || !strings.Contains(l.Detail, "restored from an archive and is held") || !strings.Contains(l.Detail, "maintenance is active") {
		t.Errorf("held: %+v", l)
	}
	in = ready()
	in.Target.Verified.EndsRollbackWindow, in.Host.WindowOpen = true, true
	if l := line(t, Judge(in), LineInTheWay); l.Status != Fail || !strings.Contains(l.Detail, "ends the migration's rollback window") || !strings.Contains(l.Remedy, "varlatch migrate --finish") {
		t.Errorf("a window: %+v", l)
	}
	in.Host.WindowOpen = false
	if l := line(t, Judge(in), LineInTheWay); l.Status != Pass {
		t.Errorf("no window open: %+v", l)
	}
}

// Decision 6 in the pre-flight, by the host helper's own rule: a target
// root's journal says was undone after the stop, or rolled back from, is
// not offered again; one undone before the stop (its backup failed), or
// another version, is.
func TestAnUndoneVersionIsNotOffered(t *testing.T) {
	undone := &upgradejournal.Journal{ID: "a", Kind: upgradejournal.Upgrade, From: "0.51.0", To: "0.52.0", State: upgradejournal.Undone, Step: upgradejournal.Started}
	for name, c := range map[string]struct {
		journal *upgradejournal.Journal
		fail    string
	}{
		"undone after the stop": {undone, "The host undid an upgrade to 0.52.0 after it stopped Varlatch for it: an undone version is not offered again from the web."},
		"rolled back from": {&upgradejournal.Journal{ID: "b", Kind: upgradejournal.Rollback, From: "0.52.0", To: "0.51.0", State: upgradejournal.Done,
			Upgraded: &upgradejournal.Journal{To: "0.52.0"}}, "The host rolled back from 0.52.0: an undone version is not offered again from the web."},
		"undone before the stop": {&upgradejournal.Journal{ID: "c", Kind: upgradejournal.Upgrade, From: "0.51.0", To: "0.52.0", State: upgradejournal.Undone, Step: upgradejournal.Verified}, ""},
		"another version undone": {&upgradejournal.Journal{ID: "d", Kind: upgradejournal.Upgrade, From: "0.50.2", To: "0.51.0", State: upgradejournal.Undone, Step: upgradejournal.Started}, ""},
	} {
		in := ready()
		in.Host.Upgrade = c.journal
		r := Judge(in)
		l := line(t, r, LineInTheWay)
		if c.fail == "" {
			if l.Status != Pass || !r.All() {
				t.Errorf("%s: %+v", name, l)
			}
			continue
		}
		if l.Status != Fail || l.Detail != c.fail || !strings.Contains(l.Remedy, "sudo varlatch upgrade 0.52.0") || r.All() {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

func TestAgo(t *testing.T) {
	for want, d := range map[string]time.Duration{"just now": 10 * time.Second, "1 minute ago": time.Minute, "5 hours ago": 5 * time.Hour, "47 hours ago": 47 * time.Hour, "3 days ago": 72 * time.Hour} {
		if got := Ago(now, now.Add(-d)); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

// Line 7 (phase 2): the host helper, on a systemd host only; the button
// (All) needs every line, this one among them.
func TestTheHelperLine(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(in *Input)
		status Status
		detail string
	}{
		"not installed":               {func(in *Input) { in.Host.Helper = Helper{} }, Fail, "not installed"},
		"turned off":                  {func(in *Input) { in.Host.Helper.Enabled = false }, Fail, "turned off"},
		"a stale heartbeat":           {func(in *Input) { in.Host.Helper.At = now.Add(-37 * time.Hour) }, Fail, "last answered 37 hours ago"},
		"not the last check's":        {func(in *Input) { in.Host.Helper.At = now.Add(-4 * time.Hour) }, Fail, "ran without the host helper"},
		"a record that is wrong":      {func(in *Input) { in.Host.Helper.Err = errors.New("not a helper record") }, Unknown, "cannot be read"},
		"a request it could not take": {func(in *Input) { in.Host.Helper.Problem = "take" }, Fail, "could not take the last request (2 hours ago): a directory on the way"},
	} {
		in := ready()
		c.set(&in)
		r := Judge(in)
		if l := line(t, r, LineHelper); l.Status != c.status || !strings.Contains(l.Detail, c.detail) || l.Remedy == "" {
			t.Errorf("%s: %+v", name, l)
		}
		if r.All() {
			t.Errorf("%s: one click offered", name)
		}
	}
	in := ready()
	in.Host.Deployment = Image
	r := Judge(in)
	for _, l := range r.Lines {
		if l.ID == LineHelper {
			t.Fatal("a helper line in the image")
		}
	}
	if len(r.Lines) != 6 || r.All() {
		t.Fatalf("the image: %d lines, all %v", len(r.Lines), r.All())
	}
	in = ready()
	in.Target = target(now.Add(-time.Hour), "0.51.1")
	if Judge(in).All() {
		t.Fatal("one click for a jump")
	}
}

func TestManagedContainerIrreversibleAcceptFlow(t *testing.T) {
	managedReady := func() Input {
		free := uint64(5 << 30)
		in := ready()
		in.Host.Deployment = Image
		in.Host.Helper = Helper{}
		in.Host.Launcher = &Launcher{
			Mode:        "managed",
			Version:     "0.51.0",
			Signed:      true,
			SandboxOK:   true,
			SandboxABI:  5,
			RuntimeOK:   true,
			RuntimeFree: &free,
			RecordOK:    true,
			Current:     "0.51.0",
			Previous:    "0.50.0",
			Trust:       "built-in root",
		}
		in.Target.Verified.RollbackSafe = false
		in.Target.Verified.CompatibleFrom = 8
		return in
	}

	t.Run("irreversible without ACCEPT fails with Coolify/Compose instructions and no one-click", func(t *testing.T) {
		in := managedReady()
		r := Judge(in)
		if r.All() {
			t.Fatal("expected r.All() == false without ACCEPT")
		}
		if r.RollbackSafe == nil || *r.RollbackSafe {
			t.Fatalf("expected RollbackSafe=false, got %v", r.RollbackSafe)
		}
		l := line(t, r, LineRollbackSafe)
		if l.Status != Fail || !strings.Contains(l.Remedy, "VARLATCH_RELEASES_ACCEPT=0.52.0") || !strings.Contains(l.Remedy, "Coolify field or Compose variable") {
			t.Fatalf("rollback line: %+v", l)
		}
	})

	t.Run("irreversible with matching unused ACCEPT passes with two-approval warning", func(t *testing.T) {
		in := managedReady()
		in.Host.Launcher.AcceptVersion = "0.52.0"
		in.Host.Launcher.AcceptValid = true
		r := Judge(in)
		if !r.All() {
			t.Fatalf("expected r.All() == true with matching ACCEPT and backup dest; lines: %+v", r.Lines)
		}
		if r.RollbackSafe == nil || *r.RollbackSafe {
			t.Fatalf("expected RollbackSafe=false even with ACCEPT, got %v", r.RollbackSafe)
		}
		l := line(t, r, LineRollbackSafe)
		if l.Status != Pass || !strings.Contains(l.Detail, "two passkey approvals") || !strings.Contains(l.Detail, "Going back means restoring the backup taken during this upgrade; every change after it would be lost") {
			t.Fatalf("rollback line: %+v", l)
		}
	})

	t.Run("no usable off-site destination warns and needs the waiver", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			set     func(*Input)
			offsite managedbackup.Offsite
			want    string
		}{
			{"none", func(in *Input) { in.Host.Backups.Destination = "" }, managedbackup.None, "No off-site backup destination is configured"},
			{"hosted-only", func(*Input) {}, managedbackup.HostedOnly, "is hosted-only"},
			{"upload-only", func(*Input) {}, managedbackup.UploadOnly, "is upload-only"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := managedReady()
				in.Host.Launcher.AcceptVersion = "0.52.0"
				in.Host.Launcher.AcceptValid = true
				tc.set(&in)
				in.Host.Backups.Offsite = tc.offsite
				r := Judge(in)
				l := line(t, r, LineBackup)
				if l.Status != Warn || !strings.Contains(l.Detail, tc.want) || !strings.Contains(l.Detail, OffsiteWarning) || !strings.Contains(l.Detail, "once you confirm it") {
					t.Fatalf("backup line: %+v", l)
				}
				if strings.Contains(l.Title, "is configured") {
					t.Fatalf("backup line title still claims a destination is configured: %q", l.Title)
				}
				if r.All() {
					t.Fatal("expected r.All() == false without the waiver")
				}
				if !r.AllWith(true) {
					t.Fatalf("expected r.AllWith(true) == true with the waiver; lines: %+v", r.Lines)
				}
				if !OffsiteWaivable(r.Lines) {
					t.Fatal("expected OffsiteWaivable")
				}
			})
		}
	})

	t.Run("usable off-site destination refuses the waiver", func(t *testing.T) {
		in := managedReady()
		in.Host.Launcher.AcceptVersion = "0.52.0"
		in.Host.Launcher.AcceptValid = true
		in.Host.Backups.Offsite = managedbackup.Usable
		r := Judge(in)
		if !r.All() || r.AllWith(true) || OffsiteWaivable(r.Lines) {
			t.Fatalf("All=%v AllWith(true)=%v waivable=%v; lines: %+v", r.All(), r.AllWith(true), OffsiteWaivable(r.Lines), r.Lines)
		}
	})

	t.Run("missing backup line refuses the waiver", func(t *testing.T) {
		in := managedReady()
		in.Host.Launcher.AcceptVersion = "0.52.0"
		in.Host.Launcher.AcceptValid = true
		r := Judge(in)
		withoutBackup := r.Lines[:0]
		for _, l := range r.Lines {
			if l.ID != LineBackup {
				withoutBackup = append(withoutBackup, l)
			}
		}
		r.Lines = withoutBackup
		if !r.All() || r.AllWith(true) {
			t.Fatalf("want waiver refused without a backup line; lines: %+v", r.Lines)
		}
	})

	t.Run("misplaced destination files fail and are never waived", func(t *testing.T) {
		in := managedReady()
		in.Host.Backups.ManagedDestinationErr = "Backup_destinations_file (/var/lib/varlatch/d.json) is inside the data volume /var/lib/varlatch."
		r := Judge(in)
		l := line(t, r, LineBackup)
		if l.Status != Fail || !strings.Contains(l.Remedy, "/keys") || !strings.Contains(l.Remedy, "/etc/varlatch") {
			t.Fatalf("backup line: %+v", l)
		}
		if r.All() || r.AllWith(true) {
			t.Fatal("a misplaced destination must block with or without the waiver")
		}
	})

	t.Run("a failing line other than backup still blocks the waiver", func(t *testing.T) {
		in := managedReady()
		in.Host.Launcher.AcceptVersion = "0.52.0"
		in.Host.Launcher.AcceptValid = true
		in.Host.Backups.Offsite = managedbackup.None
		in.Host.Custody.BackupKey = false
		if Judge(in).AllWith(true) {
			t.Fatal("expected the custody line to block an upgrade without an off-site copy")
		}
	})

	t.Run("irreversible with already-used ACCEPT fails", func(t *testing.T) {
		in := managedReady()
		in.Host.Launcher.AcceptVersion = "0.52.0"
		in.Host.Launcher.AcceptValid = true
		in.Host.Launcher.AcceptUsed = true
		in.Host.Launcher.AcceptOpID = "op_used1"
		r := Judge(in)
		if r.All() {
			t.Fatal("expected r.All() == false when ACCEPT already used")
		}
		l := line(t, r, LineRollbackSafe)
		if l.Status != Fail || !strings.Contains(l.Detail, "already used by operation op_used1") || !strings.Contains(l.Detail, "stays spent") {
			t.Fatalf("rollback line: %+v", l)
		}
		if !strings.Contains(l.Remedy, "launcher clear-accept 0.52.0") {
			t.Fatalf("expected clear-accept remedy, got: %+v", l)
		}
	})

	t.Run("endsRollbackWindow with open window requires ACCEPT in managed mode", func(t *testing.T) {
		in := managedReady()
		in.Target.Verified.RollbackSafe = true
		in.Target.Verified.CompatibleFrom = 7
		in.Target.Verified.EndsRollbackWindow = true
		in.Host.WindowOpen = true
		r := Judge(in)
		if r.All() {
			t.Fatal("expected r.All() == false without ACCEPT when ending open rollback window")
		}
		if r.RollbackSafe == nil || *r.RollbackSafe {
			t.Fatalf("expected RollbackSafe=false when ending open rollback window")
		}
		in.Host.Launcher.AcceptVersion = "0.52.0"
		in.Host.Launcher.AcceptValid = true
		r2 := Judge(in)
		if !r2.All() {
			t.Fatalf("expected r.All() == true with ACCEPT for open rollback window; lines: %+v", r2.Lines)
		}
	})
}

// An installation that is only behind is offered the next release: every line
// but the check's own is about that one, and accepting an irreversible
// upgrade is never asked for the newest.
func TestTheNextReleaseIsOffered(t *testing.T) {
	step := func(version, previous string, safe bool) release.PathStep {
		return release.PathStep{Version: version, Verified: release.VerifiedTarget{SchemaVersion: 7, CompatibleFrom: 7, RollbackSafe: safe,
			Previous: &release.Previous{Version: previous, SchemaVersion: 7}}}
	}
	behind := func(d Deployment) Input {
		in := ready()
		in.Host.Deployment = d
		in.Target = target(now.Add(-time.Hour), "0.51.1")
		in.Path = &release.ReleasePath{From: "0.51.0", Steps: []release.PathStep{step("0.51.1", "0.51.0", true), step("0.52.0", "0.51.1", true)}}
		return in
	}
	managed := func() Input {
		in := behind(Image)
		in.Host.Launcher = &Launcher{Mode: "managed", Version: "0.51.0", SandboxOK: true, SandboxABI: 3, RuntimeOK: true, RecordOK: true, Current: "0.51.0"}
		return in
	}
	for name, in := range map[string]Input{"a host": behind(Systemd), "a managed container": managed()} {
		r := Judge(in)
		if !r.All() || r.Next().Version != "0.51.1" || r.Target.Version != "0.52.0" || *r.RollbackSafe {
			t.Errorf("%s: not offered: %+v", name, r)
		}
		if l := line(t, r, LineRollbackSafe); !strings.HasPrefix(l.Title, "0.51.1 is") || !strings.HasPrefix(l.Detail, "0.51.1 is the first of the 2 releases up to 0.52.0. ") {
			t.Errorf("%s: %+v", name, l)
		}
	}
	// The next one was undone on this host: not offered, and not skipped.
	in := behind(Systemd)
	in.Host.Upgrade = &upgradejournal.Journal{From: "0.51.0", To: "0.51.1", State: upgradejournal.Undone, Step: upgradejournal.Started}
	if r := Judge(in); r.All() || line(t, r, LineInTheWay).Status != Fail || r.Next().Version != "0.51.1" {
		t.Errorf("undone on the host: %+v", r)
	}
	// The next one is irreversible itself.
	refused := func(in Input) string {
		t.Helper()
		r := Judge(in)
		l := line(t, r, LineRollbackSafe)
		if l.Status != Fail || r.All() {
			t.Fatalf("offered: %+v", l)
		}
		return l.Detail + " " + l.Remedy
	}
	in = behind(Systemd)
	in.Path.Steps[0].Verified.RollbackSafe = false
	if got := refused(in); !strings.Contains(got, "upgrade from the host") || strings.Contains(got, "ACCEPT") {
		t.Errorf("irreversible on a host: %q", got)
	}
	in = managed()
	in.Path.Steps[0].Verified.RollbackSafe = false
	if got := refused(in); !strings.Contains(got, "Set VARLATCH_RELEASES_ACCEPT=0.51.1 ") || strings.Contains(got, "ACCEPT=0.52.0") {
		t.Errorf("irreversible in a container: %q", got)
	}
	in.Host.Launcher.AcceptVersion, in.Host.Launcher.AcceptValid = "0.51.1", true
	if r := Judge(in); !r.All() || r.Path[0].RollbackSafe {
		t.Errorf("accepted: %+v", r)
	}
	in = managed()
	in.Host.WindowOpen, in.Path.Steps[0].Verified.EndsRollbackWindow = true, true
	if got := refused(in); !strings.Contains(got, "VARLATCH_RELEASES_ACCEPT=0.51.1") {
		t.Errorf("the next one ends the window: %q", got)
	}
	// What only the newest one needs is not asked for yet.
	in = managed()
	newer := "0.52.0"
	in.Host.WindowOpen, in.Target.Verified.EndsRollbackWindow, in.Target.Verified.MinimumLauncher = true, true, &newer
	if r := Judge(in); !r.All() {
		t.Errorf("asked for now: %+v", r.Lines)
	}
	inTheWay := func(version string) Status {
		for _, l := range JudgeTarget(in, version) {
			if l.ID == LineInTheWay {
				return l.Status
			}
		}
		return ""
	}
	if next, newest := inTheWay("0.51.1"), inTheWay("0.52.0"); next != Pass || newest != Fail {
		t.Errorf("a request for the next one: %s, for the newest: %s", next, newest)
	}
	in.Path.Steps[0].Verified.MinimumLauncher = &newer
	if l := line(t, Judge(in), LineLauncher); !strings.Contains(l.Detail, "release 0.51.1 requires launcher 0.52.0") {
		t.Errorf("the next one's launcher: %+v", l)
	}
	// One step on, the check has not run again: still on the recorded way.
	in = managed()
	in.Path = &release.ReleasePath{From: "0.50.0", Steps: append([]release.PathStep{step("0.51.0", "0.50.0", true)}, in.Path.Steps...)}
	if r := Judge(in); !r.All() || r.Next().Version != "0.51.1" || len(r.Path) != 2 {
		t.Errorf("a step along the way: %+v", r)
	}
	// The next one was undone in this container: not offered, and clearing it
	// comes before skipping it.
	in = managed()
	in.Host.Launcher.Undone = []string{"0.51.1"}
	r := Judge(in)
	l := line(t, r, LineInTheWay)
	clearAt, skipAt := strings.Index(l.Remedy, "launcher clear-undone 0.51.1"), strings.Index(l.Remedy, "VARLATCH_RELEASES_ACCEPT=0.52.0")
	if r.All() || r.Next().Version != "0.51.1" || len(r.Path) != 2 || l.Status != Fail || clearAt < 0 || skipAt < clearAt {
		t.Errorf("undone in the container: %+v", r)
	}
	if l := line(t, r, LineRollbackSafe); l.Status != Pass || strings.Contains(l.Remedy, "ACCEPT") {
		t.Errorf("undone in the container: %+v", l)
	}
	if strings.Contains(l.Remedy, "clear-accept") {
		t.Errorf("no acceptance was used: %q", l.Remedy)
	}
	in.Host.Launcher.AcceptVersion, in.Host.Launcher.AcceptValid, in.Host.Launcher.AcceptUsed = "0.52.0", true, true
	if l := line(t, Judge(in), LineInTheWay); !strings.Contains(l.Remedy, "launcher clear-accept 0.52.0") {
		t.Errorf("the acceptance is spent: %q", l.Remedy)
	}
	in.Host.Launcher.AcceptUsed = false
	if r := Judge(in); !r.All() || r.Next().Version != "0.52.0" {
		t.Errorf("skipping the undone one, accepted: %+v", r)
	}
	// Without a way to the next one, the newest is judged as itself.
	in = behind(Systemd)
	in.Path.From = "0.50.0" // another line of releases
	if got := refused(in); !strings.Contains(got, "one release at a time") {
		t.Errorf("another line of releases: %q", got)
	}
	in = managed()
	in.Host.Launcher.AcceptVersion, in.Host.Launcher.AcceptValid = "0.52.0", true
	if r := Judge(in); !r.All() || r.Next().Version != "0.52.0" {
		t.Errorf("an accepted jump: %+v", r)
	}
}

// One approval covers the releases on the way up to the first that needs
// more than it: at least two, ten at most.
func TestTheReleasesOneApprovalCovers(t *testing.T) {
	behind := func(n int) Input {
		in := ready()
		in.Host.Deployment = Image
		in.Host.Launcher = &Launcher{Mode: "managed", Version: "0.51.0", SandboxOK: true, SandboxABI: 3, RuntimeOK: true, RecordOK: true, Current: "0.51.0"}
		in.Path = &release.ReleasePath{From: "0.51.0"}
		before := "0.51.0"
		for i := range n {
			v := fmt.Sprintf("0.%d.0", 52+i)
			in.Path.Steps = append(in.Path.Steps, release.PathStep{Version: v, SumsSHA256: strings.Repeat("ab", 32),
				Verified: release.VerifiedTarget{SchemaVersion: 7, CompatibleFrom: 7, RollbackSafe: true, Previous: &release.Previous{Version: before, SchemaVersion: 7}}})
			before = v
		}
		last := in.Path.Steps[n-1]
		in.Check.LastSuccess.Latest.Version = last.Version
		in.Target = &release.Target{Version: last.Version, CheckedAt: in.Target.CheckedAt, Verified: &last.Verified}
		return in
	}
	newer, floor := "0.60.0", "0.53.0"
	for name, c := range map[string]struct {
		steps  int
		change func(in *Input)
		want   int
	}{
		"one behind":                       {1, func(*Input) {}, 0},
		"three behind":                     {3, func(*Input) {}, 3},
		"twelve behind":                    {12, func(*Input) {}, 10},
		"the first is not rollback-safe":   {4, func(in *Input) { in.Path.Steps[0].Verified.RollbackSafe = false }, 0},
		"the second is not rollback-safe":  {4, func(in *Input) { in.Path.Steps[1].Verified.RollbackSafe = false }, 0},
		"the third is not rollback-safe":   {4, func(in *Input) { in.Path.Steps[2].Verified.RollbackSafe = false }, 2},
		"the third raises the floor":       {4, func(in *Input) { in.Path.Steps[2].Verified.SecurityFloor = &newer }, 2},
		"the third keeps the floor":        {4, func(in *Input) { in.Path.Steps[2].Verified.SecurityFloor = &floor }, 4},
		"the third needs a newer launcher": {4, func(in *Input) { in.Path.Steps[2].Verified.MinimumLauncher = &newer }, 2},
		"the third ends an open window":    {4, func(in *Input) { in.Host.WindowOpen, in.Path.Steps[2].Verified.EndsRollbackWindow = true, true }, 2},
		"the third was undone here":        {4, func(in *Input) { in.Host.Launcher.Undone = []string{"0.54.0"} }, 2},
		"no digest of the third":           {4, func(in *Input) { in.Path.Steps[2].SumsSHA256 = "" }, 2},
		"a pinned container":               {4, func(in *Input) { in.Host.Launcher.Mode = "pinned" }, 0},
	} {
		in := behind(c.steps)
		c.change(&in)
		r := Judge(in)
		if len(r.Together) != c.want || c.want > 0 && r.Together[0].Version != "0.52.0" {
			t.Errorf("%s: %d together, not %d", name, len(r.Together), c.want)
		}
	}

	// On a systemd host, what the helper would refuse, and what needs a read
	// credential for each upgrade.
	for name, c := range map[string]struct {
		change func(in *Input)
		want   int
	}{
		"a host":                           {func(*Input) {}, 4},
		"the third is not rollback-safe":   {func(in *Input) { in.Path.Steps[2].Verified.RollbackSafe = false }, 2},
		"the third needs a newer launcher": {func(in *Input) { in.Path.Steps[2].Verified.MinimumLauncher = &newer }, 4},
		"the third ends an open window":    {func(in *Input) { in.Host.WindowOpen, in.Path.Steps[2].Verified.EndsRollbackWindow = true, true }, 2},
		"the third ends a window, and whether one is open is not known": {func(in *Input) {
			in.Host.WindowErr, in.Path.Steps[2].Verified.EndsRollbackWindow = errors.New("x"), true
		}, 2},
		"no digest of the third": {func(in *Input) { in.Path.Steps[2].SumsSHA256 = "" }, 2},
		"the host undid the third": {func(in *Input) {
			in.Host.Upgrade = &upgradejournal.Journal{From: "0.53.0", To: "0.54.0", State: upgradejournal.Undone, Step: upgradejournal.Started}
		}, 2},
		"the journal cannot be read":            {func(in *Input) { in.Host.UpgradeErr = errors.New("x") }, 0},
		"no helper":                             {func(in *Input) { in.Host.Helper = Helper{} }, 0},
		"a read credential for each":            {func(in *Input) { in.Host.Backups.HostedOnly = true }, 0},
		"a read credential, or not: not known":  {func(in *Input) { in.Host.Backups.HostedOnlyErr = errors.New("x") }, 0},
		"a container that is not a managed one": {func(in *Input) { in.Host.Deployment = Image }, 0},
	} {
		in := behind(4)
		in.Host.Deployment, in.Host.Launcher = Systemd, nil
		c.change(&in)
		if r := Judge(in); len(r.Together) != c.want {
			t.Errorf("%s: %d together, not %d", name, len(r.Together), c.want)
		}
	}
}
