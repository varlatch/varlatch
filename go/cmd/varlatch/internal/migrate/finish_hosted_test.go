// SPDX-License-Identifier: Apache-2.0

//go:build linux

package migrate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// `varlatch migrate --finish --delete-old-data` resumed after a reverse on a
// hosted-only installation: Go's copy is discarded on the strength of its
// final archive's hosted copy only when that copy was checked by this run, or
// at most 15 minutes ago with its retention still ahead by the service's
// clock; otherwise it is checked again (refused without a read credential),
// and a copy past its retention is archived anew.

// finishSource is a source with --finish's removals, recording them.
type finishSource struct {
	*fakeSource
}

func (s finishSource) MountedVolumes(context.Context, []VolumeRecord) (data, others []VolumeRecord, err error) {
	return nil, nil, nil
}
func (s finishSource) CheckData(context.Context, Ingress, *RebuildRecord, []VolumeRecord, Removals) error {
	return s.call("check data")
}
func (s finishSource) ServeForArchive(context.Context, GateRef) ([]string, error) { return nil, nil }
func (s finishSource) StopStarted(context.Context, []string) error                { return nil }
func (s finishSource) RemoveOld(context.Context, Ingress, []VolumeRecord, []VolumeRecord, Removals) error {
	return s.call("remove old")
}
func (s finishSource) RemoveRetained(context.Context, RebuildRecord, Removals) error {
	return s.call("remove retained")
}

// finishTarget is Go's side with its final archive: its answers are the
// service's clock (serviceAt) and each archive's retention.
type finishTarget struct {
	*fakeTarget
	clock     *fakeClock
	offset    time.Duration // the service's clock ahead of the host's
	retention time.Duration // of a new archive, from the service's now
	retained  map[string]time.Time
	noCred    bool
	archives  int
}

func (t *finishTarget) serviceNow() time.Time { return t.clock.now().Add(t.offset) }

func (t *finishTarget) FinalArchive(context.Context) (string, *HostedFinalCheck, error) {
	t.archives++
	id := "0a0a0a0a-0000-4000-8000-00000000000" + string(rune('0'+t.archives))
	if err := t.call("final archive " + id); err != nil {
		return "", nil, err
	}
	t.retained[id] = t.serviceNow().Add(t.retention)
	return id, &HostedFinalCheck{ServiceAt: t.serviceNow().UTC().Format(time.RFC3339Nano), RetainUntil: t.retained[id].UTC().Format(time.RFC3339Nano)}, nil
}

func (t *finishTarget) VerifyFinalArchive(_ context.Context, id string) (*HostedFinalCheck, error) {
	if t.noCred {
		return nil, ErrNoReadCredential
	}
	if err := t.call("verify " + id); err != nil {
		return nil, err
	}
	return &HostedFinalCheck{ServiceAt: t.serviceNow().UTC().Format(time.RFC3339Nano), RetainUntil: t.retained[id].UTC().Format(time.RFC3339Nano)}, nil
}

const finishedID = "mig_finish_hosted"
const firstArchive = "0a0a0a0a-0000-4000-8000-000000000009"

// finishWorld is a finished reverse whose --finish --delete-old-data was
// killed after its final archive was verified, its hosted copy checked at
// checkedAt (host clock), the service then offset ahead, retained until
// retainUntil (service clock).
func finishWorld(t *testing.T, checkedAt time.Time, offset time.Duration, retainUntil time.Time) (*Engine, finishSource, *finishTarget, *fakeClock) {
	t.Helper()
	clock := newClock()
	src := finishSource{&fakeSource{dir: t.TempDir(), clock: clock}}
	tgt := &finishTarget{fakeTarget: &fakeTarget{dataDir: "/var/lib/varlatch", journal: &JournalHead{ID: finishedID, Phase: RolledBack}},
		clock: clock, offset: offset, retention: 30 * 24 * time.Hour, retained: map[string]time.Time{firstArchive: retainUntil}}
	j := &Journal{Format: 1, ID: finishedID, Phase: Finished, Ingress: Public, Target: TargetInfo{DataDir: "/var/lib/varlatch"},
		Rollback: &RollbackRecord{StartedAt: "2026-11-01T00:00:00Z", Rebuild: &RebuildRecord{Override: "o", Volumes: []string{"v"}}},
		Finish: &FinishRecord{After: RolledBack, DeleteOldData: true, StartedAt: checkedAt.Format(time.RFC3339Nano), ArchiveID: firstArchive, ArchiveFormat: 3,
			VerifiedAt: checkedAt.Format(time.RFC3339Nano), Hosted: &HostedFinalCheck{CheckedAt: checkedAt.UTC().Format(time.RFC3339Nano),
				ServiceAt: checkedAt.Add(offset).UTC().Format(time.RFC3339Nano), RetainUntil: retainUntil.UTC().Format(time.RFC3339Nano)}}}
	if err := writeJournal(src.dir, j); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Source: src, Target: tgt, Options: Options{Now: clock.now, Work: t.TempDir()}}
	return e, src, tgt, clock
}

func discarded(tgt *finishTarget) bool {
	return slices.ContainsFunc(tgt.calls, func(c string) bool { return strings.HasPrefix(c, "discard ") })
}

func TestFinishResumedChecksTheHostedCopyAgain(t *testing.T) {
	t.Run("fresh, its retention ahead: discarded on it", func(t *testing.T) {
		now := newClock().now()
		e, src, tgt, _ := finishWorld(t, now.Add(-10*time.Minute), time.Hour, now.Add(30*24*time.Hour))
		tgt.noCred = true
		if _, err := e.Finish(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		if !discarded(tgt) || !slices.Contains(src.calls, "remove retained") || slices.ContainsFunc(tgt.calls, func(c string) bool { return strings.HasPrefix(c, "verify ") }) {
			t.Fatalf("calls %v / %v", src.calls, tgt.calls)
		}
	})
	t.Run("past the freshness window, without a read credential: refused, nothing removed", func(t *testing.T) {
		now := newClock().now()
		e, src, tgt, _ := finishWorld(t, now.Add(-16*time.Minute), 0, now.Add(30*24*time.Hour))
		tgt.noCred = true
		_, err := e.Finish(context.Background(), true)
		if err == nil || !strings.Contains(err.Error(), "--download-token-file <file>") || !strings.Contains(err.Error(), "more than 15m0s ago") || !strings.Contains(err.Error(), "Go's copy is kept") {
			t.Fatalf("%v", err)
		}
		if discarded(tgt) || slices.Contains(src.calls, "remove retained") {
			t.Fatalf("removed: %v / %v", src.calls, tgt.calls)
		}
		j, _ := readJournal(src.dir)
		if j.Finish.DoneAt != "" || j.Finish.ArchiveID != firstArchive {
			t.Fatalf("journal %+v", j.Finish)
		}
	})
	t.Run("past the freshness window, with one: checked again, then discarded", func(t *testing.T) {
		now := newClock().now()
		e, src, tgt, _ := finishWorld(t, now.Add(-2*time.Hour), 0, now.Add(30*24*time.Hour))
		if _, err := e.Finish(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		v, d := slices.Index(tgt.calls, "verify "+firstArchive), slices.Index(tgt.calls, "discard "+finishedID)
		if v < 0 || d < v || tgt.archives != 0 {
			t.Fatalf("calls %v", tgt.calls)
		}
		j, _ := readJournal(src.dir)
		if j.Finish.Hosted.CheckedAt != now.UTC().Format(time.RFC3339Nano) || j.Finish.DoneAt == "" {
			t.Fatalf("journal %+v", j.Finish.Hosted)
		}
	})
	t.Run("a failed check again: refused, nothing removed", func(t *testing.T) {
		now := newClock().now()
		e, src, tgt, _ := finishWorld(t, now.Add(-2*time.Hour), 0, now.Add(30*24*time.Hour))
		tgt.fail = map[string]error{"verify " + firstArchive: errors.New("the hosted copy failed its check")}
		if _, err := e.Finish(context.Background(), true); err == nil || !strings.Contains(err.Error(), "could not be checked again") {
			t.Fatalf("%v", err)
		}
		if discarded(tgt) || slices.Contains(src.calls, "remove retained") {
			t.Fatalf("removed: %v / %v", src.calls, tgt.calls)
		}
	})
	t.Run("fresh, but its retention ended by the service's clock: checked again, archived anew", func(t *testing.T) {
		now := newClock().now()
		// Checked 5 minutes ago (host clock), the service's clock an hour
		// ahead: its retention, 30 minutes after the host's now, is over.
		e, src, tgt, _ := finishWorld(t, now.Add(-5*time.Minute), time.Hour, now.Add(30*time.Minute))
		tgt.noCred = true
		if _, err := e.Finish(context.Background(), true); err == nil || !strings.Contains(err.Error(), "its retention ended at") {
			t.Fatalf("%v", err)
		}
		if discarded(tgt) || slices.Contains(src.calls, "remove retained") {
			t.Fatalf("removed: %v / %v", src.calls, tgt.calls)
		}
		e, src, tgt, _ = finishWorld(t, now.Add(-5*time.Minute), time.Hour, now.Add(30*time.Minute))
		if _, err := e.Finish(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		v, a, d := slices.Index(tgt.calls, "verify "+firstArchive), slices.IndexFunc(tgt.calls, func(c string) bool { return strings.HasPrefix(c, "final archive ") }), slices.Index(tgt.calls, "discard "+finishedID)
		if v < 0 || a < v || d < a || tgt.archives != 1 {
			t.Fatalf("calls %v", tgt.calls)
		}
		j, _ := readJournal(src.dir)
		if j.Finish.ArchiveID == firstArchive || j.Finish.Hosted == nil || j.Finish.DoneAt == "" {
			t.Fatalf("journal %+v", j.Finish)
		}
	})
	t.Run("resumed by --resume, stale: refused, nothing removed", func(t *testing.T) {
		now := newClock().now()
		e, src, tgt, _ := finishWorld(t, now.Add(-time.Hour), 0, now.Add(30*24*time.Hour))
		tgt.noCred = true
		if _, err := e.Resume(context.Background()); err == nil || !strings.Contains(err.Error(), "--read-key-file <file>") {
			t.Fatalf("%v", err)
		}
		if discarded(tgt) || slices.Contains(src.calls, "remove retained") {
			t.Fatalf("removed: %v / %v", src.calls, tgt.calls)
		}
	})
	t.Run("a host clock gone back since: checked again", func(t *testing.T) {
		now := newClock().now()
		e, _, tgt, _ := finishWorld(t, now.Add(time.Hour), 0, now.Add(30*24*time.Hour))
		if _, err := e.Finish(context.Background(), true); err != nil || !slices.Contains(tgt.calls, "verify "+firstArchive) {
			t.Fatalf("%v %v", err, tgt.calls)
		}
	})
}

// A final archive made by this run stands on its own check, however long
// the run takes after it.
func TestHostedCheckStandsForThisRun(t *testing.T) {
	now := newClock().now()
	c := &HostedFinalCheck{CheckedAt: now.Add(-time.Hour).Format(time.RFC3339Nano), ServiceAt: now.Add(-time.Hour).Format(time.RFC3339Nano), RetainUntil: now.Add(24 * time.Hour).Format(time.RFC3339Nano)}
	if why, _ := hostedCheckStands(c, now, true); why != "" {
		t.Fatal(why)
	}
	if why, _ := hostedCheckStands(c, now, false); why == "" {
		t.Fatal("an earlier run's hour-old check stands")
	}
	c.RetainUntil = now.Add(-time.Minute).Format(time.RFC3339Nano)
	if why, ended := hostedCheckStands(c, now, true); why == "" || !ended {
		t.Fatal("a check past its retention stands")
	}
	c.RetainUntil = ""
	if why, _ := hostedCheckStands(c, now, true); why == "" {
		t.Fatal("a check with no retention stands")
	}
}
