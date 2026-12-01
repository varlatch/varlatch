// SPDX-License-Identifier: Apache-2.0

//go:build linux && !crashpoint && !rehearsal

package migrate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// countingTarget is reverseTargetFake counting Go's barriers.
type countingTarget struct {
	*reverseTargetFake
	barriers int
}

func (c *countingTarget) Barrier(ctx context.Context, id string, d time.Duration) (BarrierRecord, error) {
	c.barriers++
	return c.reverseTargetFake.Barrier(ctx, id, d)
}

// A migration straight from the TypeScript release into a varlatchd whose
// data does not go back (schema 11, the viewer role: its admin migrate
// state says reversible false) has no rollback window: the end is recorded
// in both journals as the migration opens, and --rollback refuses before
// Go's barrier or anything else, with the journal as it was.
func TestAMigrationIntoAnIrreversibleTargetHasNoRollbackWindow(t *testing.T) {
	w := newWorld(t)
	w.tgt.notReversible = true
	j, err := w.eng.Run(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if j.Phase != Open || j.WindowEnded == nil || j.WindowEnded.Release != "0.50.0" {
		t.Fatalf("the journal: phase %s, window ended %+v", j.Phase, j.WindowEnded)
	}
	disk, err := readJournal(w.src.dir)
	if err != nil || disk.WindowEnded == nil {
		t.Fatalf("the source's journal: %+v %v", disk, err)
	}
	if w.tgt.journal == nil || w.tgt.journal.Phase != Open || w.tgt.journal.WindowEnded == nil {
		t.Fatalf("Go's journal: %+v", w.tgt.journal)
	}
	if !strings.Contains(strings.Join(w.said, "\n"), "this migration has no rollback window") {
		t.Fatalf("not said: %q", w.said)
	}
	if open, err := RollbackWindowOpen(w.src.dir, w.eng.now()); err != nil || open {
		t.Fatalf("the window is reported open: %v %v", open, err)
	}

	w.tgt.running = true
	src := &reverseFake{fakeSource: w.src}
	tgt := &countingTarget{reverseTargetFake: &reverseTargetFake{fakeTarget: w.tgt}}
	w.eng.Source, w.eng.Target = src, tgt
	_, err = w.eng.Rollback(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rollback window ended when varlatchd 0.50.0 was installed") || !strings.Contains(err.Error(), "nothing was done") {
		t.Fatalf("--rollback: %v", err)
	}
	if tgt.barriers != 0 || len(src.did) != 0 {
		t.Fatalf("--rollback went on: %d barriers, the source did %v", tgt.barriers, src.did)
	}
	after, err := readJournal(w.src.dir)
	if err != nil || after.Phase != Open || after.Rollback != nil {
		t.Fatalf("the journal after --rollback: %+v %v", after, err)
	}
}

// A target that says its data goes back (or an older varlatchd, which says
// nothing) keeps the window open, as before.
func TestAMigrationIntoAReversibleTargetKeepsItsWindow(t *testing.T) {
	w := newWorld(t)
	j, err := w.eng.Run(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if j.WindowEnded != nil || w.tgt.journal.WindowEnded != nil {
		t.Fatalf("the window ended: %+v %+v", j.WindowEnded, w.tgt.journal.WindowEnded)
	}
	if open, err := RollbackWindowOpen(w.src.dir, w.eng.now()); err != nil || !open {
		t.Fatalf("the window is not open: %v %v", open, err)
	}
}
