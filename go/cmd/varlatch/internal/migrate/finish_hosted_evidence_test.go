// SPDX-License-Identifier: Apache-2.0

//go:build linux

package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A hosted copy retained for less than an hour more, by the service's clock,
// is no ground for discarding Go's copy: it is checked again, and archived
// anew.
func TestHostedCheckNeedsAnHourOfRetentionLeft(t *testing.T) {
	now := newClock().now()
	check := func(left time.Duration) *HostedFinalCheck {
		return &HostedFinalCheck{CheckedAt: now.Format(time.RFC3339Nano), ServiceAt: now.Add(2 * time.Hour).Format(time.RFC3339Nano),
			RetainUntil: now.Add(2*time.Hour + left).Format(time.RFC3339Nano)}
	}
	if why, ended := hostedCheckStands(check(retainMargin-time.Minute), now, true); !strings.Contains(why, "less than 1h0m0s from now") || !ended {
		t.Fatalf("59 minutes left: %q %t", why, ended)
	}
	if why, _ := hostedCheckStands(check(retainMargin+time.Minute), now, true); why != "" {
		t.Fatalf("61 minutes left: %q", why)
	}

	// Checked 5 minutes ago, retained 30 minutes more: not discarded on it.
	e, src, tgt, _ := finishWorld(t, now.Add(-5*time.Minute), 0, now.Add(30*time.Minute))
	if _, err := e.Finish(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	v, a, d := slices.Index(tgt.calls, "verify "+firstArchive), slices.IndexFunc(tgt.calls, func(c string) bool { return strings.HasPrefix(c, "final archive ") }), slices.Index(tgt.calls, "discard "+finishedID)
	if v < 0 || a < v || d < a || tgt.archives != 1 {
		t.Fatalf("calls %v / %v", src.calls, tgt.calls)
	}
}

// hostedFinishTarget is finishTarget on a layout it says: hosted-only or
// not (err: cannot be told), with a read credential or not.
type hostedFinishTarget struct {
	*finishTarget
	only bool
	err  error
	cred bool
}

func (t *hostedFinishTarget) HostedOnly() (bool, error) { return t.only, t.err }
func (t *hostedFinishTarget) ReadCredentialGiven() bool { return t.cred }

// A final archive with no hosted check recorded is no ground for discarding
// Go's copy on a hosted-only installation: without a read credential, or when
// the layout cannot be told, Go's copy is kept; with one, a new final archive
// is made and its hosted copy checked first. With an S3 destination it is as
// before.
func TestFinishWithNoHostedCheckOnAHostedOnlyInstallation(t *testing.T) {
	world := func(t *testing.T, only bool, err error, cred bool) (*Engine, finishSource, *hostedFinishTarget) {
		now := newClock().now()
		e, src, tgt, _ := finishWorld(t, now.Add(-time.Minute), 0, now.Add(30*24*time.Hour))
		j, rerr := readJournal(src.dir)
		if rerr != nil {
			t.Fatal(rerr)
		}
		j.Finish.Hosted = nil
		if werr := writeJournal(src.dir, j); werr != nil {
			t.Fatal(werr)
		}
		ht := &hostedFinishTarget{finishTarget: tgt, only: only, err: err, cred: cred}
		e.Target = ht
		return e, src, ht
	}
	kept := func(t *testing.T, src finishSource, tgt *hostedFinishTarget) {
		t.Helper()
		if discarded(tgt.finishTarget) || slices.Contains(src.calls, "remove retained") || tgt.archives != 0 {
			t.Fatalf("removed or archived: %v / %v", src.calls, tgt.calls)
		}
		j, _ := readJournal(src.dir)
		if j.Finish.DoneAt != "" || j.Finish.ArchiveID != firstArchive {
			t.Fatalf("journal %+v", j.Finish)
		}
	}
	t.Run("discarded on the archive's own check", func(t *testing.T) {
		e, src, tgt := world(t, false, nil, false)
		if _, err := e.Finish(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		if !discarded(tgt.finishTarget) || tgt.archives != 0 {
			t.Fatalf("calls %v / %v", src.calls, tgt.calls)
		}
	})
	t.Run("hosted-only, no read credential: refused, Go's copy kept", func(t *testing.T) {
		e, src, tgt := world(t, true, nil, false)
		_, err := e.Finish(context.Background(), true)
		if err == nil || !strings.Contains(err.Error(), "no check of its hosted copy recorded") || !strings.Contains(err.Error(), "--download-token-file <file>") ||
			!strings.Contains(err.Error(), "Go's copy is kept") {
			t.Fatalf("%v", err)
		}
		kept(t, src, tgt)
	})
	t.Run("cannot be told: refused, Go's copy kept", func(t *testing.T) {
		e, src, tgt := world(t, false, errors.New("open /etc/varlatch/destinations.json: permission denied"), true)
		if _, err := e.Finish(context.Background(), true); err == nil || !strings.Contains(err.Error(), "cannot be told") || !strings.Contains(err.Error(), "Go's copy is kept") {
			t.Fatalf("%v", err)
		}
		kept(t, src, tgt)
	})
	t.Run("hosted-only, a read credential: archived anew and checked, then discarded", func(t *testing.T) {
		e, src, tgt := world(t, true, nil, true)
		if _, err := e.Finish(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		a, d := slices.IndexFunc(tgt.calls, func(c string) bool { return strings.HasPrefix(c, "final archive ") }), slices.Index(tgt.calls, "discard "+finishedID)
		if a < 0 || d < a || tgt.archives != 1 {
			t.Fatalf("calls %v", tgt.calls)
		}
		j, _ := readJournal(src.dir)
		if j.Finish.ArchiveID == firstArchive || j.Finish.Hosted == nil || j.Finish.DoneAt == "" {
			t.Fatalf("journal %+v", j.Finish)
		}
	})
}

// Host reads the layout from Go's configuration, as varlatchd does.
func TestHostTellsAHostedOnlyLayout(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "varlatchd.conf")
	if err := os.WriteFile(conf, []byte("data_dir = /var/lib/varlatch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &Host{Config: conf}
	if only, err := h.HostedOnly(); only || err != nil {
		t.Fatalf("no destination: %t %v", only, err)
	}
	if h.ReadCredentialGiven() {
		t.Fatal("a read credential given")
	}
	h.ReadCredential = &ReadCredential{Kind: "token", File: "/f"}
	if !h.ReadCredentialGiven() {
		t.Fatal("no read credential given")
	}
	if _, err := (&Host{Config: filepath.Join(dir, "missing.conf")}).HostedOnly(); err == nil {
		t.Fatal("a missing configuration tells")
	}
}
