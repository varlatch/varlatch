// SPDX-License-Identifier: AGPL-3.0-or-later

package upgradecheck

import (
	"errors"
	"strings"
	"testing"
)

func TestJudgeFailsInTheWayWhenKeyRotationOpen(t *testing.T) {
	in := ready()
	in.Host.KeyRotationOpen = true
	in.Host.KeyRotationSummary = "switched to version 2, run rotate finish"
	rep := Judge(in)
	l := line(t, rep, LineInTheWay)
	if l.Status != Fail || !strings.Contains(l.Detail, "Root KEK rotation") || !strings.Contains(l.Remedy, "rotate status") {
		t.Fatalf("unexpected in-the-way line: %+v", l)
	}
	if rep.All() {
		t.Fatal("Report.All() should be false when rotation is open")
	}
}

func TestJudgeUnknownInTheWayWhenKeyRotationUnreadable(t *testing.T) {
	in := ready()
	in.Host.KeyRotationErr = errors.New("sqlite busy")
	rep := Judge(in)
	l := line(t, rep, LineInTheWay)
	if l.Status != Unknown || !strings.Contains(l.Detail, "sqlite busy") {
		t.Fatalf("unexpected in-the-way line on KeyRotationErr: %+v", l)
	}
	if rep.All() {
		t.Fatal("Report.All() should be false when rotation status is unknown")
	}
}
