// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/server/write"
)

// installation.upgraded (source launcher) carries offsite: "waived" for an
// upgrade the admin confirmed without an off-site copy, and nothing for one
// with an off-site copy.
func TestLauncherUpgradedRecordsTheOffsiteWaiver(t *testing.T) {
	in := newInstall(t, "backup_interval = off\n")
	start(t, in).stop(t) // the first start creates the database
	audit := func(opID, offsite string) *launcherchan.UpgradeAudit {
		return &launcherchan.UpgradeAudit{
			OperationID: opID, From: "0.60.0", To: "0.61.0",
			VarlatchSHA256: strings.Repeat("1", 64), VarlatchdSHA256: strings.Repeat("2", 64),
			SnapshotArchiveID: "arc-" + opID, SnapshotSHA256: strings.Repeat("5", 64),
			Offsite: offsite,
		}
	}
	withStore(t, in, func(ctx context.Context, w *write.Writer) {
		for _, a := range []*launcherchan.UpgradeAudit{audit("0123456789abcdef", launcherchan.OffsiteWaived), audit("fedcba9876543210", "")} {
			if ok, err := recordLauncherUpgraded(ctx, w, a, "0.61.0", "inst_test"); err != nil || !ok {
				t.Fatalf("recordLauncherUpgraded(%s) = %v, %v", a.OperationID, ok, err)
			}
		}
	})
	events := upgradedEvents(t, in)
	if len(events) != 2 {
		t.Fatalf("events: %v", events)
	}
	if events[0]["offsite"] != "waived" || events[0]["source"] != "launcher" {
		t.Fatalf("waived event: %v", events[0])
	}
	if _, has := events[1]["offsite"]; has {
		t.Fatalf("event with an off-site copy carries offsite: %v", events[1])
	}
}
