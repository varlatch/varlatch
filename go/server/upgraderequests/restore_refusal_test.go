// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

func TestRollbackRefusalMessagePointsToLauncherRestore(t *testing.T) {
	sha := strings.Repeat("a", 64)
	msg := rollbackRefusalMessage("fast-path rollback from 0.61.0 to 0.60.0 refused: the previous upgrade was irreversible", &launcherchan.PreviousSnapshotSummary{
		OperationID: "op-irr-1",
		ArchiveID:   "arc_pre_1",
		SHA256:      sha,
		Path:        "snapshots/op-irr-1/snapshot.vltbak",
		Class:       "irreversible",
	})
	for _, want := range []string{
		"arc_pre_1",
		sha,
		"snapshots/op-irr-1/snapshot.vltbak",
		"launcher restore op-irr-1",
		"varlatchd admin restore resume",
		containerRestoreDocURL,
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("rollbackRefusalMessage(%q) missing %q", msg, want)
		}
	}
	if strings.Contains(msg, "admin backup restore --in /var/lib/varlatch-runtime/") {
		t.Fatalf("rollbackRefusalMessage still contains broken runtime-mounted admin backup restore: %q", msg)
	}
	localOnly := rollbackRefusalMessage("the previous upgrade was irreversible", &launcherchan.PreviousSnapshotSummary{
		ArchiveID: "arc_pre_1",
		Offsite:   launcherchan.OffsiteWaived,
	})
	if !strings.Contains(localOnly, "saved this copy on the server only") || strings.Contains(localOnly, "copy delivered") {
		t.Fatalf("unexpected local-only restore instructions: %q", localOnly)
	}

	noSnap := rollbackRefusalMessage("no previous release", nil)
	if !strings.Contains(noSnap, "without /var/lib/varlatch-runtime") || !strings.Contains(noSnap, "admin backup restore --in") {
		t.Fatalf("unexpected no-snapshot fallback message: %q", noSnap)
	}
	if strings.Contains(noSnap, "-v varlatch-runtime:/var/lib/varlatch-runtime") {
		t.Fatalf("no-snapshot fallback must not mount varlatch-runtime: %q", noSnap)
	}
}

func TestMapLauncherPhaseRestore(t *testing.T) {
	st, reason := mapLauncherPhase("restoring")
	if st != "failed" || reason != "restore" {
		t.Fatalf("mapLauncherPhase(restoring) = (%q, %q), want (failed, restore)", st, reason)
	}
	st, reason = mapLauncherPhase("restored")
	if st != "checking" || reason != "" {
		t.Fatalf("mapLauncherPhase(restored) = (%q, %q), want (checking, \"\")", st, reason)
	}
}

// A launcher before 0.62.0 reads requests strictly and refuses one without an
// off-site copy: the refusal reads as "update the image".
func TestOldLauncherRefusingTheWaiverAsksForANewerImage(t *testing.T) {
	reason := `claim refused: container upgrade request: json: unknown field "withoutOffsiteBackup"`
	if got := classifyLauncherRefusal(reason); got != "minimum-launcher" {
		t.Fatalf("classifyLauncherRefusal = %q, want minimum-launcher", got)
	}
}
