// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// varlatchd, in a container and on a host, looks at the plan once it serves:
// one without its approval on record goes. After a restore, held, no worker looks at it, and
// the start itself removes it.
func TestStartLooksAtTheUpgradePlan(t *testing.T) {
	t.Run("host", startLooksAtThePlan)
	t.Run("container", func(t *testing.T) {
		t.Setenv("VARLATCH_IMAGE", "varlatchd")
		startLooksAtThePlan(t)
	})
}

func startLooksAtThePlan(t *testing.T) {
	in := newInstall(t, "backup_interval = off\n")
	path := filepath.Join(in.data, upgraderequest.Dir, upgraderequest.PlanFile)
	put := func() {
		t.Helper()
		sums := strings.Repeat("ab", 32)
		p, err := upgraderequest.NewPlan("upl_"+strings.Repeat("a", 26), "0.51.0", []release.PathStep{{Version: "0.52.0", SumsSHA256: sums}, {Version: "0.53.0", SumsSHA256: sums}},
			"idn_"+strings.Repeat("a", 26), false, time.Now())
		if err == nil {
			err = upgraderequest.WritePlan(in.data, p)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	gone := func() bool { _, err := os.Lstat(path); return os.IsNotExist(err) }

	put()
	r := start(t, in)
	for deadline := time.Now().Add(30 * time.Second); !gone(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the plan is still there: %s", r.stderr.String())
		}
	}
	r.stop(t)

	put()
	if err := backup.WriteHold(in.data, backup.Hold{ArchiveID: "a", RestoredAt: "t"}); err != nil {
		t.Fatal(err)
	}
	r = start(t, in)
	if !gone() {
		t.Errorf("held, the plan is still there: %s", r.stderr.String())
	}
	r.stop(t)
}
