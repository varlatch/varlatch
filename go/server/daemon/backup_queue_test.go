// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"sync/atomic"
	"testing"

	"github.com/varlatch/varlatch/go/server/config"
)

// A managed container upgrade's backups, while serving and stopped, leave the
// additional hosted delivery for later: a host's offline run may be its last.
func TestOnlyAManagedUpgradeQueuesHostedDelivery(t *testing.T) {
	for _, c := range []struct {
		name     string
		releases string
		serving  bool
		verify   bool
		want     bool
	}{
		{"a managed upgrade's snapshot", config.ReleasesManaged, false, true, true},
		{"a host's last backup", config.ReleasesPinned, false, true, false},
		{"a managed upgrade's early backup", config.ReleasesManaged, true, true, true},
		{"a plain run of a managed server", config.ReleasesManaged, true, false, false},
		{"a host that is serving", config.ReleasesPinned, true, true, false},
		{"a plain run", config.ReleasesManaged, false, false, false},
	} {
		env := &hostEnv{cfg: &config.Config{Releases: c.releases}}
		if c.serving {
			env.serving = new(atomic.Bool)
		}
		if got := queueAdditional(env, backupRunOpts{verifyRemote: c.verify}); got != c.want {
			t.Errorf("%s: %t, want %t", c.name, got, c.want)
		}
	}
}
