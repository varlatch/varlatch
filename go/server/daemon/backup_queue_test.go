// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"sync/atomic"
	"testing"

	"github.com/varlatch/varlatch/go/server/config"
)

// Only a managed container upgrade's offline snapshot leaves the additional
// hosted delivery for later: a host's offline run may be its last.
func TestOnlyAManagedOfflineRunQueuesHostedDelivery(t *testing.T) {
	for _, c := range []struct {
		name     string
		releases string
		serving  bool
		verify   bool
		want     bool
	}{
		{"a managed upgrade's snapshot", config.ReleasesManaged, false, true, true},
		{"a host's last backup", config.ReleasesPinned, false, true, false},
		{"a managed server that is serving", config.ReleasesManaged, true, true, false},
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
