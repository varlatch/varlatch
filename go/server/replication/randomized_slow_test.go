// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build slowreplica

package replication_test

import (
	"fmt"
	"testing"
)

func TestSeededRandomizedSweepSlow(t *testing.T) {
	for seed := uint64(1); seed <= 8; seed++ {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			runSeededRandomizedWorkload(t, seed, 24)
		})
	}
}
