// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build verifystages

package daemon

import (
	"context"

	"github.com/varlatch/varlatch/go/server/backups"
)

// stagePhases are the remote check's phases past its download that a test
// can stop it at (backups.SetVerifyStageHook).
var stagePhases = []string{"check", "reconcile"}

func setStageHook(h func(context.Context, string)) { backups.SetVerifyStageHook(h) }
