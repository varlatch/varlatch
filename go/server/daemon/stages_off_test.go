// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !verifystages

package daemon

import "context"

// stagePhases are the remote check's phases past its download that a test
// can stop it at: none without the verifystages build tag.
var stagePhases []string

func setStageHook(func(context.Context, string)) {}
