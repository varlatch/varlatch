// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !verifystages

package backups

import (
	"context"

	"github.com/varlatch/varlatch/go/lib/storage"
)

// verifyStage marks a stage of a remote check ("check", "reconcile"). It
// does nothing: only a build with the verifystages tag (stages_hooks.go,
// for tests) lets a test stop the check there.
func verifyStage(context.Context, string) {}

// reconcileStage runs last in a remote check's reconcile write job. It does
// nothing outside a verifystages build.
func reconcileStage(context.Context, *storage.Tx) error { return nil }
