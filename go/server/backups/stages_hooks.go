// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build verifystages

package backups

import (
	"context"

	"github.com/varlatch/varlatch/go/lib/storage"
)

// A test build's stage hooks (go test -tags verifystages): never in a
// release, whose stages.go does nothing.
var (
	stageHook     func(ctx context.Context, stage string)
	reconcileHook func(ctx context.Context, tx *storage.Tx) error
)

// SetVerifyStageHook sets what a remote check calls at its stages
// ("check": the copy downloaded and unpacked, before what a restore reads
// of it is checked; "reconcile": before a restore's writes in the
// unpacked copy), nil for nothing.
func SetVerifyStageHook(h func(ctx context.Context, stage string)) { stageHook = h }

// SetReconcileHook sets what runs last in a remote check's reconcile write
// job, in its transaction, nil for nothing.
func SetReconcileHook(h func(ctx context.Context, tx *storage.Tx) error) { reconcileHook = h }

func verifyStage(ctx context.Context, stage string) {
	if h := stageHook; h != nil {
		h(ctx, stage)
	}
}

func reconcileStage(ctx context.Context, tx *storage.Tx) error {
	if h := reconcileHook; h != nil {
		return h(ctx, tx)
	}
	return nil
}
