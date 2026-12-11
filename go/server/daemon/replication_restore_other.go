// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package daemon

import (
	"context"
	"errors"
	"io"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
)

// restoreHostedCopy: varlatchd runs on Linux only (ADR-0059 Decision 1);
// elsewhere the package still builds and vets.
func restoreHostedCopy(context.Context, *config.Config, map[string]string, backup.BEK, []byte, io.Writer) (backups.RestoreResult, string, error) {
	return backups.RestoreResult{}, "", errors.New("restoring a hosted copy runs on Linux only")
}
