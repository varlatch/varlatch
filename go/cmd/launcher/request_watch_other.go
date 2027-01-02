// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import (
	"log/slog"
	"time"
)

const defaultRequestRescanInterval = 30 * time.Second

func startRequestWatcher(string, time.Duration, *slog.Logger) (<-chan struct{}, func(), error) {
	return nil, func() {}, errLinuxOnly
}
