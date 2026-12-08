// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import "github.com/varlatch/varlatch/go/lib/launcherchan"

func checkRuntimeVolume(string, string) launcherchan.RuntimeStatus {
	return launcherchan.RuntimeStatus{Reason: errLinuxOnly.Error()}
}

func runtimeFreeBytes(string) *uint64 { return nil }
