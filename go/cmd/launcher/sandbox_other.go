// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import (
	"io"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
)

const (
	requiredLandlockABI = 3
	sandboxSubcommand   = "__sandbox-exec"
)

type sandboxPolicy struct {
	DataDir              string `json:"dataDir"`
	ConfDir              string `json:"confDir"`
	KeysDir              string `json:"keysDir"`
	OptDir               string `json:"optDir"`
	RuntimeDir           string `json:"runtimeDir"`
	Required             bool   `json:"required"`
	IncludeSystemRuntime bool   `json:"includeSystemRuntime"`
}

type sandboxConfirm struct {
	Active bool   `json:"active"`
	ABI    int    `json:"abi"`
	Error  string `json:"error,omitempty"`
}

func probeLandlock(sandboxPolicy) launcherchan.SandboxStatus {
	return launcherchan.SandboxStatus{Available: false, Reason: errLinuxOnly.Error()}
}

func runSandboxStub([]string, io.Writer) int { return exitFail }
