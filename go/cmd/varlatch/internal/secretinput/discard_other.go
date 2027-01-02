// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package secretinput

// discardInput is a no-op where the prompt has no terminal input queue to flush.
func discardInput(int) {}
