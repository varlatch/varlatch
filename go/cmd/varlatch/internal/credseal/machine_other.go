// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package credseal

func machine() Protector { return nil }
