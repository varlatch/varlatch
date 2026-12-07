// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import "os"

type dataDirHandle struct{}

func openDataDir(string) (*dataDirHandle, error)            { return nil, errLinuxOnly }
func (*dataDirHandle) Close() error                         { return nil }
func (*dataDirHandle) openRegular(string) (*os.File, error) { return nil, errLinuxOnly }
func (*dataDirHandle) readRegular(string, int64) ([]byte, error) {
	return nil, errLinuxOnly
}
func (*dataDirHandle) isEmpty() (bool, error)         { return false, errLinuxOnly }
func (*dataDirHandle) writeStatusAtomic([]byte) error { return errLinuxOnly }
