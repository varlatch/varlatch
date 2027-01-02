// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package main

import "os"

type dataDirHandle struct{}

func openDataDir(string) (*dataDirHandle, error)               { return nil, errLinuxOnly }
func openSubDirBeneath(string, string) (*dataDirHandle, error) { return nil, errLinuxOnly }
func (*dataDirHandle) Close() error                            { return nil }
func (*dataDirHandle) openRegular(string) (*os.File, error)    { return nil, errLinuxOnly }
func (*dataDirHandle) openSubDir(string) (*dataDirHandle, error) {
	return nil, errLinuxOnly
}
func (*dataDirHandle) readDirNames() ([]string, error) { return nil, errLinuxOnly }
func (*dataDirHandle) copyRegularBounded(string, string, int64, os.FileMode) (int64, string, error) {
	return 0, "", errLinuxOnly
}
func (*dataDirHandle) readRegular(string, int64) ([]byte, error) {
	return nil, errLinuxOnly
}
func (*dataDirHandle) readOptionalRegular(string, int64) ([]byte, bool, error) {
	return nil, false, errLinuxOnly
}
func (*dataDirHandle) hashOptionalRegular(string) (string, bool, error) {
	return "", false, errLinuxOnly
}
func (*dataDirHandle) checkDataLockFree() error                   { return errLinuxOnly }
func (*dataDirHandle) isEmpty() (bool, error)                     { return false, errLinuxOnly }
func (*dataDirHandle) writeStatusAtomic([]byte) error             { return errLinuxOnly }
func (*dataDirHandle) breakHardLinkIfShared(string, string) error { return errLinuxOnly }
func freeSpaceBytes(string) (uint64, error)                       { return 0, errLinuxOnly }
