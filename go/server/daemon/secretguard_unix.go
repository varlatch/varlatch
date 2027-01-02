// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package daemon

import "golang.org/x/sys/unix"

// guardSecrets keeps a secret this process is about to hold out of core
// dumps: no core file at all (RLIMIT_CORE 0), and on Linux not dumpable
// (PR_SET_DUMPABLE 0, which also keeps ptrace and /proc/<pid>/mem from
// other processes of the same user). A change of user ids makes Linux
// dumpable again (suid_dumpable), so it is made after one too.
func guardSecrets() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return err
	}
	return disableDumps()
}

// coreLimit is RLIMIT_CORE's soft and hard limits (tests).
func coreLimit() (uint64, uint64, error) {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &r); err != nil {
		return 0, 0, err
	}
	return uint64(r.Cur), uint64(r.Max), nil
}
