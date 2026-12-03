// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"os"
	"strconv"
	"strings"
)

// parentOf is pid's parent, from /proc/<pid>/stat (after the command's
// name, which may hold spaces and parentheses: state, then ppid).
func parentOf(pid int) (int, bool) {
	if pid == os.Getpid() {
		return os.Getppid(), true
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, false
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	return ppid, err == nil
}
