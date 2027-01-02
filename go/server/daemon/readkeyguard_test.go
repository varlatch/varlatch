// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// guardReport matches TestAdminChild's report (VL_TEST_GUARD_REPORT).
var guardReport = regexp.MustCompile(`(at-read|at-prompt) dumpable (\d+) core (\d+) (\d+) euid (\d+)`)

// guardedAt checks that the child's output says where (at-read, at-prompt)
// the process was not dumpable and had no core limit.
func guardedAt(t *testing.T, what, out, where string, euid int) {
	t.Helper()
	for _, m := range guardReport.FindAllStringSubmatch(out, -1) {
		if m[1] != where {
			continue
		}
		if m[2] != "0" || m[3] != "0" || m[4] != "0" {
			t.Errorf("%s: %s with dumpable %s, core limit %s/%s (euid %s)", what, where, m[2], m[3], m[4], m[5])
		}
		// The key is read, or asked for, only as the user the command goes
		// on as: never as root over another user's data directory.
		if m[5] != strconv.Itoa(euid) {
			t.Errorf("%s: %s as euid %s, want %d", what, where, m[5], euid)
		}
		return
	}
	t.Errorf("%s: never reached %s: %s", what, where, out)
}

// adminChild runs `varlatchd admin args...` in a process of its own
// (TestAdminChild) with the guard report on.
func adminChild(t *testing.T, env []string, args ...string) string {
	t.Helper()
	raw, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdminChild$")
	cmd.Env = append(append(os.Environ(), "VL_TEST_ADMIN_CHILD="+string(raw), "VL_TEST_GUARD_REPORT=1"), env...)
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return string(out)
}

// destinationLines writes a destinations file under dir and returns the
// configuration lines naming it.
func destinationLines(t *testing.T, dir string) string {
	t.Helper()
	dest := filepath.Join(dir, "destinations.json")
	if err := os.WriteFile(dest, []byte(`{"offsite":{"endpoint":"http://127.0.0.1:9","region":"us-east-1","bucket":"b","writeCredentialsFile":"write.json"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "write.json"), []byte(`{"accessKeyId":"w","secretAccessKey":"w"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return "backup_destinations_file = " + dest + "\nbackup_destination = offsite\n"
}

// readKeyFile writes a read credentials file (mode 0600) under dir.
func readKeyFile(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "read.json")
	if err := os.WriteFile(p, []byte(`{"accessKeyId":"r","secretAccessKey":"`+strings.Repeat("s", 8)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// readKeyPaths runs each admin path that may hold a read key (the file,
// for verify-remote and for run --verify-remote; the terminal, for --ask)
// and checks that the process was kept out of core dumps, as euid, where
// it read or asked for the key.
func readKeyPaths(t *testing.T, conf, keyFile string, env []string, euid int) {
	t.Helper()
	guardedAt(t, "verify-remote --read-credentials-file",
		adminChild(t, env, "backup", "verify-remote", "--read-credentials-file", keyFile, "--config", conf), "at-read", euid)
	guardedAt(t, "run --verify-remote --read-credentials-file",
		adminChild(t, env, "backup", "run", "--json", "--verify-remote", "--read-credentials-file", keyFile, "--config", conf), "at-read", euid)
	guardedAt(t, "verify-remote --ask",
		adminChild(t, env, "backup", "verify-remote", "--ask", "--config", conf), "at-prompt", euid)
}

// Every admin path that holds a read key keeps itself out of core dumps
// before it reads the key's file or asks for it on the terminal, run as
// the data directory's own user (as `docker exec ... varlatchd admin` runs
// it). As root: TestAdminAsRootReadsTheReadKeyAsTheOwner.
func TestReadKeyPathsAreNotDumpable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("varlatchd runs on Linux")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root: TestAdminAsRootReadsTheReadKeyAsTheOwner")
	}
	in := newInstall(t, "")
	in.write(t, destinationLines(t, in.dir))
	readKeyPaths(t, in.conf, readKeyFile(t, in.dir), nil, os.Geteuid())
}
