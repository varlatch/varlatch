// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestLookCommandAsLibuv: on Windows a command is found as libuv finds it
// without a shell (decision 4), and after that as a batch file, which
// libuv refuses (#637): npm is npm.cmd.
func TestLookCommandAsLibuv(t *testing.T) {
	first, dir, here := t.TempDir(), t.TempDir(), t.TempDir()
	for _, name := range []string{
		filepath.Join(first, "npm.cmd"), filepath.Join(first, "npm"), filepath.Join(dir, "npm.bat"),
		filepath.Join(first, "tool.cmd"), filepath.Join(dir, "tool.exe"),
		filepath.Join(dir, "script.bat"), filepath.Join(dir, "plain"),
		filepath.Join(here, "script.bat"), filepath.Join(here, "local.cmd"), filepath.Join(here, "prog.exe"),
		filepath.Join(dir, "report.cmd.exe"), filepath.Join(here, "both.cmd"), filepath.Join(here, "both.cmd.exe"),
	} {
		if err := os.WriteFile(name, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(here)
	path := ";.;" + first + ";" + dir
	for name, want := range map[string]string{
		"npm":                            filepath.Join(first, "npm.cmd"),
		"tool":                           filepath.Join(dir, "tool.exe"), // a program anywhere before a batch file
		"TOOL.CMD":                       filepath.Join(first, "TOOL.CMD"),
		"script":                         filepath.Join(dir, "script.bat"), // never the one in the working directory
		"script.bat":                     filepath.Join(dir, "script.bat"),
		"prog":                           "prog.exe",
		`.\local`:                        `.\local.cmd`,
		"report.cmd":                     filepath.Join(dir, "report.cmd.exe"), // as before batch files ran
		`.\both.cmd`:                     `.\both.cmd`,
		filepath.Join(dir, "report.cmd"): filepath.Join(dir, "report.cmd.exe"),
	} {
		if got, err := lookCommand(name, path); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"local", "local.cmd", "plain", "missing"} {
		if got, err := lookCommand(name, path); !errors.Is(err, errNotFound) {
			t.Errorf("%s: %q, %v; want not found", name, got, err)
		}
	}
}

// batchHelper is the variable that makes this test binary print its
// arguments and exit 7, as the program a batch file starts.
const batchHelper = "VARLATCH_TEST_BATCH_HELPER"

func init() {
	if os.Getenv(batchHelper) == "" {
		return
	}
	out, _ := json.Marshal(append(os.Args[1:], fmt.Sprint(len(os.Getenv("LONG")))))
	fmt.Println(string(out))
	os.Exit(7)
}

// TestRunStartsABatchFile: a .cmd file as npm writes them gets every
// argument as it was given, whatever cmd.exe would make of it, its exit
// status comes back, and no argument starts a second command.
func TestRunStartsABatchFile(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "a dir (x86), co")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// npm.cmd's shape, and the shim npm (cmd-shim) writes to
	// node_modules\.bin for a program, which finds it by its own folder.
	program, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"prog.exe": program,
		"npm.cmd":  []byte("@ECHO OFF\r\nSETLOCAL\r\nSET \"PROG=%~dp0\\prog.exe\"\r\n\"%PROG%\" %*\r\n"),
		"shim.cmd": []byte("@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\"%dp0%\\prog.exe\"   %*\r\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	work := t.TempDir()
	t.Chdir(work)
	long := strings.Repeat("v", 20000)
	env := append(os.Environ(), batchHelper+"=1", "SECRET=canary", "LONG="+long, "PATH="+dir, `ComSpec=C:\nowhere\cmd.exe`)
	args := []string{
		"run", "dev", "--", "", " ", "a b", `C:\dir\`, `C:\a dir\`, `a b\\`, `\\server\a share\`,
		"&", "|", "&& echo pwned > pwned.txt", "a&echo pwned>pwned.txt", "> pwned.txt", "<", "^", "^^&", "(", ")", "a,b;c=d", "'", "`", "~", "*", "\t", "\u00e9\u4e2d\u6587", "--grep=^x$",
	}
	for _, command := range []string{"npm", "npm.cmd", "shim", filepath.Join(dir, "npm.cmd"), `\\?\` + filepath.Join(dir, "shim.cmd")} {
		var stdout, stderr bytes.Buffer
		r := &Run{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
		status, err := r.runChild(command, args, env, nil)
		if err != nil || status != 7 {
			t.Fatalf("%s: status %d, %v; stderr %q", command, status, err, stderr.String())
		}
		var got []string
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("%s: %q: %v", command, stdout.String(), err)
		}
		if !slices.Equal(got, append(slices.Clone(args), "20000")) {
			t.Errorf("%s:\n got %q\nwant %q", command, got, args)
		}
	}
	for _, arg := range []string{"%SECRET%", "100%", "!SECRET!", `{"a": 1}`, `" & echo pwned > pwned.txt & "`, "a\r\necho pwned", "a\nb"} {
		var stdout bytes.Buffer
		r := &Run{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stdout}
		_, err := r.runChild("npm", []string{"run", arg}, env, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "spawn npm EINVAL: ") || strings.Contains(err.Error(), arg) || stdout.Len() != 0 {
			t.Errorf("%q: %v, output %q; want it refused, not repeated", arg, err, stdout.String())
		}
	}
	if left, err := os.ReadDir(work); err != nil || len(left) != 0 {
		t.Errorf("an argument started a command: %v, %v", left, err)
	}
}

// TestParentLookupFollowsTheProcessOrder: two variables whose names differ
// only in case are found as process.env finds them on Windows, the first
// in the process's order, whatever a map's order is.
func TestParentLookupFollowsTheProcessOrder(t *testing.T) {
	values := map[string]string{"Path": "first", "PATH": "second"}
	for range 20 {
		if v, ok := (parentVars{names: []string{"Path", "PATH"}, values: values}).lookup("path"); !ok || v != "first" {
			t.Fatalf("%q, %v", v, ok)
		}
		if v, ok := (parentVars{names: []string{"PATH", "Path"}, values: values}).lookup("pAtH"); !ok || v != "second" {
			t.Fatalf("%q, %v", v, ok)
		}
	}
	// An exact name wins.
	if v, _ := (parentVars{names: []string{"Path", "PATH"}, values: values}).lookup("PATH"); v != "second" {
		t.Fatalf("%q", v)
	}
}
