// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"strings"
	"testing"
)

// TestBatchCommandLine: the exact line cmd.exe is given. That a real
// cmd.exe reads it back is TestRunStartsABatchFile, on Windows.
func TestBatchCommandLine(t *testing.T) {
	const start = `"C:\Windows\System32\cmd.exe" /e:ON /v:OFF /d /s /c ""C:\Program Files\nodejs\npm.cmd"`
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, ``},
		{[]string{"run", "dev", "--port=3000"}, ` run dev "--port=3000"`},
		{[]string{"", "a b", `C:\x\`}, ` "" "a b" "C:\x\\"`},
		{[]string{"a&b", "|", "^", "(x)"}, ` "a&b" "|" "^" "(x)"`},
		{[]string{`a \\`, `\a b\c`}, ` "a \\\\" "\a b\c"`},
		{[]string{"\u4e2d", "\u0085"}, " \u4e2d \"\u0085\""},
	} {
		got, err := batchCommandLine(`C:\Windows\System32\cmd.exe`, `C:\Program Files\nodejs\npm.cmd`, c.args)
		if err != nil || got != start+c.want+`"` {
			t.Errorf("%q:\n got %s, %v\nwant %s", c.args, got, err, start+c.want+`"`)
		}
	}
	for _, arg := range []string{"%PATH%", "%", "!PATH!", `"`, `a" & calc & "b`, "a\nb", "a\rb", "a\x00b"} {
		if _, err := batchCommandLine("cmd.exe", `C:\npm.cmd`, []string{"run", arg}); !errors.Is(err, errBatchArgument) {
			t.Errorf("%q: %v, want it refused", arg, err)
		}
	}
	for _, file := range []string{`C:\100%\npm.cmd`, `C:\R&D\npm.cmd`, `C:\a^b\npm.cmd`, `C:\hi!\npm.cmd`} {
		if _, err := batchCommandLine("cmd.exe", file, nil); !errors.Is(err, errBatchPath) {
			t.Errorf("%s: %v, want it refused", file, err)
		}
	}
	empty, err := batchCommandLine("cmd.exe", `C:\npm.cmd`, []string{""})
	if err != nil {
		t.Fatal(err)
	}
	room := maxBatchLine - len(empty) + len(`""`)
	if _, err := batchCommandLine("cmd.exe", `C:\npm.cmd`, []string{strings.Repeat("a", room)}); err != nil {
		t.Errorf("the longest line: %v", err)
	}
	if _, err := batchCommandLine("cmd.exe", `C:\npm.cmd`, []string{strings.Repeat("a", room+1)}); !errors.Is(err, errBatchLength) {
		t.Errorf("a longer line: %v, want it refused", err)
	}
}
