// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/server/config"
)

// TestKekRotateArgsRefusesMissingValues: `kek rotate begin` with --out or
// --custody-method last (or given an empty value, or followed by another
// flag, which is never taken as the value) is a usage error, both
// at dispatch (kekRotateArgs) and when runKekRotateBegin is called directly;
// it used to index past the end of its arguments and panic.
func TestKekRotateArgsRefusesMissingValues(t *testing.T) {
	refused := []struct {
		args []string
		want string
	}{
		{[]string{"begin", "--out"}, "--out needs a value"},
		{[]string{"begin", "--confirm-escrow", "--out"}, "--out needs a value"},
		{[]string{"begin", "--out", ""}, "--out needs a value"},
		{[]string{"begin", "--custody-method"}, "--custody-method needs a value"},
		{[]string{"begin", "--out", "/root/escrow", "--custody-method"}, "--custody-method needs a value"},
		{[]string{"begin", "--custody-method", ""}, "--custody-method needs a value"},
		{[]string{"begin", "--out", "--json"}, "--out needs a value"},
		{[]string{"begin", "--out", "--custody-method", "copy"}, "--out needs a value"},
		{[]string{"begin", "--custody-method", "--confirm-escrow"}, "--custody-method needs a value"},
		{[]string{"begin", "--confirm-escrow", "--custody-method", "--json"}, "--custody-method needs a value"},
		{[]string{"begin", "--bogus"}, "unknown argument --bogus"},
		{[]string{"run", "--out"}, "unknown argument --out"},
		{[]string{"status", "--json", "--x"}, "unknown argument --x"},
		{[]string{"abort", "--confirm-escrow"}, "unknown argument --confirm-escrow"},
		{[]string{"finish", "--out"}, "unknown argument --out"},
		{[]string{"_db"}, kekRotateUsage},
		{nil, kekRotateUsage},
	}
	for _, c := range refused {
		if msg := kekRotateArgs(c.args); !strings.Contains(msg, c.want) {
			t.Errorf("kekRotateArgs(%q) = %q, want it to contain %q", c.args, msg, c.want)
		}
	}
	for _, args := range [][]string{
		{"begin"},
		{"begin", "--out", "/root/escrow", "--custody-method", "copy", "--json"},
		{"begin", "--confirm-escrow", "--json"},
		{"run", "--json"},
		{"status"},
		{"abort", "--json"},
		{"finish", "--confirm-no-offhost-backup", "--json"},
		{"_db", "loaded"},
	} {
		if msg := kekRotateArgs(args); msg != "" {
			t.Errorf("kekRotateArgs(%q) refused: %s", args, msg)
		}
	}

	a, msg := kekRotateBeginArgs([]string{"--custody-method", "split", "--out", "/root/escrow", "--confirm-escrow", "--json"})
	if msg != "" || a != (kekBeginArgs{out: "/root/escrow", method: "split", confirmEscrow: true, asJSON: true}) {
		t.Errorf("kekRotateBeginArgs = %+v, %q", a, msg)
	}

	// Called directly, before any state is read: a usage refusal, no panic.
	for _, args := range [][]string{{"--out"}, {"--json", "--custody-method"}, {"--out", "--json"}, {"--custody-method", "--confirm-escrow"}} {
		var out, errBuf bytes.Buffer
		code := runKekRotateBegin(&config.Config{}, "", args, nil, &out, &errBuf)
		if code != 64 || !strings.Contains(errBuf.String(), "needs a value") || out.Len() != 0 {
			t.Errorf("runKekRotateBegin(%q) = %d, stdout %q, stderr %q; want 64 and a usage error", args, code, out.String(), errBuf.String())
		}
	}
}
