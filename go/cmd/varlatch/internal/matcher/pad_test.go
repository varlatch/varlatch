// SPDX-License-Identifier: Apache-2.0

package matcher

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestPad(t *testing.T) {
	for _, value := range []string{"4821", "a:b", ":", "é1", "x\ny"} {
		one, err := Pad(value)
		if err != nil {
			t.Fatal(err)
		}
		two, _ := Pad(value)
		if one == two {
			t.Errorf("%q: the same padding twice", value)
		}
		// The rule a command follows: everything after the first colon.
		if _, own, _ := strings.Cut(one, ":"); own != value {
			t.Errorf("%q came back as %q", value, own)
		}
		if !PaddedShort(one) {
			t.Errorf("%q: not recognised as padded", value)
		}
	}
	letters := strings.Repeat("a", 24)
	for _, value := range []string{"4821", "pad_:4821", "pad_" + letters + ":", "pad_" + letters + "4821", "pad_" + letters + ":longenough", "x pad_" + letters + ":4821"} {
		if PaddedShort(value) {
			t.Errorf("%q is recognised as padded", value)
		}
	}
}

// TestPaddedValueIsMaskedWhole: the whole value is masked; its short part
// alone is not, and the run says so in both
// modes, never showing a value.
func TestPaddedValueIsMaskedWhole(t *testing.T) {
	value := "pad_" + strings.Repeat("aB", 12) + ":4821"
	for _, mode := range []RedactionMode{ModeRedact, ModeAssisted} {
		r := NewOutputRedaction([]SecretEntry{{Item: "DOOR_CODE", Value: value}, {Item: "LONG", Value: "long-enough"}}, mode)
		notices := strings.Join(r.Notices(), "\n")
		if !strings.Contains(notices, "DOOR_CODE") || strings.Contains(notices, "LONG") || strings.Contains(notices, "4821") {
			t.Errorf("%s: notices %q", mode, notices)
		}
		in := strings.NewReader("DOOR_CODE=" + value + " alone 4821\n")
		var out bytes.Buffer
		r.Relay([]Pair{{Source: io.NopCloser(in), Dest: &out}})
		if got, want := out.String(), "DOOR_CODE=[REDACTED:DOOR_CODE] alone 4821\n"; got != want {
			t.Errorf("%s: %q, want %q", mode, got, want)
		}
	}
}
