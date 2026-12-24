// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"regexp"
	"strings"
	"testing"
)

// `values set --pad` and `values rotate --pad`: a value too short to mask is
// stored behind random letters, never from the command line, never shown.

var paddedCode = regexp.MustCompile(`^pad_[A-Za-z]{24}:4z:8$`)

func TestValuesPad(t *testing.T) {
	for what, c := range map[string]struct {
		stdin string
		files map[string]string
		args  []string
	}{
		"from a pipe": {"4z:8\n", nil, []string{"values", "set", "DOOR_CODE", "--pad", "--stdin"}},
		"from a file": {"", map[string]string{"code.txt": "4z:8"}, []string{"values", "set", "DOOR_CODE", "--pad", "--from-file", "code.txt"}},
		"rotate":      {"4z:8", nil, []string{"values", "rotate", "DOOR_CODE", "--pad", "--stdin"}},
	} {
		s := newValuesServer(t)
		code, stdout, stderr := runIn(t, s, c.stdin, c.files, nil, c.args...)
		if code != 0 || len(s.sent) != 1 || !paddedCode.MatchString(s.sent[0]) || !strings.Contains(stdout, "with padding") {
			t.Errorf("%s: %d %q %q, sent %q", what, code, stdout, stderr, s.sent)
			continue
		}
		if strings.Contains(stdout+stderr, "4z:8") || strings.Contains(stdout+stderr, s.sent[0]) {
			t.Errorf("%s: shown: %q %q", what, stdout, stderr)
		}
	}
}

func TestValuesPadRefusals(t *testing.T) {
	for what, c := range map[string]struct {
		stdin string
		args  []string
		code  int
		says  string
	}{
		"on the command line": {"", []string{"values", "set", "DOOR_CODE", "4z:8", "--pad"}, 64, "never from the command line"},
		"generated":           {"", []string{"values", "set", "DOOR_CODE", "--pad", "--generate", "hex:32"}, 64, "generated"},
		"a seed":              {"4z:8", []string{"values", "set", "DOOR_CODE", "--pad", "--totp", "--stdin"}, 64, "seed"},
		"8 bytes":             {"4z:84z:8", []string{"values", "set", "DOOR_CODE", "--pad", "--stdin"}, 1, "store it without --pad"},
		"empty":               {"\n", []string{"values", "set", "DOOR_CODE", "--pad", "--stdin"}, 1, "is empty"},
		"assisted prompt":     {"", []string{"--assisted", "values", "set", "DOOR_CODE", "-e", "dev", "--pad"}, 64, "varlatch values set DOOR_CODE -e dev --pad"},
	} {
		s := newValuesServer(t)
		code, stdout, stderr := runIn(t, s, c.stdin, nil, nil, c.args...)
		if code != c.code || len(s.sent) != 0 || !strings.Contains(stderr, c.says) || strings.Contains(stdout+stderr, "4z:8") {
			t.Errorf("%s: %d %q %q, sent %q", what, code, stdout, stderr, s.sent)
		}
	}
}

// TestPadEchoedByTheServer: a server that echoes what it was sent shows
// neither the padded value nor its short part.
func TestPadEchoedByTheServer(t *testing.T) {
	s := newValuesServer(t)
	s.answers["PUT "+envPath+"/values/DOOR_CODE"] = struct {
		status int
		body   string
	}{422, `{"error":{"code":"VALIDATION_FAILED","message":"bad {{value}} (4z:8)","requestId":"req_1"}}`}
	code, stdout, stderr := runIn(t, s, "4z:8", nil, nil, "values", "set", "DOOR_CODE", "--pad", "--stdin")
	if code == 0 || strings.Contains(stdout+stderr, "4z:8") || strings.Contains(stdout+stderr, "pad_") {
		t.Errorf("%d %q %q", code, stdout, stderr)
	}
}
