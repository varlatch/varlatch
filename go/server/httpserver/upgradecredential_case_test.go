// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"net/http"
	"strings"
	"testing"
)

// encoding/json matches member names case-insensitively, the hand decoder
// exactly: a body whose readCredential, or whose value in it, is spelled in
// another case is refused 400 before anything reads it, so its value never
// reaches the generated decoder as a Go string.
func TestACaseVariantOfTheCredentialIsRefused(t *testing.T) {
	tok := "vlbt_" + strings.Repeat("K", 43)
	cred := func(member string) string { return `{"kind":"token","` + member + `":"` + tok + `"}` }
	req := `"version":"0.52.0","requestId":"upr_` + strings.Repeat("k", 26) + `"`
	variants := map[string]string{
		"ReadCredential":            `{` + req + `,"ReadCredential":` + cred("value") + `}`,
		"readcredential":            `{` + req + `,"readcredential":` + cred("value") + `}`,
		"both spellings":            `{` + req + `,"readCredential":` + cred("value") + `,"READCREDENTIAL":` + cred("value") + `}`,
		"Value":                     `{` + req + `,"readCredential":` + cred("Value") + `}`,
		"value and VALUE":           `{` + req + `,"readCredential":{"kind":"token","value":"x","VALUE":"` + tok + `"}}`,
		"a variant with no value":   `{` + req + `,"readCredential":{"kind":"token","vAlUe":12}}`,
		"variant spelled by escape": `{` + req + `,"readCredential":{"kind":"token","Val\u0075e":"` + tok + `"}}`,
	}
	for name, body := range variants {
		stripped, value, refused := takeCredentialValue([]byte(body))
		if !refused || value != nil || string(stripped) != body {
			t.Errorf("%s: refused %t, value %q", name, refused, value)
		}
	}
	// Exact spellings and other members are as before.
	for _, body := range []string{`{` + req + `,"readCredential":` + cred("value") + `}`, `{` + req + `,"readCredentials":{"Value":"x"}}`, `{` + req + `}`} {
		if _, _, refused := takeCredentialValue([]byte(body)); refused {
			t.Errorf("refused %s", body)
		}
	}

	hosted := &countingHosted{}
	s, headers, held := upgradeServer(t, hosted)
	for name, body := range variants {
		w := do(s, "POST", upgradeRequestPath, body, headers)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "VALIDATION_FAILED") || strings.Contains(w.Body.String(), tok) {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if got := held(); len(got) != 0 || hosted.calls != 0 {
		t.Fatalf("read past the refusal: held %d, paste checks %d", len(got), hosted.calls)
	}
	// The exact spelling still reaches the request service.
	if w := do(s, "POST", upgradeRequestPath, `{`+req+`,"readCredential":`+cred("value")+`}`, headers); !strings.Contains(w.Body.String(), "not before the step-up") {
		t.Fatalf("exact: %d %s", w.Code, w.Body.String())
	}
}
