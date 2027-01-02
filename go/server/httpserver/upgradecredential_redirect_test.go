// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	"strings"
	"testing"
)

// The route that may carry a read credential never answers with a redirect,
// at its path or any spelling of it, with or without one: a client that
// followed a 307/308 would send the credential again to wherever it pointed.
func TestTheCredentialRouteNeverRedirects(t *testing.T) {
	s, headers, _ := upgradeServer(t, &countingHosted{})
	tok := "vlbt_" + strings.Repeat("R", 43)
	withCred := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("r", 26) + `","readCredential":{"kind":"token","value":"` + tok + `"}}`
	plain := `{"version":"0.52.0","requestId":"upr_` + strings.Repeat("r", 26) + `"}`
	for _, path := range []string{upgradeRequestPath, upgradeRequestPath + "/", "/" + upgradeRequestPath, "/v1//installation/upgrade-request",
		"/v1/installation/./upgrade-request", "/v1/installation/x/../upgrade-request", upgradeRequestPath + "?x=1"} {
		for _, body := range []string{withCred, plain} {
			for _, h := range []map[string]string{headers, without(headers, "Origin"), without(headers, "Authorization")} {
				w := do(s, "POST", path, body, h)
				if w.Code >= 300 && w.Code < 400 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), tok) {
					t.Fatalf("POST %s: %d %q %s", path, w.Code, w.Header().Get("Location"), w.Body.String())
				}
			}
		}
	}
	if w := do(s, "GET", upgradeRequestPath, "", headers); w.Code >= 300 && w.Code < 400 || w.Header().Get("Location") != "" {
		t.Fatalf("GET: %d %q", w.Code, w.Header().Get("Location"))
	}
}
