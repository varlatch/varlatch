// SPDX-License-Identifier: AGPL-3.0-or-later

package httpserver

import (
	_ "embed"
	"net/http"
)

// The enrollment page (/enroll): the one-time link an admin command or an
// invitation prints, and the CLI's browser hand-off. Its script,
// enroll/enroll.js, runs the ceremonies on varlatchd's own browser session
// (browser.go). Both are served without a Content-Security-Policy of their
// own.
var (
	//go:embed enroll/enroll.html
	enrollHTML []byte
	//go:embed enroll/enroll.js
	enrollJS []byte
)

func serveEnroll(w http.ResponseWriter, r *http.Request) {
	body, contentType := enrollHTML, "text/html; charset=UTF-8"
	if r.URL.Path == "/enroll.js" {
		body, contentType = enrollJS, "text/javascript"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
