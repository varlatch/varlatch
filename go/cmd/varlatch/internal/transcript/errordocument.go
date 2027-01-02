// SPDX-License-Identifier: Apache-2.0

package transcript

import "encoding/json"

// WithoutErrorDocument is stdout without the JSON document that follows a
// failure of a command with --json (the accepted difference json-errors):
// "" when stdout is exactly one that names status, else stdout as it is.
func WithoutErrorDocument(stdout string, status int) string {
	var doc struct {
		Version int
		Error   *struct {
			Code, Message string
			ExitCode      int
		}
	}
	if json.Unmarshal([]byte(stdout), &doc) != nil || doc.Version != 1 || doc.Error == nil ||
		doc.Error.Code == "" || doc.Error.Message == "" || doc.Error.ExitCode != status || status == 0 {
		return stdout
	}
	return ""
}
