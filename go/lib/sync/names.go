// SPDX-License-Identifier: Apache-2.0

package sync

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxDestinationName is the longest name kept, in characters.
const maxDestinationName = 100

// DestinationName is what a platform calls a destination, as Varlatch
// keeps and shows it: one line of visible text, or "" when v is no such
// name. It is platform text: it identifies nothing, and is always shown
// with, never instead of, what does where someone decides on it.
func DestinationName(v any) string {
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	if r := []rune(s); len(r) > maxDestinationName {
		s = strings.TrimSpace(string(r[:maxDestinationName-1])) + "…"
	}
	return s
}
