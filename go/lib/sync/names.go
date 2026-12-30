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
// keeps and shows it: one line of the characters of v that can be seen, or
// "" when there are none. It is platform text: it identifies nothing, and
// is always shown with, never instead of, what does where someone decides
// on it.
func DestinationName(v any) string {
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unseen(r) {
			return -1
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > maxDestinationName {
		s = strings.TrimSpace(string(r[:maxDestinationName-1])) + "…"
	}
	return s
}

// unseen is a character that shows as nothing, or changes how the others
// show: the ones an approval's text escapes (server/security, invisible),
// and whatever else is not printable.
func unseen(r rune) bool {
	return !unicode.IsPrint(r) || r == 0x2800 || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}
