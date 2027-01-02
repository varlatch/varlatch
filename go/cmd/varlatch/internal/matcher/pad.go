// SPDX-License-Identifier: Apache-2.0

package matcher

import (
	"crypto/rand"
	"math/big"
	"regexp"
	"strings"
)

// A padded value (`values set --pad`, ADR-0043's amendment of 2026-12-24)
// is a value too short to mask behind random letters: `pad_`, padLetters
// letters, a colon, the value. The whole of it is masked like any long
// value. The command takes everything after the first colon, and that short
// part, printed alone, is not masked.
const (
	padPrefix  = "pad_"
	padLetters = 24 // about 136 bits: no output holds it by chance
	padAlpha   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

var padded = regexp.MustCompile(`(?s)^pad_[A-Za-z]{24}:(.+)$`)

// Pad is value behind new random padding from the system's CSPRNG.
func Pad(value string) (string, error) {
	var b strings.Builder
	b.WriteString(padPrefix)
	limit := big.NewInt(int64(len(padAlpha)))
	for range padLetters {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		b.WriteByte(padAlpha[n.Int64()])
	}
	return b.String() + ":" + value, nil
}

// PaddedShort reports whether value is a padded one whose own part is too
// short to mask.
func PaddedShort(value string) bool {
	m := padded.FindStringSubmatch(value)
	return m != nil && len(DeliveredText(m[1])) < MinLength
}
