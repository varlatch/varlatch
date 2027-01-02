// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// The answers' reader (ADR-0040, "the decoding contract"). encoding/json's
// struct decoder is not used on an answer: it matches member names regardless
// of case (C3), keeps the last of duplicate members (C4) and reads 1.0 into
// an integer (C5). An answer is read into a tree that keeps every number's
// literal text and refuses a name twice at any level; each decoder then takes
// the members it knows by exact name and ignores the rest (C1).

type kind int

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

// node is one JSON value.
type node struct {
	kind    kind
	boolean bool
	text    string // a string's value, a number's literal
	items   []*node
	members []member
}

type member struct {
	name  string
	value *node
}

// maxDepth bounds nesting: no answer of protocol 1 nests deeper than 4.
const maxDepth = 32

var errMalformed = errors.New("malformed")

// parseAnswer reads one JSON value: UTF-8 without a byte-order mark, no
// trailing data, no name twice in an object.
func parseAnswer(b []byte) (*node, error) {
	if !utf8.Valid(b) || bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		return nil, errMalformed
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	n, err := readNode(d, 0)
	if err != nil {
		return nil, errMalformed
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errMalformed
	}
	return n, nil
}

func readNode(d *json.Decoder, depth int) (*node, error) {
	if depth > maxDepth {
		return nil, errMalformed
	}
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case nil:
		return &node{kind: kindNull}, nil
	case bool:
		return &node{kind: kindBool, boolean: t}, nil
	case json.Number:
		return &node{kind: kindNumber, text: string(t)}, nil
	case string:
		return &node{kind: kindString, text: t}, nil
	case json.Delim:
		switch t {
		case '[':
			n := &node{kind: kindArray}
			for d.More() {
				item, err := readNode(d, depth+1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, item)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return n, nil
		case '{':
			n := &node{kind: kindObject}
			seen := map[string]bool{}
			for d.More() {
				tok, err := d.Token()
				if err != nil {
					return nil, err
				}
				name, ok := tok.(string)
				if !ok || seen[name] {
					return nil, errMalformed
				}
				seen[name] = true
				v, err := readNode(d, depth+1)
				if err != nil {
					return nil, err
				}
				n.members = append(n.members, member{name, v})
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return n, nil
		}
	}
	return nil, errMalformed
}

// get is the member named exactly name.
func (n *node) get(name string) (*node, bool) {
	if n == nil || n.kind != kindObject {
		return nil, false
	}
	for _, m := range n.members {
		if m.name == name {
			return m.value, true
		}
	}
	return nil, false
}

// fields takes known members from an object, by exact name, and records
// the first problem. Members it is not asked for are ignored (C1).
type fields struct {
	n   *node
	err error
}

func objectOf(n *node) *fields {
	f := &fields{n: n}
	if n == nil || n.kind != kindObject {
		f.err = errMalformed
	}
	return f
}

func (f *fields) fail(name, why string) {
	if f.err == nil {
		f.err = fmt.Errorf("%s %s", name, why)
	}
}

// take is a member of kind k: missing is a failure when required; null is
// always a wrong type (C9), except where the caller reads it itself.
func (f *fields) take(name string, k kind, required bool) (*node, bool) {
	if f.err != nil {
		return nil, false
	}
	v, ok := f.n.get(name)
	if !ok {
		if required {
			f.fail(name, "is missing")
		}
		return nil, false
	}
	if v.kind != k {
		f.fail(name, "has the wrong type")
		return nil, false
	}
	return v, true
}

func (f *fields) str(name string, required bool, valid func(string) bool) string {
	v, ok := f.take(name, kindString, required)
	if !ok {
		return ""
	}
	if valid != nil && !valid(v.text) {
		f.fail(name, "is not valid")
		return ""
	}
	return v.text
}

func (f *fields) pattern(name string, required bool, p *regexp.Regexp) string {
	return f.str(name, required, p.MatchString)
}

// text is a string of 1 to max UTF-16 units, as zod counted them.
func (f *fields) text(name string, required bool, max int) string {
	return f.str(name, required, func(s string) bool { n := utf16Len(s); return n >= 1 && n <= max })
}

func (f *fields) integer(name string, required bool, min, max int64) int64 {
	v, ok := f.take(name, kindNumber, required)
	if !ok {
		return 0
	}
	n, ok := integerOf(v.text)
	if !ok || n < min || n > max {
		f.fail(name, "is not an integer in its range")
		return 0
	}
	return n
}

func (f *fields) boolean(name string, required bool) bool {
	v, ok := f.take(name, kindBool, required)
	return ok && v.boolean
}

func (f *fields) timestamp(name string, required bool) string {
	return f.str(name, required, func(s string) bool { _, ok := ParseTimestamp(s); return ok })
}

// maxSafeInteger is 2^53 - 1 (R1).
const maxSafeInteger = 1<<53 - 1

var integerPattern = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// integerOf reads an integer written exactly as R1 and C5 allow: no
// fraction, no exponent, no sign but a leading minus, no leading zero,
// at most 2^53 - 1 in magnitude.
func integerOf(lit string) (int64, bool) {
	if !integerPattern.MatchString(lit) {
		return 0, false
	}
	n, err := strconv.ParseInt(lit, 10, 64)
	if err != nil || n > maxSafeInteger || n < -maxSafeInteger {
		return 0, false
	}
	return n, true
}

// waitOf reads retryAfterSeconds (C5): any non-negative JSON number,
// rounded up and capped at MaxWait.
func waitOf(lit string) (int64, bool) {
	x, err := strconv.ParseFloat(lit, 64)
	if err != nil || x < 0 || math.IsNaN(x) {
		return 0, false
	}
	if x > float64(maxWaitSeconds) {
		return maxWaitSeconds, true
	}
	return int64(math.Ceil(x)), true
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}
