// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// The strict reader both sides of the watch routes decode with, as
// protocol v1 decodes (lib/backup/hosted's json.go): encoding/json's
// struct decoder matches member names regardless of case, keeps the last
// of duplicate members and reads 1.0 into an integer, and the contract
// refuses all three. A body is read into a tree that keeps every number's
// literal text and refuses a name twice; each decoder then takes its
// members by exact name and refuses any other (unlike protocol v1's
// answers, which ignore unknown members).

type kind uint8

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindObject
	kindArray
)

func (k kind) String() string {
	switch k {
	case kindNull:
		return "null"
	case kindBool:
		return "boolean"
	case kindNumber:
		return "number"
	case kindString:
		return "string"
	case kindObject:
		return "object"
	}
	return "array"
}

// value is one JSON value; a number keeps its literal text in str.
type value struct {
	kind  kind
	b     bool
	str   string
	obj   map[string]*value
	names []string
	arr   []*value
}

// maxDepth bounds nesting: no watch message nests deeper than 3.
const maxDepth = 8

var errShape = errors.New("not a single JSON value")

// parse reads exactly one JSON value: UTF-8 without a byte-order mark, no
// name twice in an object, nothing after it but whitespace.
func parse(b []byte) (*value, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("invalid UTF-8")
	}
	if bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		return nil, errors.New("byte-order mark")
	}
	if !json.Valid(b) {
		return nil, errShape
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := readValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errShape
	}
	return v, nil
}

func readValue(d *json.Decoder, depth int) (*value, error) {
	tok, err := d.Token()
	if err != nil {
		return nil, errShape
	}
	switch t := tok.(type) {
	case nil:
		return &value{kind: kindNull}, nil
	case bool:
		return &value{kind: kindBool, b: t}, nil
	case json.Number:
		return &value{kind: kindNumber, str: string(t)}, nil
	case string:
		return &value{kind: kindString, str: t}, nil
	case json.Delim:
		if depth >= maxDepth {
			return nil, errors.New("nested too deeply")
		}
		switch t {
		case '{':
			v := &value{kind: kindObject, obj: map[string]*value{}}
			for d.More() {
				tok, err := d.Token()
				if err != nil {
					return nil, errShape
				}
				name, ok := tok.(string)
				if !ok {
					return nil, errShape
				}
				if _, dup := v.obj[name]; dup {
					return nil, errors.New("duplicate member name")
				}
				m, err := readValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				v.obj[name] = m
				v.names = append(v.names, name)
			}
			if _, err := d.Token(); err != nil {
				return nil, errShape
			}
			return v, nil
		case '[':
			v := &value{kind: kindArray}
			for d.More() {
				m, err := readValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				v.arr = append(v.arr, m)
			}
			if _, err := d.Token(); err != nil {
				return nil, errShape
			}
			return v, nil
		}
	}
	return nil, errShape
}

// parseObject is parse for a body that must be an object: its members.
func parseObject(b []byte) (map[string]*value, error) {
	v, err := parse(b)
	if err != nil {
		return nil, err
	}
	if v.kind != kindObject {
		return nil, errors.New("not an object")
	}
	return v.obj, nil
}

// DecodeError is a refused message: Field names the member that failed
// ("body" for the body as a whole), Reason what was wrong. A member's
// name is never echoed for an unknown member: it is the sender's text.
type DecodeError struct {
	Field  string
	Reason string
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Reason)
}

// members takes one object's members by exact name; done refuses any it
// was not asked for. The first failure is kept.
type members struct {
	v    *value
	used map[string]bool
	err  *DecodeError
}

// topLevel reads body as one object (field "body" when it is not one).
func topLevel(body []byte) (*members, *DecodeError) {
	v, err := parse(body)
	if err != nil {
		return nil, &DecodeError{Field: "body", Reason: err.Error()}
	}
	if v.kind != kindObject {
		return nil, &DecodeError{Field: "body", Reason: "not an object"}
	}
	return &members{v: v, used: map[string]bool{}}, nil
}

func (m *members) fail(name, reason string) {
	if m.err == nil {
		m.err = &DecodeError{Field: name, Reason: reason}
	}
}

// take is a member of kind want. Missing is refused; null is never an
// absent member.
func (m *members) take(name string, want kind) (*value, bool) {
	m.used[name] = true
	v, ok := m.v.obj[name]
	if !ok {
		m.fail(name, "missing")
		return nil, false
	}
	if v.kind != want {
		m.fail(name, "not a "+want.String())
		return nil, false
	}
	return v, true
}

func (m *members) str(name string, ok func(string) bool, reason string) string {
	v, present := m.take(name, kindString)
	if !present {
		return ""
	}
	if !ok(v.str) {
		m.fail(name, reason)
		return ""
	}
	return v.str
}

func (m *members) pattern(name string, re *regexp.Regexp) string {
	return m.str(name, re.MatchString, "does not match its pattern")
}

func (m *members) oneOf(name string, allowed ...string) string {
	return m.str(name, func(s string) bool {
		for _, a := range allowed {
			if s == a {
				return true
			}
		}
		return false
	}, "not one of its values")
}

func (m *members) boolean(name string) bool {
	v, _ := m.take(name, kindBool)
	return v != nil && v.b
}

func (m *members) integer(name string, min, max int64) int64 {
	v, present := m.take(name, kindNumber)
	if !present {
		return 0
	}
	n, ok := integer(v.str, min, max)
	if !ok {
		m.fail(name, "not an integer in range")
	}
	return n
}

// done refuses unknown members and returns the first failure.
func (m *members) done() *DecodeError {
	if m.err != nil {
		return m.err
	}
	for _, name := range m.v.names {
		if !m.used[name] {
			return &DecodeError{Field: "body", Reason: "unknown member"}
		}
	}
	return nil
}

// MaxSafeInteger is 2^53 - 1: the largest integer a message carries.
const MaxSafeInteger = 1<<53 - 1

var integerPattern = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// integer reads an integer written exactly as the protocol allows: no
// fraction, no exponent, no sign but a leading minus, no leading zero, at
// most 2^53 - 1 in magnitude, and within [min, max].
func integer(lit string, min, max int64) (int64, bool) {
	if !integerPattern.MatchString(lit) || len(lit) > 17 {
		return 0, false
	}
	n, err := strconv.ParseInt(lit, 10, 64)
	if err != nil || n < -MaxSafeInteger || n > MaxSafeInteger {
		return 0, false
	}
	return n, n >= min && n <= max
}
