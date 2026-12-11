// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"
)

var (
	installationPattern = regexp.MustCompile(`^inst_[a-zA-Z0-9_-]+$`)
	// Matches lib/backup's datetimePattern: RFC 3339 UTC with seconds, optional fraction, Z only.
	datetimePattern = regexp.MustCompile(`^(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z))$`)
)

// VLTREP01 v1 manifest policy:
//   - Zero values: NewChainID never generates an all-zero ChainID and manifests
//     reject zero chainId or failedChainId. An all-zero SHA-256 digest
//     (stateDigest or prevSha256) is treated as corrupt and rejected (unreachable
//     in practice). failedChainId must differ from chainId (Decision 8).
//   - JSON grammar: integers must be canonical decimal integer tokens (no
//     fraction or exponent, even if integer-valued, and no leading zeros). Object
//     key order is insignificant because prevSha256 hashes the sealed wire object.
//   - Strings: eventId (1-128 bytes, or "" only when eventOrder == 0) and
//     release.version (1-64 bytes) allow only printable ASCII 0x21-0x7E excluding
//     '"' and '\'; backslash escapes and non-ASCII/invalid UTF-8 are refused.

// BaseManifest is the authenticated metadata of a VLTREP01 base object
// (ADR-0075 Decisions 2 and 8).
type BaseManifest struct {
	InstallationID      string        `json:"installationId"`
	ChainID             ChainID       `json:"chainId"`
	HostTime            string        `json:"hostTime"`
	Release             Release       `json:"release"`
	PageSize            int           `json:"pageSize"`
	PageCount           uint32        `json:"pageCount"`
	RequiredKeyVersions []int         `json:"requiredKeyVersions"`
	AuditPosition       AuditPosition `json:"auditPosition"`
	StateDigest         Digest        `json:"stateDigest"`
	FailedChainID       *ChainID      `json:"failedChainId,omitempty"`
}

// SegmentManifest is the authenticated metadata of a VLTREP01 segment object
// (ADR-0075 Decisions 2 and 5).
//
// When Commits is 0 (an empty heartbeat tick), ChangedPages must be 0 and
// HostTime is the host time when the tick was sealed. This reveals nothing
// beyond the arrival time the cloud already sees.
type SegmentManifest struct {
	InstallationID      string        `json:"installationId"`
	ChainID             ChainID       `json:"chainId"`
	Seq                 uint64        `json:"seq"`
	PrevSHA256          Digest        `json:"prevSha256"`
	HostTime            string        `json:"hostTime"`
	Commits             int           `json:"commits"`
	PageCount           uint32        `json:"pageCount"`
	ChangedPages        int           `json:"changedPages"`
	RequiredKeyVersions []int         `json:"requiredKeyVersions"`
	AuditPosition       AuditPosition `json:"auditPosition"`
	StateDigest         Digest        `json:"stateDigest"`
}

// Validate checks every BaseManifest invariant before sealing or after parsing.
func (m BaseManifest) Validate() error {
	if !installationPattern.MatchString(m.InstallationID) || m.ChainID.IsZero() || !datetimePattern.MatchString(m.HostTime) ||
		!validStrictASCII(m.Release.Version, 1, MaxReleaseVersionBytes) ||
		m.Release.APIMajor <= 0 || m.Release.APIMajor > MaxProtocolInt ||
		m.Release.DatabaseSchema <= 0 || m.Release.DatabaseSchema > MaxProtocolInt ||
		!ValidPageSize(m.PageSize) || uint64(m.PageCount) > MaxPageCount ||
		int64(m.PageCount)*int64(m.PageSize) > MaxPlaintextBytes ||
		m.StateDigest.IsZero() || !validKeyVersions(m.RequiredKeyVersions) || !validAuditPosition(m.AuditPosition) {
		return ErrManifest
	}
	if m.FailedChainID != nil && (m.FailedChainID.IsZero() || *m.FailedChainID == m.ChainID) {
		return ErrManifest
	}
	return nil
}

// Validate checks every SegmentManifest invariant before sealing or after parsing.
func (m SegmentManifest) Validate() error {
	if !installationPattern.MatchString(m.InstallationID) || m.ChainID.IsZero() || m.Seq == 0 || !datetimePattern.MatchString(m.HostTime) ||
		m.PrevSHA256.IsZero() || m.StateDigest.IsZero() ||
		m.Commits < 0 || m.Commits > MaxProtocolInt ||
		uint64(m.PageCount) > MaxPageCount ||
		m.ChangedPages < 0 || m.ChangedPages > MaxChangedPages || uint64(m.ChangedPages) > uint64(m.PageCount) ||
		(m.Commits == 0 && m.ChangedPages != 0) ||
		!validKeyVersions(m.RequiredKeyVersions) || !validAuditPosition(m.AuditPosition) {
		return ErrManifest
	}
	return nil
}

// MarshalBaseManifest validates and encodes m as JSON without HTML escaping.
func MarshalBaseManifest(m BaseManifest) ([]byte, error) { return marshalManifest(m.Validate(), m) }

// MarshalSegmentManifest validates and encodes m as JSON without HTML escaping.
func MarshalSegmentManifest(m SegmentManifest) ([]byte, error) {
	return marshalManifest(m.Validate(), m)
}

func marshalManifest(validErr error, v any) ([]byte, error) {
	if validErr != nil {
		return nil, validErr
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	if len(b) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrManifest, MaxManifestBytes)
	}
	return b, nil
}

var (
	baseRequiredKeys = []string{"installationId", "chainId", "hostTime", "release", "pageSize", "pageCount", "requiredKeyVersions", "auditPosition", "stateDigest"}
	baseOptionalKeys = []string{"failedChainId"}
	segRequiredKeys  = []string{"installationId", "chainId", "seq", "prevSha256", "hostTime", "commits", "pageCount", "changedPages", "requiredKeyVersions", "auditPosition", "stateDigest"}
)

type commonFields struct {
	installationID      string
	chainID             ChainID
	hostTime            string
	pageCount           uint32
	requiredKeyVersions []int
	auditPosition       AuditPosition
	stateDigest         Digest
}

func parseCommonFields(top map[string]json.RawMessage) (commonFields, bool) {
	var c commonFields
	pc, okPC := parseUintRange(top["pageCount"], MaxPageCount)
	keys, okKeys := parseKeyVersions(top["requiredKeyVersions"])
	pos, okPos := parseAuditPosition(top["auditPosition"])
	if !parseRawASCIIString(top["installationId"], &c.installationID, 1, MaxManifestBytes) ||
		!parseHexField(top["chainId"], c.chainID[:]) ||
		!parseRawASCIIString(top["hostTime"], &c.hostTime, 1, MaxManifestBytes) ||
		!parseHexField(top["stateDigest"], c.stateDigest[:]) ||
		!okPC || !okKeys || !okPos {
		return commonFields{}, false
	}
	c.pageCount, c.requiredKeyVersions, c.auditPosition = uint32(pc), keys, pos
	return c, true
}

// ParseBaseManifest strictly decodes and validates a BaseManifest JSON object.
func ParseBaseManifest(raw []byte) (BaseManifest, error) {
	top, err := decodeManifestObject(raw, baseRequiredKeys, baseOptionalKeys)
	if err != nil {
		return BaseManifest{}, ErrManifest
	}
	c, okC := parseCommonFields(top)
	ps, okPS := parseUintRange(top["pageSize"], MaxPageSize)
	rel, okRel := parseRelease(top["release"])
	if !okC || !okPS || !okRel {
		return BaseManifest{}, ErrManifest
	}
	m := BaseManifest{
		InstallationID: c.installationID, ChainID: c.chainID, HostTime: c.hostTime,
		Release: rel, PageSize: int(ps), PageCount: c.pageCount,
		RequiredKeyVersions: c.requiredKeyVersions, AuditPosition: c.auditPosition,
		StateDigest: c.stateDigest,
	}
	if rawFailed, ok := top["failedChainId"]; ok {
		var fid ChainID
		if !parseHexField(rawFailed, fid[:]) {
			return BaseManifest{}, ErrManifest
		}
		m.FailedChainID = &fid
	}
	if err := m.Validate(); err != nil {
		return BaseManifest{}, err
	}
	return m, nil
}

// ParseSegmentManifest strictly decodes and validates a SegmentManifest JSON object.
func ParseSegmentManifest(raw []byte) (SegmentManifest, error) {
	top, err := decodeManifestObject(raw, segRequiredKeys, nil)
	if err != nil {
		return SegmentManifest{}, ErrManifest
	}
	c, okC := parseCommonFields(top)
	seq, okSeq := parseUintRange(top["seq"], math.MaxUint64)
	commits, okCommits := parseUintRange(top["commits"], MaxProtocolInt)
	changed, okChanged := parseUintRange(top["changedPages"], MaxChangedPages)
	var prev Digest
	if !okC || !okSeq || !okCommits || !okChanged || !parseHexField(top["prevSha256"], prev[:]) {
		return SegmentManifest{}, ErrManifest
	}
	m := SegmentManifest{
		InstallationID: c.installationID, ChainID: c.chainID, Seq: seq, PrevSHA256: prev,
		HostTime: c.hostTime, Commits: int(commits), PageCount: c.pageCount, ChangedPages: int(changed),
		RequiredKeyVersions: c.requiredKeyVersions, AuditPosition: c.auditPosition,
		StateDigest: c.stateDigest,
	}
	if err := m.Validate(); err != nil {
		return SegmentManifest{}, err
	}
	return m, nil
}

func validKeyVersions(vs []int) bool {
	if len(vs) == 0 {
		return false
	}
	seen := make(map[int]bool, len(vs))
	for _, v := range vs {
		if v <= 0 || v > MaxProtocolInt || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func validAuditPosition(p AuditPosition) bool {
	if p.EventOrder < 0 {
		return false
	}
	if p.EventOrder == 0 {
		return p.EventID == ""
	}
	return validStrictASCII(p.EventID, 1, MaxEventIDBytes)
}

func validStrictASCII(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func decodeManifestObject(raw []byte, required, optional []string) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes || !utf8.Valid(raw) {
		return nil, ErrManifest
	}
	obj, err := decodeStrictObject(raw)
	if err != nil || !checkObjectKeys(obj, required, optional) {
		return nil, ErrManifest
	}
	return obj, nil
}

// decodeStrictObject parses one JSON object, rejecting duplicate keys and trailing tokens.
func decodeStrictObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, ErrManifest
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		kTok, err := dec.Token()
		k, ok := kTok.(string)
		if err != nil || !ok {
			return nil, ErrManifest
		}
		if _, dup := out[k]; dup {
			return nil, ErrManifest
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, ErrManifest
		}
		out[k] = bytes.TrimSpace(val)
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, ErrManifest
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrManifest
	}
	return out, nil
}

func checkObjectKeys(obj map[string]json.RawMessage, required, optional []string) bool {
	for _, k := range required {
		if _, ok := obj[k]; !ok {
			return false
		}
	}
	for k := range obj {
		if !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return false
		}
	}
	return true
}

// parseRawASCIIString enforces the raw JSON token is '"' + value + '"' with no
// backslash escapes and every byte in 0x21-0x7E excluding '"' and '\'.
func parseRawASCIIString(raw json.RawMessage, dst *string, minLen, maxLen int) bool {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return false
	}
	inner := string(raw[1 : len(raw)-1])
	if !validStrictASCII(inner, minLen, maxLen) {
		return false
	}
	*dst = inner
	return true
}

func parseHexField(raw json.RawMessage, dst []byte) bool {
	var s string
	return parseRawASCIIString(raw, &s, len(dst)*2, len(dst)*2) && decodeLowerHex(dst, s)
}

func parseUintRange(raw json.RawMessage, maxVal uint64) (uint64, bool) {
	if len(raw) == 0 || (len(raw) > 1 && raw[0] == '0') {
		return 0, false
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(string(raw), 10, 64)
	return v, err == nil && v <= maxVal
}

func parseRelease(raw json.RawMessage) (Release, bool) {
	obj, err := decodeStrictObject(raw)
	if err != nil || !checkObjectKeys(obj, []string{"version", "apiMajor", "databaseSchema"}, nil) {
		return Release{}, false
	}
	var r Release
	api, okA := parseUintRange(obj["apiMajor"], MaxProtocolInt)
	schema, okS := parseUintRange(obj["databaseSchema"], MaxProtocolInt)
	if !parseRawASCIIString(obj["version"], &r.Version, 1, MaxReleaseVersionBytes) || !okA || !okS {
		return Release{}, false
	}
	r.APIMajor, r.DatabaseSchema = int(api), int(schema)
	return r, true
}

func parseAuditPosition(raw json.RawMessage) (AuditPosition, bool) {
	obj, err := decodeStrictObject(raw)
	if err != nil || !checkObjectKeys(obj, []string{"eventOrder", "eventId"}, nil) {
		return AuditPosition{}, false
	}
	order, okO := parseUintRange(obj["eventOrder"], math.MaxInt64)
	var id string
	if !okO || !parseRawASCIIString(obj["eventId"], &id, 0, MaxEventIDBytes) {
		return AuditPosition{}, false
	}
	return AuditPosition{EventOrder: int64(order), EventID: id}, true
}

func parseKeyVersions(raw json.RawMessage) ([]int, bool) {
	var elems []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &elems) != nil {
		return nil, false
	}
	out := make([]int, 0, len(elems))
	for _, elem := range elems {
		v, ok := parseUintRange(bytes.TrimSpace(elem), MaxProtocolInt)
		if !ok {
			return nil, false
		}
		out = append(out, int(v))
	}
	return out, true
}
