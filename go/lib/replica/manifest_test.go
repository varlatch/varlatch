// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func sampleBaseManifest() BaseManifest {
	return BaseManifest{
		InstallationID:      "inst_test01",
		ChainID:             seedChainID("base-chain"),
		HostTime:            "2026-12-07T22:00:00.123456Z",
		Release:             Release{Version: "0.52.0", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            4096,
		PageCount:           256,
		RequiredKeyVersions: []int{1, 2},
		AuditPosition:       AuditPosition{EventOrder: 42, EventID: "evt_00042"},
		StateDigest:         seedDigest("base-state"),
	}
}

func sampleSegmentManifest() SegmentManifest {
	return SegmentManifest{
		InstallationID:      "inst_test01",
		ChainID:             seedChainID("seg-chain"),
		Seq:                 1,
		PrevSHA256:          seedDigest("prev-obj"),
		HostTime:            "2026-12-07T22:01:00Z",
		Commits:             7,
		PageCount:           260,
		ChangedPages:        12,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 49, EventID: "evt_00049"},
		StateDigest:         seedDigest("seg-state"),
	}
}

func mustBaseMap(t *testing.T, m BaseManifest) map[string]any {
	t.Helper()
	raw, err := MarshalBaseManifest(m)
	if err != nil {
		t.Fatalf("MarshalBaseManifest: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}
	return out
}

func mustSegMap(t *testing.T, m SegmentManifest) map[string]any {
	t.Helper()
	raw, err := MarshalSegmentManifest(m)
	if err != nil {
		t.Fatalf("MarshalSegmentManifest: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}
	return out
}

func sortedKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// TestManifestLiteralFixtures verifies independent hand-written JSON fixtures
// and emitted field names without depending on production key lists.
func TestManifestLiteralFixtures(t *testing.T) {
	cid := seedChainID("literal-base-chain")
	failed := seedChainID("literal-failed-chain")
	sd := seedDigest("literal-base-state")
	prev := seedDigest("literal-prev-obj")
	segSD := seedDigest("literal-seg-state")

	// Intentionally shuffled key order to verify key order is insignificant.
	baseLiteral := fmt.Sprintf(`{
		"stateDigest": %q,
		"auditPosition": {"eventId": "evt_literal_1", "eventOrder": 10},
		"requiredKeyVersions": [1, 3],
		"pageCount": 64,
		"pageSize": 4096,
		"release": {"databaseSchema": 12, "apiMajor": 1, "version": "0.52.0-rc.1"},
		"hostTime": "2026-12-07T22:00:00Z",
		"chainId": %q,
		"installationId": "inst_literal01",
		"failedChainId": %q
	}`, sd.String(), cid.String(), failed.String())

	gotBase, err := ParseBaseManifest([]byte(baseLiteral))
	if err != nil {
		t.Fatalf("ParseBaseManifest literal: %v", err)
	}
	wantBase := BaseManifest{
		InstallationID:      "inst_literal01",
		ChainID:             cid,
		HostTime:            "2026-12-07T22:00:00Z",
		Release:             Release{Version: "0.52.0-rc.1", APIMajor: 1, DatabaseSchema: 12},
		PageSize:            4096,
		PageCount:           64,
		RequiredKeyVersions: []int{1, 3},
		AuditPosition:       AuditPosition{EventOrder: 10, EventID: "evt_literal_1"},
		StateDigest:         sd,
		FailedChainID:       &failed,
	}
	if !reflect.DeepEqual(gotBase, wantBase) {
		t.Fatalf("base literal mismatch:\ngot  %+v\nwant %+v", gotBase, wantBase)
	}

	emittedBase, err := MarshalBaseManifest(wantBase)
	if err != nil {
		t.Fatalf("MarshalBaseManifest: %v", err)
	}
	wantBaseKeys := []string{
		"auditPosition", "chainId", "failedChainId", "hostTime", "installationId",
		"pageCount", "pageSize", "release", "requiredKeyVersions", "stateDigest",
	}
	if gotKeys := sortedKeys(t, emittedBase); !slices.Equal(gotKeys, wantBaseKeys) {
		t.Fatalf("emitted base keys = %v, want %v", gotKeys, wantBaseKeys)
	}

	// Verify nested release and auditPosition emitted key names literally.
	var topBase map[string]json.RawMessage
	_ = json.Unmarshal(emittedBase, &topBase)
	if got := sortedKeys(t, topBase["release"]); !slices.Equal(got, []string{"apiMajor", "databaseSchema", "version"}) {
		t.Fatalf("emitted release keys = %v", got)
	}
	if got := sortedKeys(t, topBase["auditPosition"]); !slices.Equal(got, []string{"eventId", "eventOrder"}) {
		t.Fatalf("emitted auditPosition keys = %v", got)
	}

	// Without failedChainId, that key must be absent.
	wantBase.FailedChainID = nil
	emittedNoFail, err := MarshalBaseManifest(wantBase)
	if err != nil {
		t.Fatalf("MarshalBaseManifest no failedChainId: %v", err)
	}
	wantBaseKeysNoFail := []string{
		"auditPosition", "chainId", "hostTime", "installationId",
		"pageCount", "pageSize", "release", "requiredKeyVersions", "stateDigest",
	}
	if gotKeys := sortedKeys(t, emittedNoFail); !slices.Equal(gotKeys, wantBaseKeysNoFail) {
		t.Fatalf("emitted base keys (no failedChainId) = %v, want %v", gotKeys, wantBaseKeysNoFail)
	}

	segLiteral := fmt.Sprintf(`{
		"changedPages": 2,
		"stateDigest": %q,
		"auditPosition": {"eventOrder": 11, "eventId": "evt_literal_2"},
		"requiredKeyVersions": [1],
		"pageCount": 65,
		"commits": 3,
		"hostTime": "2026-12-07T22:01:00Z",
		"prevSha256": %q,
		"seq": 1,
		"chainId": %q,
		"installationId": "inst_literal01"
	}`, segSD.String(), prev.String(), cid.String())

	gotSeg, err := ParseSegmentManifest([]byte(segLiteral))
	if err != nil {
		t.Fatalf("ParseSegmentManifest literal: %v", err)
	}
	wantSeg := SegmentManifest{
		InstallationID:      "inst_literal01",
		ChainID:             cid,
		Seq:                 1,
		PrevSHA256:          prev,
		HostTime:            "2026-12-07T22:01:00Z",
		Commits:             3,
		PageCount:           65,
		ChangedPages:        2,
		RequiredKeyVersions: []int{1},
		AuditPosition:       AuditPosition{EventOrder: 11, EventID: "evt_literal_2"},
		StateDigest:         segSD,
	}
	if !reflect.DeepEqual(gotSeg, wantSeg) {
		t.Fatalf("segment literal mismatch:\ngot  %+v\nwant %+v", gotSeg, wantSeg)
	}
	emittedSeg, err := MarshalSegmentManifest(wantSeg)
	if err != nil {
		t.Fatalf("MarshalSegmentManifest: %v", err)
	}
	wantSegKeys := []string{
		"auditPosition", "chainId", "changedPages", "commits", "hostTime",
		"installationId", "pageCount", "prevSha256", "requiredKeyVersions", "seq", "stateDigest",
	}
	if gotKeys := sortedKeys(t, emittedSeg); !slices.Equal(gotKeys, wantSegKeys) {
		t.Fatalf("emitted segment keys = %v, want %v", gotKeys, wantSegKeys)
	}
}

func TestBaseManifestRoundTrip(t *testing.T) {
	m := sampleBaseManifest()
	raw, err := MarshalBaseManifest(m)
	if err != nil {
		t.Fatalf("MarshalBaseManifest: %v", err)
	}
	if bytes.Contains(raw, []byte("failedChainId")) {
		t.Fatalf("expected failedChainId omitted when nil: %s", raw)
	}
	got, err := ParseBaseManifest(raw)
	if err != nil {
		t.Fatalf("ParseBaseManifest: %v", err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", got, m)
	}

	// With optional failedChainId, empty audit table, leap day, and HTML-sensitive ASCII.
	failed := seedChainID("failed-old-chain")
	m.FailedChainID = &failed
	m.AuditPosition = AuditPosition{EventOrder: 0, EventID: ""}
	m.HostTime = "2024-02-29T23:59:59Z"
	m.Release.Version = "v1.0+a&b<c>d"
	raw, err = MarshalBaseManifest(m)
	if err != nil {
		t.Fatalf("MarshalBaseManifest with failedChainId: %v", err)
	}
	got, err = ParseBaseManifest(raw)
	if err != nil {
		t.Fatalf("ParseBaseManifest with failedChainId: %v", err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("round-trip with failedChainId mismatch:\ngot  %+v\nwant %+v", got, m)
	}

	// A timestamp the validator accepts must also parse: no parser-only length cap.
	m.HostTime = longFractionHostTime
	raw, err = MarshalBaseManifest(m)
	if err != nil {
		t.Fatalf("MarshalBaseManifest with 65-byte hostTime: %v", err)
	}
	if _, err = ParseBaseManifest(raw); err != nil {
		t.Fatalf("ParseBaseManifest with 65-byte hostTime: %v", err)
	}
}

// longFractionHostTime is a valid RFC 3339 UTC timestamp of 65 bytes.
const longFractionHostTime = "2026-12-07T22:00:00.11111111111111111111111111111111111111111111Z"

func TestSegmentManifestRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*SegmentManifest)
	}{
		{"normal tick", func(m *SegmentManifest) {}},
		{"empty heartbeat tick", func(m *SegmentManifest) {
			m.Commits = 0
			m.ChangedPages = 0
		}},
		{"empty audit table", func(m *SegmentManifest) {
			m.AuditPosition = AuditPosition{EventOrder: 0, EventID: ""}
		}},
		{"changedPages equals pageCount", func(m *SegmentManifest) {
			m.PageCount = 10
			m.ChangedPages = 10
		}},
		{"seq above float64 safe integer", func(m *SegmentManifest) {
			m.Seq = (1 << 53) + 7
		}},
		{"seq max uint64", func(m *SegmentManifest) {
			m.Seq = math.MaxUint64
		}},
		{"html-sensitive ASCII eventId", func(m *SegmentManifest) {
			m.AuditPosition = AuditPosition{EventOrder: 5, EventID: "evt_a&b<c>d"}
		}},
		{"65-byte hostTime with long fraction", func(m *SegmentManifest) {
			m.HostTime = longFractionHostTime
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleSegmentManifest()
			tc.mod(&m)
			raw, err := MarshalSegmentManifest(m)
			if err != nil {
				t.Fatalf("MarshalSegmentManifest: %v", err)
			}
			got, err := ParseSegmentManifest(raw)
			if err != nil {
				t.Fatalf("ParseSegmentManifest: %v", err)
			}
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", got, m)
			}
		})
	}
}

// TestManifestProtocolBounds checks exact bounds at bound and bound+1
// for both Marshal and Parse.
func TestManifestProtocolBounds(t *testing.T) {
	// Segment pageCount at MaxPageCount and MaxPageCount+1.
	seg := sampleSegmentManifest()
	seg.PageCount = MaxPageCount
	seg.ChangedPages = 1
	raw, err := MarshalSegmentManifest(seg)
	if err != nil {
		t.Fatalf("segment pageCount=MaxPageCount marshal: %v", err)
	}
	if got, err := ParseSegmentManifest(raw); err != nil || got.PageCount != MaxPageCount {
		t.Fatalf("segment pageCount=MaxPageCount parse: (%v, %v)", got.PageCount, err)
	}
	segOver := seg
	segOver.PageCount = MaxPageCount + 1
	if _, err := MarshalSegmentManifest(segOver); !errors.Is(err, ErrManifest) {
		t.Errorf("marshal pageCount=MaxPageCount+1 err = %v, want ErrManifest", err)
	}
	rawOver := bytes.Replace(raw, []byte(fmt.Sprintf(`"pageCount":%d`, MaxPageCount)), []byte(fmt.Sprintf(`"pageCount":%d`, MaxPageCount+1)), 1)
	if _, err := ParseSegmentManifest(rawOver); !errors.Is(err, ErrManifest) {
		t.Errorf("parse pageCount=MaxPageCount+1 err = %v, want ErrManifest", err)
	}

	// Segment changedPages at MaxChangedPages and MaxChangedPages+1.
	segCP := sampleSegmentManifest()
	segCP.PageCount = MaxPageCount
	segCP.ChangedPages = MaxChangedPages
	rawCP, err := MarshalSegmentManifest(segCP)
	if err != nil {
		t.Fatalf("segment changedPages=MaxChangedPages marshal: %v", err)
	}
	if got, err := ParseSegmentManifest(rawCP); err != nil || got.ChangedPages != MaxChangedPages {
		t.Fatalf("segment changedPages=MaxChangedPages parse: (%v, %v)", got.ChangedPages, err)
	}
	segCPOver := segCP
	segCPOver.ChangedPages = MaxChangedPages + 1
	if _, err := MarshalSegmentManifest(segCPOver); !errors.Is(err, ErrManifest) {
		t.Errorf("marshal changedPages=MaxChangedPages+1 err = %v, want ErrManifest", err)
	}
	rawCPOver := bytes.Replace(rawCP, []byte(fmt.Sprintf(`"changedPages":%d`, MaxChangedPages)), []byte(fmt.Sprintf(`"changedPages":%d`, MaxChangedPages+1)), 1)
	if _, err := ParseSegmentManifest(rawCPOver); !errors.Is(err, ErrManifest) {
		t.Errorf("parse changedPages=MaxChangedPages+1 err = %v, want ErrManifest", err)
	}

	// Base pageCount at MaxPlaintextBytes/MinPageSize and +1.
	base := sampleBaseManifest()
	base.PageSize = MinPageSize
	base.PageCount = uint32(MaxPlaintextBytes / MinPageSize)
	rawBase, err := MarshalBaseManifest(base)
	if err != nil {
		t.Fatalf("base max pageCount marshal: %v", err)
	}
	if _, err := ParseBaseManifest(rawBase); err != nil {
		t.Fatalf("base max pageCount parse: %v", err)
	}
	baseOver := base
	baseOver.PageCount++
	if _, err := MarshalBaseManifest(baseOver); !errors.Is(err, ErrManifest) {
		t.Errorf("marshal base pageCount over MaxPlaintextBytes: err = %v, want ErrManifest", err)
	}

	// MaxProtocolInt (2^31 - 1) and +1 for commits, apiMajor, databaseSchema, requiredKeyVersions.
	segMax := sampleSegmentManifest()
	segMax.Commits = MaxProtocolInt
	segMax.RequiredKeyVersions = []int{MaxProtocolInt}
	rawSegMax, err := MarshalSegmentManifest(segMax)
	if err != nil {
		t.Fatalf("segment MaxProtocolInt marshal: %v", err)
	}
	if got, err := ParseSegmentManifest(rawSegMax); err != nil || got.Commits != MaxProtocolInt || got.RequiredKeyVersions[0] != MaxProtocolInt {
		t.Fatalf("segment MaxProtocolInt parse: (%+v, %v)", got, err)
	}

	baseMax := sampleBaseManifest()
	baseMax.Release.APIMajor = MaxProtocolInt
	baseMax.Release.DatabaseSchema = MaxProtocolInt
	baseMax.RequiredKeyVersions = []int{MaxProtocolInt}
	rawBaseMax, err := MarshalBaseManifest(baseMax)
	if err != nil {
		t.Fatalf("base MaxProtocolInt marshal: %v", err)
	}
	if got, err := ParseBaseManifest(rawBaseMax); err != nil || got.Release.APIMajor != MaxProtocolInt || got.Release.DatabaseSchema != MaxProtocolInt {
		t.Fatalf("base MaxProtocolInt parse: (%+v, %v)", got, err)
	}

	overStr := fmt.Sprintf("%d", int64(MaxProtocolInt)+1)
	maxStr := fmt.Sprintf("%d", MaxProtocolInt)

	// Parse rejections at MaxProtocolInt + 1.
	for _, tc := range []struct {
		name string
		raw  []byte
		seg  bool
	}{
		{"commits", bytes.Replace(rawSegMax, []byte(`"commits":`+maxStr), []byte(`"commits":`+overStr), 1), true},
		{"seg keyVersion", bytes.Replace(rawSegMax, []byte(`[`+maxStr+`]`), []byte(`[`+overStr+`]`), 1), true},
		{"apiMajor", bytes.Replace(rawBaseMax, []byte(`"apiMajor":`+maxStr), []byte(`"apiMajor":`+overStr), 1), false},
		{"databaseSchema", bytes.Replace(rawBaseMax, []byte(`"databaseSchema":`+maxStr), []byte(`"databaseSchema":`+overStr), 1), false},
		{"base keyVersion", bytes.Replace(rawBaseMax, []byte(`[`+maxStr+`]`), []byte(`[`+overStr+`]`), 1), false},
	} {
		var err error
		if tc.seg {
			_, err = ParseSegmentManifest(tc.raw)
		} else {
			_, err = ParseBaseManifest(tc.raw)
		}
		if !errors.Is(err, ErrManifest) {
			t.Errorf("parse %s=MaxProtocolInt+1 err = %v, want ErrManifest", tc.name, err)
		}
	}

	// On 64-bit, also verify Marshal rejects MaxProtocolInt + 1.
	if int64(math.MaxInt) > int64(MaxProtocolInt) {
		over64 := int64(MaxProtocolInt) + 1
		overInt := int(over64)
		s1 := sampleSegmentManifest()
		s1.Commits = overInt
		if _, err := MarshalSegmentManifest(s1); !errors.Is(err, ErrManifest) {
			t.Errorf("marshal commits=MaxProtocolInt+1 err = %v, want ErrManifest", err)
		}
		s2 := sampleSegmentManifest()
		s2.RequiredKeyVersions = []int{overInt}
		if _, err := MarshalSegmentManifest(s2); !errors.Is(err, ErrManifest) {
			t.Errorf("marshal seg keyVersion=MaxProtocolInt+1 err = %v, want ErrManifest", err)
		}
		b1 := sampleBaseManifest()
		b1.Release.APIMajor = overInt
		if _, err := MarshalBaseManifest(b1); !errors.Is(err, ErrManifest) {
			t.Errorf("marshal apiMajor=MaxProtocolInt+1 err = %v, want ErrManifest", err)
		}
		b2 := sampleBaseManifest()
		b2.Release.DatabaseSchema = overInt
		if _, err := MarshalBaseManifest(b2); !errors.Is(err, ErrManifest) {
			t.Errorf("marshal databaseSchema=MaxProtocolInt+1 err = %v, want ErrManifest", err)
		}
		b3 := sampleBaseManifest()
		b3.RequiredKeyVersions = []int{overInt}
		if _, err := MarshalBaseManifest(b3); !errors.Is(err, ErrManifest) {
			t.Errorf("marshal base keyVersion=MaxProtocolInt+1 err = %v, want ErrManifest", err)
		}
	}
}

// TestManifestStrictASCIIStrings checks S3 rules on eventId and release.version
// in both Marshal and Parse directions.
func TestManifestStrictASCIIStrings(t *testing.T) {
	// Valid boundary values: "A" (1 byte) and exact maximum lengths.
	base := sampleBaseManifest()
	base.Release.Version = "A"
	base.AuditPosition = AuditPosition{EventOrder: 1, EventID: "A"}
	raw, err := MarshalBaseManifest(base)
	if err != nil {
		t.Fatalf("base literal A marshal: %v", err)
	}
	if got, err := ParseBaseManifest(raw); err != nil || got.Release.Version != "A" || got.AuditPosition.EventID != "A" {
		t.Fatalf("base literal A parse: (%+v, %v)", got, err)
	}

	baseMax := sampleBaseManifest()
	baseMax.Release.Version = strings.Repeat("v", MaxReleaseVersionBytes)
	baseMax.AuditPosition = AuditPosition{EventOrder: 1, EventID: strings.Repeat("e", MaxEventIDBytes)}
	rawMax, err := MarshalBaseManifest(baseMax)
	if err != nil {
		t.Fatalf("base max string lengths marshal: %v", err)
	}
	if got, err := ParseBaseManifest(rawMax); err != nil || len(got.Release.Version) != MaxReleaseVersionBytes || len(got.AuditPosition.EventID) != MaxEventIDBytes {
		t.Fatalf("base max string lengths parse: (%d, %d, %v)", len(got.Release.Version), len(got.AuditPosition.EventID), err)
	}

	// Marshal rejections for invalid Go strings (eventId and release.version).
	badGoStrings := []struct {
		name string
		val  string
	}{
		{"invalid UTF-8", string([]byte{'a', 0xff, 'b'})},
		{"literal U+FFFD", "a\ufffdb"},
		{"space", "a b"},
		{"control 0x1f", "a\x1fb"},
		{"DEL 0x7f", "a\x7fb"},
		{"quote", `a"b`},
		{"backslash", `a\b`},
	}
	for _, tc := range badGoStrings {
		bVer := sampleBaseManifest()
		bVer.Release.Version = tc.val
		if _, err := MarshalBaseManifest(bVer); !errors.Is(err, ErrManifest) {
			t.Errorf("MarshalBaseManifest release.version %s: err = %v, want ErrManifest", tc.name, err)
		}
		bEvt := sampleBaseManifest()
		bEvt.AuditPosition.EventID = tc.val
		if _, err := MarshalBaseManifest(bEvt); !errors.Is(err, ErrManifest) {
			t.Errorf("MarshalBaseManifest eventId %s: err = %v, want ErrManifest", tc.name, err)
		}
		sEvt := sampleSegmentManifest()
		sEvt.AuditPosition.EventID = tc.val
		if _, err := MarshalSegmentManifest(sEvt); !errors.Is(err, ErrManifest) {
			t.Errorf("MarshalSegmentManifest eventId %s: err = %v, want ErrManifest", tc.name, err)
		}
	}

	// Length max+1 rejections on Marshal.
	bVerLong := sampleBaseManifest()
	bVerLong.Release.Version = strings.Repeat("v", MaxReleaseVersionBytes+1)
	if _, err := MarshalBaseManifest(bVerLong); !errors.Is(err, ErrManifest) {
		t.Errorf("MarshalBaseManifest release.version len+1: err = %v, want ErrManifest", err)
	}
	sEvtLong := sampleSegmentManifest()
	sEvtLong.AuditPosition.EventID = strings.Repeat("e", MaxEventIDBytes+1)
	if _, err := MarshalSegmentManifest(sEvtLong); !errors.Is(err, ErrManifest) {
		t.Errorf("MarshalSegmentManifest eventId len+1: err = %v, want ErrManifest", err)
	}

	// Raw JSON token rejections on Parse (including raw invalid UTF-8, U+FFFD,
	// escaped \u0041 for 'A', lone surrogate \ud800, space, quote/backslash escapes, max+1).
	validBaseRaw, _ := MarshalBaseManifest(sampleBaseManifest())
	validSegRaw, _ := MarshalSegmentManifest(sampleSegmentManifest())

	rawBadTokens := []struct {
		name  string
		token []byte
	}{
		{"raw invalid UTF-8", []byte{'"', 'a', 0xff, 'b', '"'}},
		{"literal U+FFFD", []byte("\"a\ufffdb\"")},
		{"escaped A (\\u0041)", []byte(`"\u0041"`)},
		{"lone surrogate \\ud800", []byte(`"\ud800"`)},
		{"space", []byte(`"a b"`)},
		{"escaped quote", []byte(`"a\"b"`)},
		{"escaped backslash", []byte(`"a\\b"`)},
	}
	for _, tc := range rawBadTokens {
		bVerRaw := bytes.Replace(validBaseRaw, []byte(`"0.52.0"`), tc.token, 1)
		if _, err := ParseBaseManifest(bVerRaw); !errors.Is(err, ErrManifest) {
			t.Errorf("ParseBaseManifest release.version %s: err = %v, want ErrManifest", tc.name, err)
		}
		bEvtRaw := bytes.Replace(validBaseRaw, []byte(`"evt_00042"`), tc.token, 1)
		if _, err := ParseBaseManifest(bEvtRaw); !errors.Is(err, ErrManifest) {
			t.Errorf("ParseBaseManifest eventId %s: err = %v, want ErrManifest", tc.name, err)
		}
		sEvtRaw := bytes.Replace(validSegRaw, []byte(`"evt_00049"`), tc.token, 1)
		if _, err := ParseSegmentManifest(sEvtRaw); !errors.Is(err, ErrManifest) {
			t.Errorf("ParseSegmentManifest eventId %s: err = %v, want ErrManifest", tc.name, err)
		}
	}

	// Parse max+1 length rejections.
	verOverRaw := bytes.Replace(validBaseRaw, []byte(`"0.52.0"`), []byte(`"`+strings.Repeat("v", MaxReleaseVersionBytes+1)+`"`), 1)
	if _, err := ParseBaseManifest(verOverRaw); !errors.Is(err, ErrManifest) {
		t.Errorf("ParseBaseManifest release.version max+1: err = %v, want ErrManifest", err)
	}
	evtOverRaw := bytes.Replace(validSegRaw, []byte(`"evt_00049"`), []byte(`"`+strings.Repeat("e", MaxEventIDBytes+1)+`"`), 1)
	if _, err := ParseSegmentManifest(evtOverRaw); !errors.Is(err, ErrManifest) {
		t.Errorf("ParseSegmentManifest eventId max+1: err = %v, want ErrManifest", err)
	}
}

func TestBaseManifestRejections(t *testing.T) {
	base := sampleBaseManifest()

	// Missing every required field (written literally, independent of production list).
	for _, k := range []string{
		"installationId", "chainId", "hostTime", "release", "pageSize",
		"pageCount", "requiredKeyVersions", "auditPosition", "stateDigest",
	} {
		obj := mustBaseMap(t, base)
		delete(obj, k)
		raw, _ := json.Marshal(obj)
		if _, err := ParseBaseManifest(raw); !errors.Is(err, ErrManifest) {
			t.Errorf("missing %q: err = %v, want ErrManifest", k, err)
		}
	}

	// Unknown top-level field.
	obj := mustBaseMap(t, base)
	obj["extra"] = 1
	raw, _ := json.Marshal(obj)
	if _, err := ParseBaseManifest(raw); !errors.Is(err, ErrManifest) {
		t.Errorf("unknown top-level key: err = %v, want ErrManifest", err)
	}

	// Duplicate top-level key.
	validRaw, _ := MarshalBaseManifest(base)
	dupRaw := append([]byte(`{"installationId":"inst_other",`), validRaw[1:]...)
	if _, err := ParseBaseManifest(dupRaw); !errors.Is(err, ErrManifest) {
		t.Errorf("duplicate top-level key: err = %v, want ErrManifest", err)
	}

	// Trailing data, non-objects, empty, oversized.
	for _, bad := range [][]byte{
		nil,
		[]byte(""),
		[]byte("null"),
		[]byte("[]"),
		append(bytes.Clone(validRaw), []byte(" {}")...),
		append(bytes.Clone(validRaw), []byte(" 1")...),
		bytes.Repeat([]byte(" "), MaxManifestBytes+1),
	} {
		if _, err := ParseBaseManifest(bad); !errors.Is(err, ErrManifest) {
			t.Errorf("ParseBaseManifest(%d bytes) err = %v, want ErrManifest", len(bad), err)
		}
	}

	mutators := []struct {
		name string
		edit func(map[string]any)
	}{
		{"bad installationId prefix", func(o map[string]any) { o["installationId"] = "other_1" }},
		{"empty installationId", func(o map[string]any) { o["installationId"] = "inst_" }},
		{"zero chainId", func(o map[string]any) { o["chainId"] = strings.Repeat("0", 32) }},
		{"uppercase chainId", func(o map[string]any) { o["chainId"] = strings.ToUpper(base.ChainID.String()) }},
		{"failedChainId null", func(o map[string]any) { o["failedChainId"] = nil }},
		{"failedChainId empty", func(o map[string]any) { o["failedChainId"] = "" }},
		{"failedChainId zero", func(o map[string]any) { o["failedChainId"] = strings.Repeat("0", 32) }},
		{"failedChainId equals chainId", func(o map[string]any) { o["failedChainId"] = base.ChainID.String() }},
		{"hostTime offset not Z", func(o map[string]any) { o["hostTime"] = "2026-12-07T22:00:00+00:00" }},
		{"hostTime non-leap feb 29", func(o map[string]any) { o["hostTime"] = "2025-02-29T00:00:00Z" }},
		{"release missing version", func(o map[string]any) { o["release"] = map[string]any{"apiMajor": 1, "databaseSchema": 1} }},
		{"release empty version", func(o map[string]any) {
			o["release"] = map[string]any{"version": "", "apiMajor": 1, "databaseSchema": 1}
		}},
		{"release extra key", func(o map[string]any) {
			o["release"] = map[string]any{"version": "1", "apiMajor": 1, "databaseSchema": 1, "x": 1}
		}},
		{"release apiMajor zero", func(o map[string]any) {
			o["release"] = map[string]any{"version": "1", "apiMajor": 0, "databaseSchema": 1}
		}},
		{"release schema zero", func(o map[string]any) {
			o["release"] = map[string]any{"version": "1", "apiMajor": 1, "databaseSchema": 0}
		}},
		{"pageSize not power of 2", func(o map[string]any) { o["pageSize"] = 4097 }},
		{"pageSize too small", func(o map[string]any) { o["pageSize"] = 256 }},
		{"pageCount negative", func(o map[string]any) { o["pageCount"] = -1 }},
		{"pageCount float", func(o map[string]any) { o["pageCount"] = 1.5 }},
		{"pageCount exceeds MaxPlaintextBytes", func(o map[string]any) {
			o["pageSize"] = 65536
			o["pageCount"] = uint64(MaxPlaintextBytes/65536) + 1
		}},
		{"requiredKeyVersions empty", func(o map[string]any) { o["requiredKeyVersions"] = []int{} }},
		{"requiredKeyVersions zero", func(o map[string]any) { o["requiredKeyVersions"] = []int{0} }},
		{"requiredKeyVersions duplicate", func(o map[string]any) { o["requiredKeyVersions"] = []int{1, 1} }},
		{"requiredKeyVersions null", func(o map[string]any) { o["requiredKeyVersions"] = nil }},
		{"auditPosition extra key", func(o map[string]any) {
			o["auditPosition"] = map[string]any{"eventOrder": 1, "eventId": "evt_1", "x": 1}
		}},
		{"auditPosition zero with non-empty id", func(o map[string]any) {
			o["auditPosition"] = map[string]any{"eventOrder": 0, "eventId": "evt_1"}
		}},
		{"auditPosition positive with empty id", func(o map[string]any) {
			o["auditPosition"] = map[string]any{"eventOrder": 1, "eventId": ""}
		}},
		{"auditPosition negative", func(o map[string]any) {
			o["auditPosition"] = map[string]any{"eventOrder": -1, "eventId": "evt_1"}
		}},
		{"stateDigest zero", func(o map[string]any) { o["stateDigest"] = strings.Repeat("0", 64) }},
	}
	for _, tc := range mutators {
		t.Run(tc.name, func(t *testing.T) {
			o := mustBaseMap(t, base)
			tc.edit(o)
			b, _ := json.Marshal(o)
			if _, err := ParseBaseManifest(b); !errors.Is(err, ErrManifest) {
				t.Errorf("case %q: err = %v, want ErrManifest", tc.name, err)
			}
		})
	}

	// Raw JSON numeric edge cases: float 1.0, scientific notation 1e2, leading zero 01.
	for _, badNum := range []string{"4096.0", "4096e0", "04096", `"4096"`} {
		replaced := bytes.Replace(validRaw, []byte(`"pageSize":4096`), []byte(`"pageSize":`+badNum), 1)
		if _, err := ParseBaseManifest(replaced); !errors.Is(err, ErrManifest) {
			t.Errorf("pageSize=%s: err = %v, want ErrManifest", badNum, err)
		}
	}

	// MarshalBaseManifest rejects invalid struct and oversized manifest.
	badStruct := sampleBaseManifest()
	badStruct.PageSize = 3000
	if _, err := MarshalBaseManifest(badStruct); !errors.Is(err, ErrManifest) {
		t.Errorf("MarshalBaseManifest invalid struct: err = %v, want ErrManifest", err)
	}
	huge := sampleBaseManifest()
	huge.InstallationID = "inst_" + strings.Repeat("a", MaxManifestBytes)
	if _, err := MarshalBaseManifest(huge); !errors.Is(err, ErrManifest) {
		t.Errorf("MarshalBaseManifest oversized: err = %v, want ErrManifest", err)
	}
}

func TestSegmentManifestRejections(t *testing.T) {
	seg := sampleSegmentManifest()

	// Missing every required field (written literally, independent of production list).
	for _, k := range []string{
		"installationId", "chainId", "seq", "prevSha256", "hostTime",
		"commits", "pageCount", "changedPages", "requiredKeyVersions",
		"auditPosition", "stateDigest",
	} {
		obj := mustSegMap(t, seg)
		delete(obj, k)
		raw, _ := json.Marshal(obj)
		if _, err := ParseSegmentManifest(raw); !errors.Is(err, ErrManifest) {
			t.Errorf("missing %q: err = %v, want ErrManifest", k, err)
		}
	}

	// Unknown field (including failedChainId which belongs only on BaseManifest).
	for _, extraKey := range []string{"extra", "failedChainId"} {
		obj := mustSegMap(t, seg)
		obj[extraKey] = seedChainID("other").String()
		raw, _ := json.Marshal(obj)
		if _, err := ParseSegmentManifest(raw); !errors.Is(err, ErrManifest) {
			t.Errorf("unknown key %q: err = %v, want ErrManifest", extraKey, err)
		}
	}

	// Duplicate key inside nested auditPosition.
	validRaw, _ := MarshalSegmentManifest(seg)
	dupAudit := bytes.Replace(validRaw, []byte(`"eventOrder":49`), []byte(`"eventOrder":49,"eventOrder":49`), 1)
	if _, err := ParseSegmentManifest(dupAudit); !errors.Is(err, ErrManifest) {
		t.Errorf("duplicate nested auditPosition key: err = %v, want ErrManifest", err)
	}

	// uint64 overflow on seq.
	overflowSeq := bytes.Replace(validRaw, []byte(`"seq":1`), []byte(`"seq":18446744073709551616`), 1)
	if _, err := ParseSegmentManifest(overflowSeq); !errors.Is(err, ErrManifest) {
		t.Errorf("seq uint64 overflow: err = %v, want ErrManifest", err)
	}

	mutators := []struct {
		name string
		edit func(map[string]any)
	}{
		{"seq zero", func(o map[string]any) { o["seq"] = 0 }},
		{"seq negative", func(o map[string]any) { o["seq"] = -1 }},
		{"prevSha256 zero", func(o map[string]any) { o["prevSha256"] = strings.Repeat("0", 64) }},
		{"prevSha256 uppercase", func(o map[string]any) { o["prevSha256"] = strings.ToUpper(seg.PrevSHA256.String()) }},
		{"commits negative", func(o map[string]any) { o["commits"] = -1 }},
		{"commits zero with changedPages positive", func(o map[string]any) {
			o["commits"] = 0
			o["changedPages"] = 1
		}},
		{"changedPages negative", func(o map[string]any) { o["changedPages"] = -1 }},
		{"changedPages exceeds pageCount", func(o map[string]any) {
			o["pageCount"] = 10
			o["changedPages"] = 11
		}},
		{"stateDigest zero", func(o map[string]any) { o["stateDigest"] = strings.Repeat("0", 64) }},
		{"auditPosition mismatch zero/non-empty", func(o map[string]any) {
			o["auditPosition"] = map[string]any{"eventOrder": 0, "eventId": "evt_1"}
		}},
	}
	for _, tc := range mutators {
		t.Run(tc.name, func(t *testing.T) {
			o := mustSegMap(t, seg)
			tc.edit(o)
			b, _ := json.Marshal(o)
			if _, err := ParseSegmentManifest(b); !errors.Is(err, ErrManifest) {
				t.Errorf("case %q: err = %v, want ErrManifest", tc.name, err)
			}
		})
	}

	// MarshalSegmentManifest rejects seq=0 and commits=0 with changedPages=1.
	bad := sampleSegmentManifest()
	bad.Seq = 0
	if _, err := MarshalSegmentManifest(bad); !errors.Is(err, ErrManifest) {
		t.Errorf("MarshalSegmentManifest seq=0: err = %v, want ErrManifest", err)
	}
	badHeartbeat := sampleSegmentManifest()
	badHeartbeat.Commits = 0
	badHeartbeat.ChangedPages = 1
	if _, err := MarshalSegmentManifest(badHeartbeat); !errors.Is(err, ErrManifest) {
		t.Errorf("MarshalSegmentManifest commits=0 changedPages=1: err = %v, want ErrManifest", err)
	}
}
