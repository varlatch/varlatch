// SPDX-License-Identifier: Apache-2.0

package replica_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

const (
	testCred   = "vlrc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testChainA = "11111111111111111111111111111111"
	testChainB = "22222222222222222222222222222222"
	testSHA    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testMD5    = "XrY7u+Ae7tCTyyK7j1rNww=="
	testTS     = "2026-12-09T12:00:00.000Z"
	testPutURL = "https://storage.example.test/obj?sig=secret_put_sig_999"
	testGetURL = "https://storage.example.test/obj?sig=secret_get_sig_999"
)

func TestStrictDecodingAllFiveRoutes(t *testing.T) {
	t.Run("enrol", func(t *testing.T) {
		good := `{"replicationCredential":"` + testCred + `","installationRef":"hbi_abc123","generation":1}`
		got, err := replica.DecodeEnrolResponse([]byte(good))
		if err != nil || got.Generation != 1 || got.ReplicationCredential != testCred || got.InstallationRef != "hbi_abc123" {
			t.Fatalf("valid enrol failed: got=%+v err=%v", got, err)
		}
		badCases := map[string]string{
			"unknown_field": `{"replicationCredential":"` + testCred + `","installationRef":"hbi_abc123","generation":1,"extra":true}`,
			"wrong_case":    `{"ReplicationCredential":"` + testCred + `","installationRef":"hbi_abc123","generation":1}`,
			"duplicate_key": `{"replicationCredential":"` + testCred + `","replicationCredential":"` + testCred + `","installationRef":"hbi_abc123","generation":1}`,
			"null_value":    `{"replicationCredential":null,"installationRef":"hbi_abc123","generation":1}`,
			"trailing_data": good + ` {}`,
			"float_gen":     `{"replicationCredential":"` + testCred + `","installationRef":"hbi_abc123","generation":1.0}`,
			"zero_gen":      `{"replicationCredential":"` + testCred + `","installationRef":"hbi_abc123","generation":0}`,
			"bad_cred":      `{"replicationCredential":"vlbd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","installationRef":"hbi_abc123","generation":1}`,
			"missing_field": `{"replicationCredential":"` + testCred + `","generation":1}`,
			"invalid_utf8":  "{\"replicationCredential\":\"\xff\",\"installationRef\":\"hbi_abc123\",\"generation\":1}",
		}
		for name, raw := range badCases {
			if _, err := replica.DecodeEnrolResponse([]byte(raw)); err == nil {
				t.Errorf("enrol %s: unexpectedly accepted", name)
			}
		}
	})

	t.Run("issue_put_and_already_recorded", func(t *testing.T) {
		goodPut := `{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-md5":"` + testMD5 + `"},"embeddedRecorded":true,"warning":"past_due"}`
		got, err := replica.DecodeIssueObjectResponse([]byte(goodPut))
		if err != nil || got.Outcome != replica.OutcomePut || !got.EmbeddedRecorded || got.Warning != replica.WarningPastDue {
			t.Fatalf("valid issue put failed: got=%+v err=%v", got, err)
		}
		goodRec := `{"outcome":"already_recorded","versionId":"v1","recordedAt":"` + testTS + `"}`
		got2, err := replica.DecodeIssueObjectResponse([]byte(goodRec))
		if err != nil || got2.Outcome != replica.OutcomeAlreadyRecorded || got2.VersionID != "v1" {
			t.Fatalf("valid issue already_recorded failed: got=%+v err=%v", got2, err)
		}
		badCases := map[string]string{
			"unknown_top":        `{"outcome":"already_recorded","versionId":"v1","recordedAt":"` + testTS + `","extra":1}`,
			"unknown_header":     `{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-md5":"` + testMD5 + `","x-extra":"1"}}`,
			"wrong_case_header":  `{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"Content-Length":"1024","content-md5":"` + testMD5 + `"}}`,
			"dup_header":         `{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-length":"1024","content-md5":"` + testMD5 + `"}}`,
			"null_optional":      `{"outcome":"already_recorded","versionId":"v1","recordedAt":"` + testTS + `","warning":null}`,
			"trailing_data":      goodRec + ` 123`,
			"http_url":           `{"outcome":"put","uploadUrl":"http://storage.example.test/x","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-md5":"` + testMD5 + `"}}`,
			"userinfo_url":       `{"outcome":"put","uploadUrl":"https://user:pass@storage.example.test/x","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-md5":"` + testMD5 + `"}}`,
			"mixed_outcome_keys": `{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-md5":"` + testMD5 + `"},"versionId":"v1"}`,
			"bad_warning":        `{"outcome":"already_recorded","versionId":"v1","recordedAt":"` + testTS + `","warning":"other"}`,
			"bad_md5":            `{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"1024","content-md5":"not-md5"}}`,
		}
		for name, raw := range badCases {
			if _, err := replica.DecodeIssueObjectResponse([]byte(raw)); err == nil {
				t.Errorf("issue %s: unexpectedly accepted", name)
			}
		}
	})

	t.Run("record", func(t *testing.T) {
		good := `{"outcome":"recorded","versionId":"v1","recordedAt":"` + testTS + `","warning":"past_due"}`
		got, err := replica.DecodeRecordObjectResponse([]byte(good))
		if err != nil || got.Outcome != replica.OutcomeRecorded || got.Warning != replica.WarningPastDue {
			t.Fatalf("valid record failed: got=%+v err=%v", got, err)
		}
		badCases := map[string]string{
			"unknown_field": `{"outcome":"recorded","versionId":"v1","recordedAt":"` + testTS + `","foo":"bar"}`,
			"wrong_case":    `{"Outcome":"recorded","versionId":"v1","recordedAt":"` + testTS + `"}`,
			"dup_key":       `{"outcome":"recorded","outcome":"recorded","versionId":"v1","recordedAt":"` + testTS + `"}`,
			"null_warning":  `{"outcome":"recorded","versionId":"v1","recordedAt":"` + testTS + `","warning":null}`,
			"trailing":      good + `[]`,
			"bad_outcome":   `{"outcome":"put","versionId":"v1","recordedAt":"` + testTS + `"}`,
			"bad_ts":        `{"outcome":"recorded","versionId":"v1","recordedAt":"2026-12-09T12:00:00Z"}`,
		}
		for name, raw := range badCases {
			if _, err := replica.DecodeRecordObjectResponse([]byte(raw)); err == nil {
				t.Errorf("record %s: unexpectedly accepted", name)
			}
		}
	})

	t.Run("list", func(t *testing.T) {
		good := `{"forkState":true,"chains":[{"chainId":"` + testChainA + `","status":"superseded","supersededBy":"` + testChainB + `","retentionEndsAt":"` + testTS + `","highestSeq":1,"objects":[{"seq":0,"kind":"base","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","versionId":"v0","recordedAt":"` + testTS + `"}]}],"nextCursor":"abc"}`
		got, err := replica.DecodeListResponse([]byte(good))
		if err != nil || !got.ForkState || len(got.Chains) != 1 || got.NextCursor != "abc" {
			t.Fatalf("valid list failed: got=%+v err=%v", got, err)
		}
		badCases := map[string]string{
			"unknown_top":        `{"forkState":false,"chains":[],"extra":1}`,
			"unknown_chain_key":  `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","highestSeq":0,"objects":[],"extra":1}]}`,
			"unknown_obj_key":    `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","highestSeq":0,"objects":[{"seq":0,"kind":"base","paddedBytes":1,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","versionId":"v0","recordedAt":"` + testTS + `","x":1}]}]}`,
			"dup_nested_key":     `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","chainId":"` + testChainA + `","status":"open","highestSeq":0,"objects":[]}]}`,
			"null_chains":        `{"forkState":false,"chains":null}`,
			"null_chain_elem":    `{"forkState":false,"chains":[null]}`,
			"null_cursor":        `{"forkState":false,"chains":[],"nextCursor":null}`,
			"missing_highestSeq": `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","objects":[]}]}`,
			"open_supersededBy":  `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","supersededBy":"` + testChainB + `","highestSeq":0,"objects":[]}]}`,
			"base_seq_nonzero":   `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","highestSeq":1,"objects":[{"seq":1,"kind":"base","paddedBytes":1,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","versionId":"v1","recordedAt":"` + testTS + `"}]}]}`,
			"trailing":           `{"forkState":false,"chains":[]} trailing`,
		}
		for name, raw := range badCases {
			if _, err := replica.DecodeListResponse([]byte(raw)); err == nil {
				t.Errorf("list %s: unexpectedly accepted", name)
			}
		}
	})

	t.Run("download", func(t *testing.T) {
		good := `{"downloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`
		got, err := replica.DecodeDownloadObjectResponse([]byte(good))
		if err != nil || got.DownloadURL != testGetURL || got.PaddedBytes != 4096 {
			t.Fatalf("valid download failed: got=%+v err=%v", got, err)
		}
		badCases := map[string]string{
			"unknown":   `{"downloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","x":1}`,
			"wrongcase": `{"DownloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`,
			"dup":       `{"downloadUrl":"` + testGetURL + `","downloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`,
			"null":      `{"downloadUrl":null,"expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`,
			"trailing":  good + ` {}`,
			"http_url":  `{"downloadUrl":"http://storage.example.test/x","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`,
			"zero_size": `{"downloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":0,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`,
		}
		for name, raw := range badCases {
			if _, err := replica.DecodeDownloadObjectResponse([]byte(raw)); err == nil {
				t.Errorf("download %s: unexpectedly accepted", name)
			}
		}
	})
}

func TestClassifyErrorAndRetryAfterContract(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	hdr := func(vals ...string) http.Header {
		h := http.Header{}
		for _, v := range vals {
			h.Add("Retry-After", v)
		}
		return h
	}
	env := func(code, details string) []byte {
		if details != "" {
			return []byte(`{"error":{"code":"` + code + `","message":"secret-msg-never-in-Error","requestId":"req_1","details":` + details + `}}`)
		}
		return []byte(`{"error":{"code":"` + code + `","message":"secret-msg-never-in-Error","requestId":"req_1"}}`)
	}

	cases := []struct {
		name      string
		status    int
		header    http.Header
		body      []byte
		wantKind  replica.WireErrorKind
		wantCode  replica.WireCode
		wantWait  time.Duration
		wantReas  string
		wantCut   string
		wantField string
	}{
		{"429_seconds", 429, hdr("45"), env("RATE_LIMITED", ""), replica.ErrKindWire, replica.CodeRateLimited, 45 * time.Second, "", "", ""},
		{"429_clamped_low", 429, hdr("0"), env("RATE_LIMITED", ""), replica.ErrKindWire, replica.CodeRateLimited, time.Second, "", "", ""},
		{"429_clamped_high_24h", 429, hdr("200000"), env("RATE_LIMITED", ""), replica.ErrKindWire, replica.CodeRateLimited, 24 * time.Hour, "", "", ""},
		{"429_huge_saturates_b3", 429, hdr("10000000000"), env("RATE_LIMITED", ""), replica.ErrKindWire, replica.CodeRateLimited, 24 * time.Hour, "", "", ""},
		{"429_http_date", 429, hdr(now.Add(90 * time.Second).Format(http.TimeFormat)), env("RATE_LIMITED", ""), replica.ErrKindWire, replica.CodeRateLimited, 90 * time.Second, "", "", ""},
		{"429_multiple_headers_ignored", 429, hdr("10", "20"), env("RATE_LIMITED", ""), replica.ErrKindWire, replica.CodeRateLimited, 0, "", "", ""},
		{"503_hold_no_reason_parsed", 503, hdr("42"), env("MAINTENANCE", ""), replica.ErrKindWire, replica.CodeMaintenance, 42 * time.Second, "", "", ""},
		{"503_no_reason_clamped_300s_decision5", 503, hdr("999"), env("MAINTENANCE", ""), replica.ErrKindWire, replica.CodeMaintenance, 300 * time.Second, "", "", ""},
		{"503_hold_huge_saturates_b3", 503, hdr("10000000000"), env("MAINTENANCE", ""), replica.ErrKindWire, replica.CodeMaintenance, 300 * time.Second, "", "", ""},
		{"503_no_reason_missing_header_is_zero", 503, nil, env("MAINTENANCE", ""), replica.ErrKindWire, replica.CodeMaintenance, 0, "", "", ""},
		{"503_brake_ignores_retry_after", 503, hdr("120"), env("MAINTENANCE", `{"reason":"brake"}`), replica.ErrKindWire, replica.CodeMaintenance, 0, replica.ReasonBrake, "", ""},
		{"503_pressure_ignores_retry_after", 503, hdr("120"), env("MAINTENANCE", `{"reason":"pressure"}`), replica.ErrKindWire, replica.CodeMaintenance, 0, replica.ReasonPressure, "", ""},
		{"503_unknown_reason_becomes_other_and_ignores_retry_after_b4", 503, hdr("120"), env("MAINTENANCE", `{"reason":"`+testCred+`"}`), replica.ErrKindWire, replica.CodeMaintenance, 0, replica.ReasonOther, "", ""},
		{"403_unknown_reason_sanitized_b4", 403, nil, env("NOT_ENTITLED", `{"reason":"sig=secret_put_sig_999"}`), replica.ErrKindWire, replica.CodeNotEntitled, 0, replica.ReasonOther, "", ""},
		{"400_bad_field_dropped_b4", 400, nil, env("VALIDATION_FAILED", `{"field":"sig=secret_put_sig_999"}`), replica.ErrKindWire, replica.CodeValidationFailed, 0, "", "", ""},
		{"400_valid_dotted_field_kept_b4", 400, nil, env("VALIDATION_FAILED", `{"field":"embeddedRecord.versionId"}`), replica.ErrKindWire, replica.CodeValidationFailed, 0, "", "", "embeddedRecord.versionId"},
		{"403_quota_ignores_retry_after", 403, hdr("60"), env("NOT_ENTITLED", `{"reason":"replica_quota"}`), replica.ErrKindWire, replica.CodeNotEntitled, 0, replica.ReasonReplicaQuota, "", ""},
		{"403_cutoff_ignores_retry_after", 403, hdr("60"), env("NOT_ENTITLED", `{"cutoff":"`+testTS+`","reason":"decommissioned"}`), replica.ErrKindWire, replica.CodeNotEntitled, 0, replica.ReasonDecommissioned, testTS, ""},
		{"409_superseded_ignores_retry_after", 409, hdr("60"), env("CHAIN_SUPERSEDED", ""), replica.ErrKindWire, replica.CodeChainSuperseded, 0, "", "", ""},
		{"400_validation_field", 400, hdr("60"), env("VALIDATION_FAILED", `{"field":"versionId"}`), replica.ErrKindWire, replica.CodeValidationFailed, 0, "", "", "versionId"},
		{"500_internal_ignores_retry_after", 500, hdr("60"), env("INTERNAL", ""), replica.ErrKindWire, replica.CodeInternal, 0, "", "", ""},
		{"302_redirect_refused", 302, hdr("60"), nil, replica.ErrKindTransport, "", 0, "redirect refused", "", ""},
		{"status_code_mismatch", 500, nil, env("RATE_LIMITED", ""), replica.ErrKindMalformed, "", 0, "error code does not match HTTP status", "", ""},
		{"empty_details_rejected", 403, nil, env("NOT_ENTITLED", `{}`), replica.ErrKindTransport, "", 0, "non-envelope error response", "", ""},
		{"non_envelope_503_clamped_300s", 503, hdr("600"), []byte("<html>503</html>"), replica.ErrKindTransport, "", 300 * time.Second, "non-envelope error response", "", ""},
		{"non_envelope_429_clamped_24h", 429, hdr("100000"), []byte("rate limit"), replica.ErrKindTransport, "", 24 * time.Hour, "non-envelope error response", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			we := replica.ClassifyErrorResponse(replica.RouteObjects, tc.status, tc.header, tc.body, now)
			if we.Kind != tc.wantKind || we.Code != tc.wantCode || we.RetryAfter != tc.wantWait || we.Reason != tc.wantReas || we.Cutoff != tc.wantCut || we.Field != tc.wantField {
				t.Fatalf("got %+v, want kind=%v code=%q wait=%v reason=%q cutoff=%q field=%q", we, tc.wantKind, tc.wantCode, tc.wantWait, tc.wantReas, tc.wantCut, tc.wantField)
			}
			if strings.Contains(we.Error(), "secret-msg-never-in-Error") || strings.Contains(we.Error(), testCred) || strings.Contains(we.Error(), "secret_put_sig_999") {
				t.Fatalf("WireError.Error() leaked server text: %q", we.Error())
			}
		})
	}
}

func TestClientUploadMD5AndSecretNonLeakage(t *testing.T) {
	payload := []byte("replica-test-body-bytes")
	sumMD5 := md5.Sum(payload)
	goodMD5 := base64.StdEncoding.EncodeToString(sumMD5[:])
	badMD5Bytes := md5.Sum([]byte("different-bytes"))
	badMD5 := base64.StdEncoding.EncodeToString(badMD5Bytes[:])
	sumSHA := sha256.Sum256(payload)
	cid, _ := replica.ParseChainID(testChainA)

	putsSeen := 0
	var observedDate time.Time
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", "Wed, 09 Dec 2026 12:34:56 GMT")
		switch r.URL.Path {
		case "/v1/replica/objects":
			// Return uploadHeaders with mismatched content-md5.
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"outcome":"put","uploadUrl":"`+r.Header.Get("X-Test-Upload")+`","expiresAt":"`+testTS+`","uploadHeaders":{"content-length":"`+`23`+`","content-md5":"`+badMD5+`"}}`)
		case "/storage/put":
			putsSeen++
			w.Header().Set("x-amz-version-id", "v1")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"code":"INTERNAL","message":"token=`+testCred+` url=`+testPutURL+`","requestId":"req_leak"}}`)
		}
	}))
	defer srv.Close()

	// Wrap transport to inject uploadUrl pointing to srv.URL/storage/put.
	base := srv.Client()
	doer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("X-Test-Upload", srv.URL+"/storage/put?sig=supersecret")
		return base.Do(r)
	})
	cl, err := replica.NewClient(replica.Client{
		Endpoint: srv.URL,
		Control:  doer,
		Storage:  base,
		OnDate:   func(ts time.Time) { observedDate = ts },
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1. IssueObject refuses uploadHeaders with mismatched content-md5.
	_, err = cl.IssueObject(context.Background(), testCred, replica.IssueObjectRequest{
		InstallationID: "inst_1", ChainID: cid, Kind: "base", Seq: 0,
		PaddedBytes: int64(len(payload)), SHA256: replica.Digest(sumSHA), ContentMD5: goodMD5,
	})
	var we *replica.WireError
	if !errors.As(err, &we) || we.Kind != replica.ErrKindMalformed {
		t.Fatalf("IssueObject with mismatched content-md5: got err=%v, want ErrKindMalformed", err)
	}
	if observedDate.IsZero() {
		t.Fatal("OnDate was not called on 200 response")
	}

	// 2. UploadObject refuses payload whose MD5 does not match contentMD5 before sending any byte (ErrKindNotSent).
	_, err = cl.UploadObject(context.Background(), srv.URL+"/storage/put?sig=supersecret",
		map[string]string{"content-length": "23", "content-md5": badMD5},
		bytes.NewReader(payload), int64(len(payload)), badMD5)
	if !replica.IsNotSent(err) || !errors.As(err, &we) || we.Kind != replica.ErrKindNotSent {
		t.Fatalf("UploadObject with mismatched MD5: got err=%v, want ErrKindNotSent", err)
	}
	if putsSeen != 0 {
		t.Fatalf("UploadObject sent %d PUT requests despite MD5 mismatch", putsSeen)
	}

	// 2b. A 200 PUT with missing x-amz-version-id returns ErrKindMalformed (distinct from ErrKindNotSent).
	noVerSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer noVerSrv.Close()
	clNoVer, _ := replica.NewClient(replica.Client{Endpoint: noVerSrv.URL, Control: noVerSrv.Client(), Storage: noVerSrv.Client()})
	_, err = clNoVer.UploadObject(context.Background(), noVerSrv.URL+"/put",
		map[string]string{"content-length": "23", "content-md5": goodMD5},
		bytes.NewReader(payload), int64(len(payload)), goodMD5)
	if replica.IsNotSent(err) || !errors.As(err, &we) || we.Kind != replica.ErrKindMalformed {
		t.Fatalf("UploadObject missing x-amz-version-id: got err=%v, want ErrKindMalformed (not NotSent)", err)
	}

	// 3. Error text never leaks credential, presigned URL query, or server message.
	_, err = cl.List(context.Background(), testCred, 10, "")
	if err == nil {
		t.Fatal("List unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), testCred) || strings.Contains(err.Error(), "secret_put_sig_999") {
		t.Fatalf("WireError leaked secret in Error(): %q", err.Error())
	}
}

func TestWireIntegerCap2Pow53Minus1(t *testing.T) {
	// 9007199254740992 (2^53) must be rejected on every wire integer field,
	// while 9007199254740991 (2^53 - 1) is accepted.
	const over = "9007199254740992"
	const atMax = "9007199254740991"

	if _, err := replica.DecodeEnrolResponse([]byte(`{"replicationCredential":"` + testCred + `","installationRef":"hbi_1","generation":` + over + `}`)); err == nil {
		t.Fatal("DecodeEnrolResponse accepted generation=2^53")
	}
	if _, err := replica.DecodeEnrolResponse([]byte(`{"replicationCredential":"` + testCred + `","installationRef":"hbi_1","generation":` + atMax + `}`)); err != nil {
		t.Fatalf("DecodeEnrolResponse rejected generation=2^53-1: %v", err)
	}
	if _, err := replica.DecodeDownloadObjectResponse([]byte(`{"downloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":` + over + `,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`)); err == nil {
		t.Fatal("DecodeDownloadObjectResponse accepted paddedBytes=2^53")
	}
	if _, err := replica.DecodeDownloadObjectResponse([]byte(`{"downloadUrl":"` + testGetURL + `","expiresAt":"` + testTS + `","versionId":"v1","paddedBytes":` + atMax + `,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `"}`)); err != nil {
		t.Fatalf("DecodeDownloadObjectResponse rejected paddedBytes=2^53-1: %v", err)
	}
	if _, err := replica.DecodeIssueObjectResponse([]byte(`{"outcome":"put","uploadUrl":"` + testPutURL + `","expiresAt":"` + testTS + `","uploadHeaders":{"content-length":"` + over + `","content-md5":"` + testMD5 + `"}}`)); err == nil {
		t.Fatal("DecodeIssueObjectResponse accepted content-length=2^53")
	}
	for name, body := range map[string]string{
		"list_highestSeq":  `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","highestSeq":` + over + `,"objects":[{"seq":0,"kind":"base","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","versionId":"v0","recordedAt":"` + testTS + `"}]}]}`,
		"list_obj_seq":     `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","highestSeq":1,"objects":[{"seq":` + over + `,"kind":"segment","paddedBytes":4096,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","versionId":"v1","recordedAt":"` + testTS + `"}]}]}`,
		"list_paddedBytes": `{"forkState":false,"chains":[{"chainId":"` + testChainA + `","status":"open","highestSeq":0,"objects":[{"seq":0,"kind":"base","paddedBytes":` + over + `,"sha256":"` + testSHA + `","contentMd5":"` + testMD5 + `","versionId":"v0","recordedAt":"` + testTS + `"}]}]}`,
	} {
		if _, err := replica.DecodeListResponse([]byte(body)); err == nil {
			t.Fatalf("DecodeListResponse(%s) accepted 2^53", name)
		}
	}
}

func TestStorageTransferDeadlineStallAndExactSize(t *testing.T) {
	// B1a: verify per-call deadline = 10m + 1s per 256 KiB on UploadObject and DownloadTo.
	if got := replica.TransferDeadline(256 << 20); got != 10*time.Minute+1024*time.Second {
		t.Fatalf("TransferDeadline(256 MiB) = %v, want 10m+1024s", got)
	}
	payload := []byte("0123456789abcdef")
	m := md5.Sum(payload)
	md5B64 := base64.StdEncoding.EncodeToString(m[:])
	sh := sha256.Sum256(payload)

	var seenUpDL, seenDownDL time.Duration
	doerCheck := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		dl, ok := r.Context().Deadline()
		if !ok {
			t.Fatalf("%s request had no context deadline", r.Method)
		}
		rem := time.Until(dl)
		if r.Method == http.MethodPut {
			seenUpDL = rem
			return &http.Response{StatusCode: 200, Header: http.Header{"X-Amz-Version-Id": {"v1"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		seenDownDL = rem
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(payload))}, nil
	})
	cl, err := replica.NewClient(replica.Client{Endpoint: "https://cloud.example.test", Control: doerCheck, Storage: doerCheck})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.UploadObject(context.Background(), testPutURL, map[string]string{"content-length": "16", "content-md5": md5B64}, bytes.NewReader(payload), 16, md5B64); err != nil {
		t.Fatalf("UploadObject deadline check: %v", err)
	}
	var dst bytes.Buffer
	if err := cl.DownloadTo(context.Background(), testGetURL, &dst, 16, replica.Digest(sh), md5B64); err != nil {
		t.Fatalf("DownloadTo deadline check: %v", err)
	}
	if seenUpDL < 9*time.Minute || seenUpDL > 11*time.Minute || seenDownDL < 9*time.Minute || seenDownDL > 11*time.Minute {
		t.Fatalf("per-call deadlines out of expected 10m range: up=%v down=%v", seenUpDL, seenDownDL)
	}

	// Fake-clock 60s zero-byte stall watcher aborts stalled UploadObject and DownloadTo without sleeping 60s.
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	advance := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	tickCh := make(chan time.Time, 4)
	stallDoer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPut {
			// Stall without reading body until context is cancelled by stall watcher.
			go func() {
				advance(61 * time.Second)
				tickCh <- getNow()
			}()
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		// GET returns 200 with a body whose Read stalls until context is cancelled (after w.touch()).
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &stallingBody{
			ctx: r.Context(),
			onRead: func() {
				advance(61 * time.Second)
				tickCh <- getNow()
			},
		}}, nil
	})
	clStall, err := replica.NewClient(replica.Client{
		Endpoint: "https://cloud.example.test", Control: stallDoer, Storage: stallDoer,
		Now: getNow, StallTick: func(time.Duration) (<-chan time.Time, func()) { return tickCh, func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	var we *replica.WireError
	if _, err := clStall.UploadObject(context.Background(), testPutURL, map[string]string{"content-length": "16", "content-md5": md5B64}, bytes.NewReader(payload), 16, md5B64); !errors.As(err, &we) || we.Kind != replica.ErrKindTransport || !strings.Contains(we.Reason, "60 seconds") {
		t.Fatalf("stalled UploadObject = %v, want transport stall error", err)
	}
	dst.Reset()
	if err := clStall.DownloadTo(context.Background(), testGetURL, &dst, 16, replica.Digest(sh), md5B64); !errors.As(err, &we) || we.Kind != replica.ErrKindTransport || !strings.Contains(we.Reason, "60 seconds") {
		t.Fatalf("stalled DownloadTo = %v, want transport stall error", err)
	}

	// DownloadTo stops writing to dst at expectedSize and rejects 1 extra byte.
	extraBody := append(append([]byte{}, payload...), 'X')
	extraDoer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(extraBody))}, nil
	})
	clExtra, _ := replica.NewClient(replica.Client{Endpoint: "https://cloud.example.test", Control: extraDoer, Storage: extraDoer})
	dst.Reset()
	if err := clExtra.DownloadTo(context.Background(), testGetURL, &dst, 16, replica.Digest(sh), md5B64); !errors.As(err, &we) || we.Kind != replica.ErrKindMalformed {
		t.Fatalf("DownloadTo with 1 extra byte = %v, want ErrKindMalformed", err)
	}
	if dst.Len() != 16 {
		t.Fatalf("DownloadTo wrote %d bytes to dst on oversized response, want at most 16", dst.Len())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

type stallingBody struct {
	ctx    context.Context
	once   sync.Once
	onRead func()
}

func (s *stallingBody) Read([]byte) (int, error) {
	s.once.Do(s.onRead)
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}
func (s *stallingBody) Close() error { return nil }
