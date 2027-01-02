// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"strings"
)

// The delivery's and the recovery's answers (P3 to P10, P12, C6, C7, C9,
// L3's listing rows, L4's single-page rows, L5), generated as the others
// are (vectors_test.go). {{ts+N}} is the host's clock plus N seconds, in
// T1's form.

const (
	vecArchive = "0b3a4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
	vecSHA     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	vecMD5     = "AAAAAAAAAAAAAAAAAAAAAA=="
)

func upload(over string) string {
	if over != "" {
		return over
	}
	return `{"status":"upload","url":"https://storage.example.net/put/x?sig=s","expiresAt":"{{ts+60}}","headers":{"content-length":"24488","content-md5":"` + vecMD5 + `"},"retryWindowEndsAt":"{{ts+604800}}"}`
}

func delivered(facts string) string {
	return `{"status":"delivered","versionId":"v1","retainUntil":"{{ts+7776000}}","deliveredAt":"{{ts-5}}"` + facts + `}`
}

const facts = `,"size":24488,"sha256":"` + vecSHA + `"`

func entry(extra string) string {
	return `{"archiveId":"` + vecArchive + `","confirmed":{"versionId":"v1","size":24488,"sha256":"` + vecSHA + `","deliveredAt":"{{ts-60}}","retainUntil":"{{ts+86400}}"}` + extra + `}`
}

func generatedDelivery() []vectorFile {
	ok, bad := "accepted", "malformed"
	src := "ADR-0040"
	p3 := []vectorAnswer{
		{Name: "the upload answer", Route: "announce", Status: 200, Body: upload(""), Outcome: ok, Expect: map[string]string{"status": "upload"}},
		{Name: "headers in another case", Route: "announce", Status: 200, Body: strings.Replace(upload(""), `"content-length"`, `"Content-Length"`, 1), Outcome: ok},
		{Name: "a header named twice without case (C4)", Route: "announce", Status: 200, Body: strings.Replace(upload(""), `"content-md5":`, `"Content-Length":"1","content-md5":`, 1), Outcome: bad},
		{Name: "upload with 202 (C2)", Route: "announce", Status: 202, Body: upload(""), Outcome: bad},
		{Name: "expiresAt outside T1", Route: "announce", Status: 200, Body: strings.Replace(upload(""), `"{{ts+60}}"`, `"2026-11-30T12:00Z"`, 1), Outcome: bad},
		{Name: "url missing", Route: "announce", Status: 200, Body: strings.Replace(upload(""), `"url":"https://storage.example.net/put/x?sig=s",`, ``, 1), Outcome: bad},
	}
	p4 := []vectorAnswer{
		{Name: "pending, 202 with Retry-After", Route: "announce", Status: 202, Headers: map[string]string{"Retry-After": "5"}, Body: `{"status":"pending","retryAfterSeconds":5}`, Outcome: ok, Expect: map[string]string{"status": "pending", "wait": "5"}},
		{Name: "pending with 200 (C2)", Route: "announce", Status: 200, Body: `{"status":"pending","retryAfterSeconds":5}`, Outcome: bad},
		{Name: "Retry-After 120 beside retryAfterSeconds 5: the larger", Route: "announce", Status: 202, Headers: map[string]string{"Retry-After": "120"}, Body: `{"status":"pending","retryAfterSeconds":5}`, Outcome: ok, Expect: map[string]string{"wait": "120"}},
		{Name: "retryAfterSeconds 2.5, rounded up", Route: "announce", Status: 202, Body: `{"status":"pending","retryAfterSeconds":2.5}`, Outcome: ok, Expect: map[string]string{"wait": "3"}},
		{Name: "retryAfterSeconds 1e9, capped", Route: "announce", Status: 202, Body: `{"status":"pending","retryAfterSeconds":1e9}`, Outcome: ok, Expect: map[string]string{"wait": "86400"}},
		{Name: "retryAfterSeconds negative", Route: "announce", Status: 202, Body: `{"status":"pending","retryAfterSeconds":-1}`, Outcome: bad},
	}
	p5 := []vectorAnswer{
		{Name: "delivered at announcement", Route: "announce", Status: 200, Body: delivered(""), Outcome: ok, Expect: map[string]string{"status": "delivered"}},
		{Name: "versionId null (C9)", Route: "announce", Status: 200, Body: strings.Replace(delivered(""), `"v1"`, `null`, 1), Outcome: bad},
	}
	c6 := []vectorAnswer{
		{Name: "deliveredAt 6 minutes ahead", Route: "announce", Status: 200, Body: strings.Replace(delivered(""), `{{ts-5}}`, `{{ts+360}}`, 1), Outcome: bad},
		{Name: "deliveredAt 4 minutes ahead", Route: "announce", Status: 200, Body: strings.Replace(delivered(""), `{{ts-5}}`, `{{ts+240}}`, 1), Outcome: ok},
		{Name: "retainUntil before deliveredAt", Route: "announce", Status: 200, Body: strings.Replace(delivered(""), `{{ts+7776000}}`, `{{ts-60}}`, 1), Outcome: bad},
		{Name: "retainUntil 11 years ahead", Route: "announce", Status: 200, Body: strings.Replace(delivered(""), `{{ts+7776000}}`, `{{ts+346896000}}`, 1), Outcome: bad},
	}
	p6 := []vectorAnswer{
		{Name: "upload-again with the facts", Route: "complete", Status: 200, Body: `{"status":"upload-again","reason":"no object"` + facts + `}`, Outcome: ok, Expect: map[string]string{"status": "upload-again", "reason": "no object"}},
		{Name: "upload-again's reason is display text (D1)", Route: "complete", Status: 200, Body: `{"status":"upload-again","reason":"a\u001b[2Jb"` + facts + `}`, Outcome: ok, Expect: map[string]string{"reason": "a\uFFFD[2Jb"}},
	}
	p7 := []vectorAnswer{
		{Name: "abandoned with the facts", Route: "complete", Status: 200, Body: `{"status":"abandoned","abandonedAt":"{{ts-60}}"` + facts + `}`, Outcome: ok, Expect: map[string]string{"status": "abandoned"}},
	}
	p8 := []vectorAnswer{
		{Name: "204, no body", Route: "report", Status: 204, Body: "", Outcome: ok},
		{Name: "200 is not the report's answer", Route: "report", Status: 200, Body: `{}`, Outcome: bad},
	}
	p12 := []vectorAnswer{
		{Name: "pending with the facts", Route: "complete", Status: 202, Body: `{"status":"pending","retryAfterSeconds":5` + facts + `}`, Outcome: ok, Expect: map[string]string{"size": "24488", "sha256": vecSHA}},
		{Name: "delivered with the facts and announceId", Route: "complete", Status: 200, Body: delivered(facts + `,"announceId":"7d6c5b4a-3f2e-4d1c-8b0a-9f8e7d6c5b4a"`), Outcome: ok, Expect: map[string]string{"announceId": "7d6c5b4a-3f2e-4d1c-8b0a-9f8e7d6c5b4a"}},
		{Name: "delivered without size (C2)", Route: "complete", Status: 200, Body: delivered(`,"sha256":"` + vecSHA + `"`), Outcome: bad},
		{Name: "delivered without sha256 (C2)", Route: "complete", Status: 200, Body: delivered(`,"size":24488`), Outcome: bad},
		{Name: "an announceId out of its pattern", Route: "complete", Status: 200, Body: delivered(facts + `,"announceId":"X"`), Outcome: bad},
		{Name: "upload is not a complete answer", Route: "complete", Status: 200, Body: upload(""), Outcome: bad},
	}
	p9 := []vectorAnswer{
		{Name: "two entries, one without reported, last page", Route: "listing", Status: 200, Body: `{"archives":[` + entry(`,"reported":{"createdAt":"{{ts-120}}","release":"0.54.0"}`) + `,` + strings.Replace(entry(""), "0b3a4c5d", "1b3a4c5d", 1) + `],"nextCursor":null}`, Outcome: ok, Expect: map[string]string{"count": "2", "reported": "1"}},
		{Name: "an empty last page", Route: "listing", Status: 200, Body: `{"archives":[],"nextCursor":null}`, Outcome: ok, Expect: map[string]string{"count": "0"}},
		{Name: "nextCursor missing", Route: "listing", Status: 200, Body: `{"archives":[]}`, Outcome: bad},
		{Name: "confirmed.versionId null (C9)", Route: "listing", Status: 200, Body: `{"archives":[` + strings.Replace(entry(""), `"versionId":"v1"`, `"versionId":null`, 1) + `],"nextCursor":null}`, Outcome: bad},
	}
	l5 := []vectorAnswer{
		{Name: "reported null is dropped", Route: "listing", Status: 200, Body: `{"archives":[` + entry(`,"reported":null`) + `],"nextCursor":null}`, Outcome: ok, Expect: map[string]string{"count": "1", "reported": "0"}},
		{Name: "reported.release of 101 units is dropped", Route: "listing", Status: 200, Body: `{"archives":[` + entry(`,"reported":{"createdAt":"{{ts-120}}","release":"`+strings.Repeat("r", 101)+`"}`) + `],"nextCursor":null}`, Outcome: ok, Expect: map[string]string{"count": "1", "reported": "0"}},
		{Name: "reported.createdAt outside T1 is dropped", Route: "listing", Status: 200, Body: `{"archives":[` + entry(`,"reported":{"createdAt":"yesterday","release":"0.54.0"}`) + `],"nextCursor":null}`, Outcome: ok, Expect: map[string]string{"count": "1", "reported": "0"}},
	}
	l4 := []vectorAnswer{
		{Name: "a nextCursor of 4,097 bytes", Route: "listing", Status: 200, Body: `{"archives":[],"nextCursor":"` + strings.Repeat("c", 4097) + `"}`, Outcome: bad},
		{Name: "an archive ID twice in a page", Route: "listing", Status: 200, Body: `{"archives":[` + entry("") + `,` + entry("") + `],"nextCursor":null}`, Outcome: bad},
	}
	l3 := []vectorAnswer{
		{Name: "a listing page of exactly 1 MiB", Route: "listing", Status: 200, Body: `{"archives":[],"nextCursor":null}`, Pad: MaxListingBytes, Outcome: ok},
		{Name: "a listing page of 1 MiB + 1", Route: "listing", Status: 200, Body: `{"archives":[],"nextCursor":null}`, Pad: MaxListingBytes + 1, Outcome: bad},
		{Name: "an announce answer of 64 KiB + 1", Route: "announce", Status: 200, Body: upload(""), Pad: MaxAnswerBytes + 1, Outcome: bad},
	}
	p10 := []vectorAnswer{
		{Name: "the download answer", Route: "download", Status: 200, Body: `{"url":"https://storage.example.net/get/x?sig=s","expiresAt":"{{ts+60}}","versionId":"v1","size":24488,"sha256":"` + vecSHA + `"}`, Outcome: ok, Expect: map[string]string{"size": "24488"}},
		{Name: "size 0", Route: "download", Status: 200, Body: `{"url":"https://storage.example.net/get/x?sig=s","expiresAt":"{{ts+60}}","versionId":"v1","size":0,"sha256":"` + vecSHA + `"}`, Outcome: bad},
		{Name: "sha256 missing", Route: "download", Status: 200, Body: `{"url":"https://storage.example.net/get/x?sig=s","expiresAt":"{{ts+60}}","versionId":"v1","size":24488}`, Outcome: bad},
	}
	c7 := []vectorAnswer{
		{Name: "response headers over 16 KiB", Route: "announce", Status: 200, Headers: map[string]string{"X-Padding": strings.Repeat("h", 17<<10)}, Body: upload(""), Outcome: "retry"},
	}
	return []vectorFile{
		{Vector: "P3", Title: "Announce: upload", Source: src, Note: "{{ts+N}} is the host's clock plus N seconds", Cases: p3},
		{Vector: "P4", Title: "Pending", Source: src, Cases: p4},
		{Vector: "P5", Title: "Delivered", Source: src, Cases: p5},
		{Vector: "C6", Title: "Timestamps against the host's clock", Source: src, Cases: c6},
		{Vector: "P6", Title: "Complete: upload-again", Source: src, Cases: p6},
		{Vector: "P7", Title: "Complete: abandoned", Source: src, Cases: p7},
		{Vector: "P8", Title: "Report", Source: src, Cases: p8},
		{Vector: "P12", Title: "Complete's facts", Source: src, Cases: p12},
		{Vector: "P9", Title: "Listing", Source: src, Cases: p9},
		{Vector: "L5", Title: "reported is display only", Source: src, Cases: l5},
		{Vector: "L4", Title: "Client cursor rules (one page)", Source: src, Note: "the rules across pages are tested with a paging server", Cases: l4},
		{Vector: "L3-listing", Title: "Client size limits (listing and delivery)", Source: src, Cases: l3},
		{Vector: "P10", Title: "Download", Source: src, Cases: p10},
		{Vector: "C7", Title: "Header size", Source: src, Cases: c7},
	}
}
