// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"regexp"
	"strings"
	"time"
)

// The answers of protocol v1 that pairing reads (P1, P2). The delivery's
// answers are read by the delivery engine's decoders.

var timestampPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)

// ParseTimestamp reads a timestamp in T1's one form, a real date
// (2027-02-29 and 23:59:60 are refused).
func ParseTimestamp(s string) (time.Time, bool) {
	if !timestampPattern.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// FormatTimestamp writes t as toISOString does: milliseconds and Z.
func FormatTimestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// Protocol is the protocol this client speaks.
const Protocol = 1

// Meta is GET /v1/meta (P1).
type Meta struct {
	MinArchiveBytes    int64
	URLExpirySeconds   int64
	RetryWindowSeconds int64
}

// decodeMeta reads P1. protocol other than 1 is KindUnsupported, not a
// malformed answer; uploadHeaders must hold exactly content-length and
// content-md5, in any order, compared without case.
func decodeMeta(b []byte) (Meta, *Failure) {
	n, err := parseAnswer(b)
	if err != nil {
		return Meta{}, malformed(RouteMeta, 200, "not one JSON object")
	}
	f := objectOf(n)
	protocol := f.integer("protocol", true, 0, maxSafeInteger)
	if f.err == nil && protocol != Protocol {
		return Meta{}, &Failure{Kind: KindUnsupported, Route: RouteMeta, Status: 200}
	}
	m := Meta{
		MinArchiveBytes:    f.integer("minArchiveBytes", true, 1, maxSafeInteger),
		URLExpirySeconds:   f.integer("urlExpirySeconds", true, 1, maxSafeInteger),
		RetryWindowSeconds: f.integer("retryWindowSeconds", true, 1, maxSafeInteger),
	}
	if h, ok := f.take("uploadHeaders", kindArray, true); ok {
		seen := map[string]bool{}
		for _, item := range h.items {
			name := strings.ToLower(item.text)
			if item.kind != kindString || (name != "content-length" && name != "content-md5") || seen[name] {
				f.fail("uploadHeaders", "is not exactly content-length and content-md5")
				break
			}
			seen[name] = true
		}
		if len(seen) != 2 {
			f.fail("uploadHeaders", "is not exactly content-length and content-md5")
		}
	}
	if f.err != nil {
		return Meta{}, malformed(RouteMeta, 200, f.err.Error())
	}
	return m, nil
}

// Redemption is POST /v1/pairings/redeem's answer (P2).
type Redemption struct {
	DeliveryCredential string
	InstallationRef    string
	Attempt            int64
	Generation         int64
	Repaired           bool
	// PortalURL is the portal's address, built from the endpoint's origin
	// and InstallationRef (PortalURL); the answer's portalUrl must be a
	// string, and its value is not used.
	PortalURL string
}

var (
	deliveryCredentialPattern = regexp.MustCompile(`^vlbd_[A-Za-z0-9_-]{43}$`)
	installationRefPattern    = regexp.MustCompile(`^hbi_[A-Za-z0-9_-]{1,96}$`)
	pairingCodePattern        = regexp.MustCompile(`^vlbp_[A-Za-z0-9_-]{22,256}$`)
)

// ValidDeliveryCredential is whether s is a Delivery Credential's form.
func ValidDeliveryCredential(s string) bool { return deliveryCredentialPattern.MatchString(s) }

// decodeRedemption reads P2 for the attempt sent and the endpoint's
// origin. An answer for another attempt is refused (v1's echo rule).
func decodeRedemption(b []byte, attempt int64, origin string) (Redemption, *Failure) {
	n, err := parseAnswer(b)
	if err != nil {
		return Redemption{}, malformed(RouteRedeem, 200, "not one JSON object")
	}
	f := objectOf(n)
	r := Redemption{
		DeliveryCredential: f.pattern("deliveryCredential", true, deliveryCredentialPattern),
		InstallationRef:    f.pattern("installationRef", true, installationRefPattern),
		Attempt:            f.integer("attempt", true, 1, maxSafeInteger),
		Generation:         f.integer("generation", true, 1, maxSafeInteger),
		Repaired:           f.boolean("repaired", true),
	}
	f.str("portalUrl", true, nil)
	if f.err != nil {
		return Redemption{}, malformed(RouteRedeem, 200, f.err.Error())
	}
	if r.Attempt != attempt {
		return Redemption{}, malformed(RouteRedeem, 200, "the answer is for another attempt")
	}
	r.PortalURL = PortalURL(origin, r.InstallationRef)
	return r, nil
}

// PortalURL is the portal's address for a slot: built from the
// endpoint's origin and the validated installationRef only, never from
// the service's text (which could carry anything).
func PortalURL(origin, installationRef string) string {
	return origin + "/portal/" + installationRef
}
