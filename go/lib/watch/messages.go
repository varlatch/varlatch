// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The watch routes' messages (ADR-0072 Decision 1): the requests
// varlatchd sends, written in one member order, and the answers it reads.

// MaxBodyBytes caps a request's body and MaxAnswerBytes an answer's, each
// in bytes.
const (
	MaxBodyBytes   = 4096
	MaxAnswerBytes = 4096
)

// The cadence: a beat every BeatInterval (with Jitter either way), next
// accepted from MinNext to MaxNext.
const (
	BeatInterval = 300 * time.Second
	MinNext      = 60 * time.Second
	MaxNext      = 900 * time.Second
)

var (
	pairingCodePattern    = regexp.MustCompile(`^vlwp_[A-Za-z0-9_-]{43}$`)
	redemptionIDPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)
	credentialPattern     = regexp.MustCompile(`^vlwh_[A-Za-z0-9_-]{43}$`)
	runPattern            = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	installationIDPattern = regexp.MustCompile(`^inst_[A-Za-z0-9_-]{1,96}$`)
	// installationRefPattern is the slot's reference in the portal's
	// address, as the service makes it: hbi_ and 26 base32 characters.
	installationRefPattern = regexp.MustCompile(`^hbi_[a-z2-7]{26}$`)
)

// ValidPairingCode, ValidCredential, ValidRun and ValidInstallationID are
// whether s has the form.
func ValidPairingCode(s string) bool     { return pairingCodePattern.MatchString(s) }
func ValidCredential(s string) bool      { return credentialPattern.MatchString(s) }
func ValidRun(s string) bool             { return runPattern.MatchString(s) }
func ValidInstallationID(s string) bool  { return installationIDPattern.MatchString(s) }
func ValidRedemptionID(s string) bool    { return redemptionIDPattern.MatchString(s) }
func ValidInstallationRef(s string) bool { return installationRefPattern.MatchString(s) }

// NewRun is a run identifier: 128 random bits, 22 base64url characters,
// made once per varlatchd start and kept in memory only.
func NewRun() (string, error) { return random(16) }

// NewRedemptionID is a pairing's redemption ID: 256 random bits.
func NewRedemptionID() (string, error) { return random(32) }

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Redemption is POST /watch/v1/pairings/redeem's body. PairingCode is a
// secret.
type Redemption struct {
	PairingCode    string `json:"pairingCode"`
	RedemptionID   string `json:"redemptionId"`
	Attempt        int64  `json:"attempt"`
	InstallationID string `json:"installationId"`
}

// Beat is POST /watch/v1/beats's body.
type Beat struct {
	InstallationID string `json:"installationId"`
	Run            string `json:"run"`
	Held           bool   `json:"held"`
}

// Encode is the request's body: its members in the protocol's order.
func (r Redemption) Encode() []byte { b, _ := json.Marshal(r); return b }

// Encode is the beat's body.
func (b Beat) Encode() []byte { out, _ := json.Marshal(b); return out }

// DecodeRedemption reads a redemption's body as the service does: the
// watcher's side of the contract, kept here so the client's own requests
// and a test service are held to the vectors.
func DecodeRedemption(body []byte) (Redemption, *DecodeError) {
	var r Redemption
	if len(body) > MaxBodyBytes {
		return r, &DecodeError{Field: "body", Reason: "over 4,096 bytes"}
	}
	m, err := topLevel(body)
	if err != nil {
		return r, err
	}
	r.PairingCode = m.pattern("pairingCode", pairingCodePattern)
	r.RedemptionID = m.pattern("redemptionId", redemptionIDPattern)
	r.Attempt = m.integer("attempt", 1, MaxSafeInteger)
	r.InstallationID = m.pattern("installationId", installationIDPattern)
	return r, m.done()
}

// DecodeBeat reads a beat's body as the service does.
func DecodeBeat(body []byte) (Beat, *DecodeError) {
	var b Beat
	if len(body) > MaxBodyBytes {
		return b, &DecodeError{Field: "body", Reason: "over 4,096 bytes"}
	}
	m, err := topLevel(body)
	if err != nil {
		return b, err
	}
	b.InstallationID = m.pattern("installationId", installationIDPattern)
	b.Run = m.pattern("run", runPattern)
	b.Held = m.boolean("held")
	return b, m.done()
}

// Meta is GET /watch/v1/meta's answer.
type Meta struct {
	Protocol    int64 `json:"protocol"`
	BeatSeconds int64 `json:"beatSeconds"`
}

// Redeemed is a redemption's answer. WatcherCredential is a secret.
type Redeemed struct {
	WatcherCredential string `json:"watcherCredential"`
	InstallationRef   string `json:"installationRef"`
	Attempt           int64  `json:"attempt"`
	Generation        int64  `json:"generation"`
	Repaired          bool   `json:"repaired"`
	// PortalURL is the service's portalUrl, as checked (portalLink): an
	// https origin and /portal/<InstallationRef>, nothing else, echoing
	// no secret. The service's public origin may differ from the
	// watcher's (ADR-0072 Decision 6), so it is never built here.
	PortalURL string `json:"portalUrl"`
}

// Monitoring is what the watcher says of this server's monitoring.
type Monitoring string

// The monitoring states, their reasons, and the one warning.
const (
	Watching  Monitoring = "watching"
	Suspended Monitoring = "suspended"
	Stopped   Monitoring = "stopped"

	WarningPossibleOverlap = "possible_overlap"
)

// reasons are each state's reasons: none while watching.
var reasons = map[Monitoring][]string{
	Watching:  {""},
	Suspended: {"canaries", "snoozed"},
	Stopped:   {"plan", "decommissioned", "customer"},
}

// BeatAnswer is an accepted beat's answer. Next is clamped to MinNext to
// MaxNext.
type BeatAnswer struct {
	Next       time.Duration
	Monitoring Monitoring
	Reason     string
	Warning    string
}

// The answers' decoders: one object, every member present, exactly
// these members, each of its type and form; anything else is malformed.

func decodeMeta(b []byte) (Meta, *Failure) {
	m, derr := topLevel(b)
	if derr != nil {
		return Meta{}, malformed(RouteMeta, 200, derr.Error())
	}
	var meta Meta
	meta.Protocol = m.integer("protocol", 1, MaxSafeInteger)
	meta.BeatSeconds = m.integer("beatSeconds", 1, MaxSafeInteger)
	if err := m.done(); err != nil {
		return Meta{}, malformed(RouteMeta, 200, err.Error())
	}
	if meta.Protocol != 1 {
		return meta, &Failure{Kind: KindUnsupported, Route: RouteMeta, Status: 200}
	}
	return meta, nil
}

// decodeRedeemed reads a redemption's answer for the attempt sent; an
// answer for another attempt is refused.
func decodeRedeemed(b []byte, attempt int64) (Redeemed, *Failure) {
	m, derr := topLevel(b)
	if derr != nil {
		return Redeemed{}, malformed(RouteRedeem, 200, derr.Error())
	}
	r := Redeemed{
		WatcherCredential: m.pattern("watcherCredential", credentialPattern),
		InstallationRef:   m.pattern("installationRef", installationRefPattern),
		Attempt:           m.integer("attempt", 1, MaxSafeInteger),
		Generation:        m.integer("generation", 1, MaxSafeInteger),
		Repaired:          m.boolean("repaired"),
	}
	portal := m.str("portalUrl", func(string) bool { return true }, "")
	if err := m.done(); err != nil {
		return Redeemed{}, malformed(RouteRedeem, 200, err.Error())
	}
	if r.Attempt != attempt {
		return Redeemed{}, malformed(RouteRedeem, 200, "the answer is for another attempt")
	}
	link, ok := portalLink(portal, r.InstallationRef)
	if !ok || Echoes(link, r.WatcherCredential) {
		return Redeemed{}, malformed(RouteRedeem, 200, "portalUrl: not the portal's https address of this server")
	}
	r.PortalURL = link
	return r, nil
}

// maxPortalLink bounds the portal's address.
const maxPortalLink = 512

// portalLink is s when it is the portal's address of ref: https, a host
// (no user, no path but /portal/<ref>, no query or fragment), written as
// its parts would write it again.
func portalLink(s, ref string) (string, bool) {
	if len(s) > maxPortalLink {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" || u.Hostname() == "" ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.Path != "/portal/"+ref {
		return "", false
	}
	if want := "https://" + u.Host + "/portal/" + ref; s != want {
		return "", false
	}
	return s, true
}

// echoRun is the shortest run of a secret's random part that Echoes
// counts as repeating it.
const echoRun = 16

// Echoes reports whether s repeats a secret (a Watcher Pairing Code or a
// Watcher Credential): the whole value, or any echoRun characters of its
// random part in a row, in any case. Text the service sent is checked
// before it is printed or kept.
func Echoes(s string, secrets ...string) bool {
	low := strings.ToLower(s)
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(low, strings.ToLower(secret)) {
			return true
		}
		random := strings.ToLower(secret)
		if i := strings.IndexByte(random, '_'); i >= 0 {
			random = random[i+1:]
		}
		for i := 0; i+echoRun <= len(random); i++ {
			if strings.Contains(low, random[i:i+echoRun]) {
				return true
			}
		}
	}
	return false
}

func decodeBeatAnswer(b []byte) (BeatAnswer, *Failure) {
	m, derr := topLevel(b)
	if derr != nil {
		return BeatAnswer{}, malformed(RouteBeat, 200, derr.Error())
	}
	// Clamped in seconds, before it is a duration: a large next never wraps.
	next := min(max(m.integer("next", 0, MaxSafeInteger), int64(MinNext/time.Second)), int64(MaxNext/time.Second))
	a := BeatAnswer{
		Next:       time.Duration(next) * time.Second,
		Monitoring: Monitoring(m.oneOf("monitoring", string(Watching), string(Suspended), string(Stopped))),
		Reason:     m.oneOf("reason", "", "canaries", "snoozed", "plan", "decommissioned", "customer"),
		Warning:    m.oneOf("warning", "", WarningPossibleOverlap),
	}
	if err := m.done(); err != nil {
		return BeatAnswer{}, malformed(RouteBeat, 200, err.Error())
	}
	ok := false
	for _, r := range reasons[a.Monitoring] {
		ok = ok || r == a.Reason
	}
	if !ok {
		return BeatAnswer{}, malformed(RouteBeat, 200, "reason: not a reason of its state")
	}
	return a, nil
}

// Clamp is d within MinNext and MaxNext.
func Clamp(d time.Duration) time.Duration {
	return min(max(d, MinNext), MaxNext)
}
