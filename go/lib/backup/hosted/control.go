// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
)

// Control requests: to the entry's endpoint, which the operator chose, so the
// address classes do not apply to it. https only, never through the
// environment's proxy (a proxy resolves names itself), on a transport of
// their own whose connections no other transport reuses, with redirects
// refused, response headers capped at 16 KiB and a deadline of 30 seconds (10
// to connect, 10 for TLS). A credential is sent as a bearer only on these
// requests, so only to that exact origin.

// Limits of a control answer.
const (
	// MaxAnswerBytes bounds every control answer but a listing page.
	MaxAnswerBytes = 64 << 10
	// MaxListingBytes bounds a recovery listing page.
	MaxListingBytes = 1 << 20
	maxHeaderBytes  = 16 << 10
	requestDeadline = 30 * time.Second
	connectTimeout  = 10 * time.Second
	tlsTimeout      = 10 * time.Second
)

// Options adjust a Control client.
type Options struct {
	// RootCAs, when set, replaces the system's roots (tests, a lab
	// service with its own CA).
	RootCAs *x509.CertPool
	// Now is the clock (time.Now).
	Now func() time.Time
	// Observe, when set, is given the service's clock (its HTTP Date header)
	// on each of the service's answers that carries one (a 2xx, or an error
	// in its envelope; never a proxy's error page): the daily cap counts in
	// the service's time, not the host's.
	Observe func(serviceDate time.Time)
}

// Control is a client of one service's control requests.
type Control struct {
	origin  string
	client  *http.Client
	now     func() time.Time
	observe func(time.Time)
}

func httpsOrigin(s string) (string, error) { return backup.HTTPSOrigin(s) }

// NewControl is the client of endpoint, an https origin.
func NewControl(endpoint string, o Options) (*Control, error) {
	origin, err := httpsOrigin(endpoint)
	if err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: connectTimeout}).DialContext,
		TLSHandshakeTimeout:    tlsTimeout,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
		MaxResponseHeaderBytes: maxHeaderBytes,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           4,
		IdleConnTimeout:        90 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		// A 3xx is a failed request, never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Control{origin: origin, client: client, now: o.Now, observe: o.Observe}, nil
}

// Origin is the endpoint's origin.
func (c *Control) Origin() string { return c.origin }

// CloseIdle closes the transport's idle connections.
func (c *Control) CloseIdle() { c.client.CloseIdleConnections() }

// answer is a 2xx answer, its body read within the route's limit.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// do sends one control request and reads its answer within limit. A
// non-2xx answer is a *Failure (classify); a transport failure is a
// KindRetry *Failure with a closed reason, never the transport's text
// (which can carry the URL).
func (c *Control) do(ctx context.Context, route Route, method, path, bearer string, body any, limit int64) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, requestDeadline)
	defer cancel()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return answer{}, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, reader)
	if err != nil {
		return answer{}, &Failure{Kind: KindRetry, Route: route, Reason: "the request could not be made"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "varlatchd/"+buildinfo.Version)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return answer{}, &Failure{Kind: KindRetry, Route: route, Reason: netReason(err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		// A body on a 204 is not read (P8).
		c.observeDate(resp.Header)
		return answer{status: resp.StatusCode, header: resp.Header}, nil
	}
	if resp.ContentLength > limit {
		return answer{}, malformed(route, resp.StatusCode, "the answer is larger than its limit")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return answer{}, &Failure{Kind: KindRetry, Route: route, Status: resp.StatusCode, Reason: netReason(err)}
	}
	if int64(len(b)) > limit {
		return answer{}, malformed(route, resp.StatusCode, "the answer is larger than its limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		f := classify(route, resp.StatusCode, resp.Header, b, c.now())
		if f.Kind == KindError && envelopeOf(b).valid {
			// The service's own error envelope: its clock.
			c.observeDate(resp.Header)
		}
		return answer{}, f
	}
	c.observeDate(resp.Header)
	return answer{status: resp.StatusCode, header: resp.Header, body: b}, nil
}

// observeDate gives Observe the answer's Date, for the service's answers
// only: a 2xx, or an error in the service's envelope (the daily cap
// counts in its clock). A redirect, an answer without the envelope (a
// proxy's or a load balancer's error page) or a transport failure never
// moves the estimate.
func (c *Control) observeDate(h http.Header) {
	if c.observe == nil {
		return
	}
	if d, err := http.ParseTime(h.Get("Date")); err == nil {
		c.observe(d)
	}
}

// netReason names a transport failure from a closed list: the transport's own
// text can carry the URL, and is never shown.
func netReason(err error) string {
	var dns *net.DNSError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "timed out"
	case errors.As(err, &dns):
		return "host name not found"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.EPIPE):
		return "connection reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	case errors.As(err, &hostname), errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &record):
		return "TLS certificate not trusted"
	case errors.Is(err, errAddressRefused):
		return "address not allowed"
	}
	return "network error"
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// errAddressRefused is a connection the address check refused.
var errAddressRefused = errors.New("hosted: address not allowed")

// Meta asks GET /v1/meta (no credential is sent).
func (c *Control) Meta(ctx context.Context) (Meta, error) {
	a, err := c.do(ctx, RouteMeta, http.MethodGet, "/v1/meta", "", nil, MaxAnswerBytes)
	if err != nil {
		return Meta{}, err
	}
	if a.status != http.StatusOK {
		return Meta{}, malformed(RouteMeta, a.status, "an unexpected status")
	}
	m, f := decodeMeta(a.body)
	if f != nil {
		return Meta{}, f
	}
	return m, nil
}

// RedeemRequest is a redemption's body.
type RedeemRequest struct {
	PairingCode    string `json:"pairingCode"`
	RedemptionID   string `json:"redemptionId"`
	Attempt        int64  `json:"attempt"`
	InstallationID string `json:"installationId"`
	Release        string `json:"release"`
}

// Redeem sends one redemption attempt (no Authorization, O4).
func (c *Control) Redeem(ctx context.Context, r RedeemRequest) (Redemption, error) {
	a, err := c.do(ctx, RouteRedeem, http.MethodPost, "/v1/pairings/redeem", "", r, MaxAnswerBytes)
	if err != nil {
		return Redemption{}, err
	}
	if a.status != http.StatusOK {
		return Redemption{}, malformed(RouteRedeem, a.status, "an unexpected status")
	}
	red, f := decodeRedemption(a.body, r.Attempt, c.origin)
	if f != nil {
		return Redemption{}, f
	}
	return red, nil
}
