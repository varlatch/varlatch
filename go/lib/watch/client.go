// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/buildinfo"
)

// RequestTimeout is a request's total time, answer included (the rule
// for control requests).
const RequestTimeout = 10 * time.Second

// Client sends the watch routes' requests to one origin. It holds no
// credential: a beat is handed the Watcher Credential, and sends it as a
// bearer token to that origin only.
type Client struct {
	origin string
	http   *http.Client
	now    func() time.Time
}

// ErrOrigin is an endpoint that is not an https origin.
var ErrOrigin = errors.New("the watcher service's address is not an https origin (https://host[:port], no path, query or user information)")

// NewClient is a client of origin through hc, the transport made for the
// watcher (no environment proxy, no redirect followed); now is the host's
// clock, for Retry-After dates.
func NewClient(origin string, hc *http.Client, now func() time.Time) (*Client, error) {
	o, err := Origin(origin)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Client{origin: o, http: hc, now: now}, nil
}

// Origin is s as an https origin, "https://host[:port]" with the host in
// lower case and the default port left out.
func Origin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "\\ \t\r\n") {
		return "", ErrOrigin
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && p != "443" {
		return "https://" + host + ":" + p, nil
	}
	return "https://" + host, nil
}

// Origin is the client's origin.
func (c *Client) Origin() string { return c.origin }

// do sends one request and reads its 200 answer within MaxAnswerBytes. A
// non-2xx answer is a *Failure (Classify); a transport failure is a
// KindRetry *Failure with a closed reason, never the transport's text
// (which can carry the URL).
func (c *Client) do(ctx context.Context, route Route, method, path, bearer string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, reader)
	if err != nil {
		return nil, &Failure{Kind: KindRetry, Route: route, Reason: "the request could not be made"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "varlatchd/"+buildinfo.Version)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &Failure{Kind: KindRetry, Route: route, Reason: netReason(err)}
	}
	defer resp.Body.Close()
	if resp.ContentLength > MaxAnswerBytes {
		return nil, malformed(route, resp.StatusCode, "the answer is over 4,096 bytes")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswerBytes+1))
	if err != nil {
		return nil, &Failure{Kind: KindRetry, Route: route, Status: resp.StatusCode, Reason: netReason(err)}
	}
	if len(b) > MaxAnswerBytes {
		return nil, malformed(route, resp.StatusCode, "the answer is over 4,096 bytes")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, Classify(route, resp.StatusCode, resp.Header, b, c.now())
	}
	if resp.StatusCode != http.StatusOK {
		return nil, malformed(route, resp.StatusCode, "an unexpected status")
	}
	return b, nil
}

// Meta asks GET /watch/v1/meta (no credential is sent).
func (c *Client) Meta(ctx context.Context) (Meta, error) {
	b, err := c.do(ctx, RouteMeta, http.MethodGet, "/watch/v1/meta", "", nil)
	if err != nil {
		return Meta{}, err
	}
	m, f := decodeMeta(b)
	if f != nil {
		return Meta{}, f
	}
	return m, nil
}

// Redeem sends one redemption attempt (no Authorization).
func (c *Client) Redeem(ctx context.Context, r Redemption) (Redeemed, error) {
	body := r.Encode()
	defer clear(body)
	b, err := c.do(ctx, RouteRedeem, http.MethodPost, "/watch/v1/pairings/redeem", "", body)
	if err != nil {
		return Redeemed{}, err
	}
	defer clear(b)
	red, f := decodeRedeemed(b, r.Attempt)
	if f != nil {
		return Redeemed{}, f
	}
	return red, nil
}

// Beat sends one beat with credential as its bearer token.
func (c *Client) Beat(ctx context.Context, credential string, beat Beat) (BeatAnswer, error) {
	if !ValidCredential(credential) {
		return BeatAnswer{}, errors.New("the Watcher Credential is not of its form")
	}
	b, err := c.do(ctx, RouteBeat, http.MethodPost, "/watch/v1/beats", credential, beat.Encode())
	if err != nil {
		return BeatAnswer{}, err
	}
	a, f := decodeBeatAnswer(b)
	if f != nil {
		return BeatAnswer{}, f
	}
	return a, nil
}

// netReason names a transport failure from a closed list: the
// transport's own text can carry the URL, and is never shown.
func netReason(err error) string {
	var dns *net.DNSError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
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
	}
	return "network error"
}
