// SPDX-License-Identifier: AGPL-3.0-or-later

package outbound

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"
)

// Watcher is the offline watcher's beats and pairing (ADR-0072 Decision 6), a
// Go-only purpose. Its endpoint is the operator's choice in varlatchd.conf,
// not an Organization's destination: it is not under the policy's allow list,
// but under ADR-0040 rules for control requests, as the hosted backup
// service's control requests are.
const Watcher Purpose = "watcher"

// WatcherOptions are the watcher transport's.
type WatcherOptions struct {
	// RootCAs, when set, replaces the system's roots (tests).
	RootCAs *x509.CertPool
}

// WatcherClient is the watcher's own client: a dedicated transport with
// its own pool, no environment proxy, TLS 1.2 or later, no redirect
// followed (a 3xx is answered as it is, and the watch client takes it as
// a failure), and a 10-second total timeout. The watch client sends to
// one https origin only (lib/watch).
func WatcherClient(o WatcherOptions) *http.Client {
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           2,
		IdleConnTimeout:        90 * time.Second,
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
