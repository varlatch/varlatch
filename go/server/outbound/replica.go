// SPDX-License-Identifier: AGPL-3.0-or-later

package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const Replica Purpose = "replica"

var (
	errReplicaAddr, errReplicaAuth  = errors.New("outbound replica: storage address refused"), errors.New("outbound replica: Authorization or Cookie forbidden on storage request")
	errReplicaScheme, errReplicaMD5 = errors.New("outbound replica: request must be https without userinfo"), errors.New("outbound replica: storage PUT requires valid Content-MD5")
	errReplicaPin                   = errors.New("outbound replica: storage AllowedHost pin is required")
	replicaMD5Re                    = regexp.MustCompile(`^[A-Za-z0-9+/]{22}==$`)
)

type ReplicaOptions struct {
	StorageAllow, AllowedHost string
	Check                     func(host string, port int, ip netip.Addr) error
	RootCAs                   *x509.CertPool
	Timeout                   time.Duration
}

// replicaGuardTransport enforces HTTPS-only, host pinning, and header rules.
// For storage PUT, Content-MD5 shape is checked here; byte equality is verified
// pre-send by replica.Client.UploadObject.
type replicaGuardTransport struct {
	base        http.RoundTripper
	storage     bool
	allowedHost string
}

func ReplicaControlClient(o ReplicaOptions) *http.Client {
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	c, _ := replicaClient(o, false)
	return c
}
func ReplicaStorageClient(o ReplicaOptions) (*http.Client, error) { return replicaClient(o, true) }
func replicaClient(o ReplicaOptions, storage bool) (*http.Client, error) {
	allowedHost, dial := NormalizeHost(strings.TrimSpace(o.AllowedHost)), (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	if storage {
		if allowedHost == "" {
			return nil, errReplicaPin
		}
		check := o.Check
		if check == nil {
			entries, err := ParseAllow(o.StorageAllow)
			if err != nil {
				return nil, err
			}
			check = func(host string, port int, ip netip.Addr) error {
				if !Decide(entries, Destination{Scheme: "https:", Host: NormalizeHost(host), Port: port}, []string{ip.String()}).Allowed {
					return errReplicaAddr
				}
				return nil
			}
		}
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(addr)
			if err != nil || NormalizeHost(host) != allowedHost {
				return nil, errReplicaAddr
			}
			port, _ := strconv.Atoi(portText)
			return (&net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
				if ap, perr := netip.ParseAddrPort(address); perr != nil || check(host, port, ap.Addr().Unmap()) != nil {
					return errReplicaAddr
				}
				return nil
			}}).DialContext(ctx, network, addr)
		}
	}
	return &http.Client{
		Transport: replicaGuardTransport{&http.Transport{
			Proxy: nil, DialContext: dial, TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 16 << 10,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs}, ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second,
		}, storage, allowedHost},
		Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
func (t replicaGuardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case req.URL == nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil:
		return nil, errReplicaScheme
	case t.storage && NormalizeHost(req.URL.Hostname()) != t.allowedHost:
		return nil, errReplicaAddr
	case t.storage && (len(req.Header.Values("Authorization")) > 0 || len(req.Header.Values("Cookie")) > 0):
		return nil, errReplicaAuth
	case t.storage && req.Method == http.MethodPut && !replicaMD5Re.MatchString(req.Header.Get("Content-MD5")):
		return nil, errReplicaMD5
	}
	return t.base.RoundTrip(req)
}
