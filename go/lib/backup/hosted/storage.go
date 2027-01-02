// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Storage requests: to the presigned URLs the service chose. https only, no
// user information, redirects refused, never through a proxy, on a transport
// of their own. The address check runs on every connection, on the address
// actually dialled (the dialer's Control hook), so a name that resolves
// elsewhere between checks cannot move a connection. No credential is ever
// sent: no Authorization header, no cookies. A presigned URL is a credential
// while it lives: it is never logged, stored, or put in an error.

// Routes of the storage requests, for failures.
const (
	RouteUpload Route = "upload"
	RouteFetch  Route = "fetch"
)

// Transfer limits.
const (
	stallTimeout     = 60 * time.Second
	transferBase     = 10 * time.Minute
	transferPerChunk = 256 << 10 // one more second per 256 KiB
)

// AddressCheck decides whether a storage connection may go to ip, for the
// URL's host and port: varlatchd passes its outbound address classes with
// the entry's storageAllow, never the general outbound_allow.
type AddressCheck func(host string, port int, ip netip.Addr) error

// StorageOptions adjust a Storage client.
type StorageOptions struct {
	Check   AddressCheck
	RootCAs *x509.CertPool
	// Stall overrides the 60-second stall limit (tests).
	Stall time.Duration
}

// Storage is the storage transport.
type Storage struct {
	client *http.Client
	stall  time.Duration
}

// NewStorage makes the storage transport. A nil Check refuses every
// connection.
func NewStorage(o StorageOptions) *Storage {
	check := o.Check
	if check == nil {
		check = func(string, int, netip.Addr) error { return errAddressRefused }
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portText, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(portText)
		d := &net.Dialer{Timeout: connectTimeout, Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errAddressRefused
			}
			if check(host, port, ap.Addr().Unmap()) != nil {
				return errAddressRefused
			}
			return nil
		}}
		return d.DialContext(ctx, network, addr)
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSHandshakeTimeout:    tlsTimeout,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
		MaxResponseHeaderBytes: maxHeaderBytes,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           4,
		IdleConnTimeout:        90 * time.Second,
	}
	stall := o.Stall
	if stall == 0 {
		stall = stallTimeout
	}
	return &Storage{stall: stall, client: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// CloseIdle closes the transport's idle connections.
func (s *Storage) CloseIdle() { s.client.CloseIdleConnections() }

// storageURL checks a presigned URL's form: https, a host, no user
// information.
func storageURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, false
	}
	return u, true
}

// transferDeadline is a transfer's overall deadline: 10 minutes plus one
// second per 256 KiB.
func transferDeadline(size int64) time.Duration {
	return transferBase + time.Duration(size/transferPerChunk)*time.Second
}

// Upload PUTs the file at path to the presigned URL with exactly the
// signed headers, which must be Content-Length and Content-MD5 with the
// size and MD5 this host computed (anything else refuses the upload before
// a byte is sent). It returns the version the storage's answer names.
// An error NotSent names was returned before the request went out: the
// storage cannot hold its bytes. Any other error may follow a PUT the
// storage stored (a lost answer, a proxy's 502 after the storage's 200, a
// 2xx naming no version): only the service can tell (the crash-recovery
// order, a complete without a version).
func (s *Storage) Upload(ctx context.Context, rawURL string, headers map[string]string, path string, size int64, contentMD5 string) (string, error) {
	u, ok := storageURL(rawURL)
	if !ok {
		return "", notSent{malformed(RouteUpload, 0, "the upload URL is not an https URL")}
	}
	if len(headers) != 2 || headers["content-length"] != strconv.FormatInt(size, 10) || headers["content-md5"] != contentMD5 {
		return "", notSent{malformed(RouteUpload, 0, "the upload's headers are not exactly this archive's Content-Length and Content-MD5")}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", notSent{err}
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() != size {
		return "", notSent{errors.New("the archive's size changed since it was hashed")}
	}
	ctx, cancel := context.WithTimeout(ctx, transferDeadline(size))
	defer cancel()
	progress := &watched{r: io.LimitReader(f, size)}
	stop := progress.watch(ctx, cancel, s.stall)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), progress)
	if err != nil {
		return "", notSent{&Failure{Kind: KindRetry, Route: RouteUpload, Reason: "the request could not be made"}}
	}
	req.ContentLength = size
	req.Header.Set("Content-MD5", contentMD5)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := s.client.Do(req)
	if err != nil {
		reason := netReason(err)
		if progress.stalled.Load() {
			reason = "no progress for 60 seconds"
		}
		return "", &Failure{Kind: KindRetry, Route: RouteUpload, Reason: reason}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxAnswerBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", &Failure{Kind: KindRetry, Route: RouteUpload, Status: resp.StatusCode, Reason: "the storage refused the upload"}
	}
	version := resp.Header.Get("x-amz-version-id")
	if version == "" || utf16Len(version) > 200 || Display(version, 400) != version {
		return "", malformed(RouteUpload, resp.StatusCode, "the storage's answer names no version")
	}
	return version, nil
}

// notSent is an upload's error from before its request went out.
type notSent struct{ err error }

func (e notSent) Error() string { return e.err.Error() }
func (e notSent) Unwrap() error { return e.err }

// NotSent is whether Upload's err came before its request went out: the
// storage cannot hold the bytes, and the upload may be made again at once
// (with a new URL). Every other upload error is asked about first.
func NotSent(err error) bool {
	var n notSent
	return errors.As(err, &n)
}

// watched is a body whose reads are progress; a transfer with none for
// the stall limit is cancelled.
type watched struct {
	r       io.Reader
	last    atomic.Int64
	stalled atomic.Bool
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.last.Store(time.Now().UnixNano())
	}
	return n, err
}

func (w *watched) watch(ctx context.Context, cancel func(), stall time.Duration) func() {
	w.last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(min(stall/4, time.Second))
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Since(time.Unix(0, w.last.Load())) > stall {
					w.stalled.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	return func() { close(done) }
}

// Sums are an archive's identity for the service: its size, SHA-256 (hex)
// and MD5 (base64, Content-MD5's form).
type Sums struct {
	Size   int64
	SHA256 string
	MD5    string
}

// HashFile reads the file once for both sums, at the pace pace allows (nil:
// unpaced); pace is called with the bytes read so far.
func HashFile(path string, pace func(int64) error) (Sums, error) {
	f, err := os.Open(path)
	if err != nil {
		return Sums{}, err
	}
	defer f.Close()
	sh, mh := sha256.New(), md5.New()
	w := io.MultiWriter(sh, mh)
	buf := make([]byte, 1<<20)
	var n int64
	for {
		k, err := f.Read(buf)
		if k > 0 {
			w.Write(buf[:k])
			n += int64(k)
			if pace != nil {
				if err := pace(n); err != nil {
					return Sums{}, err
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return Sums{}, err
		}
	}
	return Sums{Size: n, SHA256: hex.EncodeToString(sh.Sum(nil)), MD5: base64.StdEncoding.EncodeToString(sumOf(mh))}, nil
}

func sumOf(h hash.Hash) []byte { return h.Sum(nil) }
