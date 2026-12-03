// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// testCA is a certificate authority made for one test: nothing of it is
// in the source.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

func (ca *testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// leaf is a server certificate for name, valid from notBefore to notAfter.
func (ca *testCA) leaf(t *testing.T, name string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

// serveTLS is an HTTPS listener on the loopback address serving cert; its
// address.
func serveTLS(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// noRoots stands in for the host's system roots: a test never uses the
// real store.
func noRoots(t *testing.T) {
	t.Helper()
	saved := moveSystemRoots
	moveSystemRoots = func() (*x509.CertPool, error) { return x509.NewCertPool(), nil }
	t.Cleanup(func() { moveSystemRoots = saved })
}

// TestCertificateFor: the probe of the new name's certificate verifies it
// as a browser would. One from an authority the roots do not hold is
// served but not trusted, its issuer reported; with that authority's root
// it verifies; one for another name is none; an expired one is not
// trusted (expired); with no listener there is none.
func TestCertificateFor(t *testing.T) {
	const host = "vault2.example.com"
	ca := newTestCA(t, "Test Move CA")
	now := time.Now()
	good := serveTLS(t, ca.leaf(t, host, now.Add(-time.Minute), now.Add(time.Hour)))

	if got := certificateFor(good, host, x509.NewCertPool()); got.state != certUntrusted || got.issuer != "Test Move CA" || got.reason != "unknown authority" {
		t.Fatalf("an unknown authority: %+v", got)
	}
	if got := certificateFor(good, host, ca.pool()); got.state != certTrusted || got.issuer != "Test Move CA" {
		t.Fatalf("its root given: %+v", got)
	}
	if got := certificateFor(good, "other.example.com", ca.pool()); got.state != certNone {
		t.Fatalf("another name: %+v", got)
	}
	expired := serveTLS(t, ca.leaf(t, host, now.Add(-2*time.Hour), now.Add(-time.Hour)))
	if got := certificateFor(expired, host, ca.pool()); got.state != certUntrusted || got.issuer != "Test Move CA" || got.reason != "expired or not yet valid" {
		t.Fatalf("expired: %+v", got)
	}
	if got := certificateFor(expired, "other.example.com", ca.pool()); got.state != certNone {
		t.Fatalf("expired, another name: %+v", got)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	if got := certificateFor(closed, host, ca.pool()); got.state != certNone {
		t.Fatalf("no listener: %+v", got)
	}
}

// TestMoveWaitsForATrustedCertificate: a move on the public ingress goes
// on to remove the old address's passkeys only once the new name's
// certificate verifies. One this host does not trust, still served at the
// deadline, ends the move with what to fix (exit 69, the journal kept,
// public-url-changed never run); acme_ca_root's roots count; an
// acme_ca_root with no certificate in it is a clear failure.
func TestMoveWaitsForATrustedCertificate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a Go installation's move runs on Linux")
	}
	noRoots(t)
	savedCert, savedPoll := moveCertTimeout, movePoll
	moveCertTimeout, movePoll = 300*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { moveCertTimeout, movePoll = savedCert, savedPoll })

	const from, to = "https://vault.example.com", "https://vault2.example.com"
	ca := newTestCA(t, "Test Move CA")
	tlsAddr := serveTLS(t, ca.leaf(t, "vault2.example.com", time.Now().Add(-time.Minute), time.Now().Add(time.Hour)))
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(plain.Close)
	plainAddr := strings.TrimPrefix(plain.URL, "http://")
	dir := fakeVarlatchd(t)
	// One answer serves config check and move-facts alike: the new address
	// on the public ingress, varlatchd running with it.
	facts := `{"publicUrl":"` + to + `","ingress":"public","listen":"` + plainAddr + `","listenHttps":"` + tlsAddr + `","tailnet":false}`

	open := func(t *testing.T, extra string, retired ...string) (string, string) {
		t.Helper()
		confDir := t.TempDir()
		conf := filepath.Join(confDir, "varlatchd.conf")
		moved := "public_url = " + to + "\nlisten_https = " + tlsAddr + "\n" + extra
		if err := os.WriteFile(conf, []byte(moved), 0o644); err != nil {
			t.Fatal(err)
		}
		state, _ := json.Marshal(moveState{From: from, FromIngress: "public", To: to, ToIngress: "public", Archive: "/var/lib/varlatch/backups/a.vlbackup",
			StartedAt: "2026-12-03T00:00:00Z", PreviousConfig: "public_url = " + from + "\n", Config: moved, PasskeysRetiredAt: strings.Join(retired, "")})
		journal := filepath.Join(confDir, moveJournal)
		if err := os.WriteFile(journal, state, 0o600); err != nil {
			t.Fatal(err)
		}
		return conf, journal
	}
	ran := func(t *testing.T, sub string) bool {
		t.Helper()
		for _, c := range calls(t, dir) {
			if len(c) > 1 && c[1] == sub {
				return true
			}
		}
		return false
	}

	t.Run("untrusted", func(t *testing.T) {
		conf, journal := open(t, "")
		before, _ := os.ReadFile(journal)
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitUnavailable || !strings.Contains(out, "  ✓ varlatchd answers") ||
			!strings.Contains(errText, "the HTTPS certificate for vault2.example.com is issued by Test Move CA, which this host does not trust (unknown authority)") ||
			!strings.Contains(errText, "were NOT removed") || !strings.Contains(errText, "`varlatch move --abandon`") ||
			!strings.Contains(errText, "run `varlatch move --public-url "+to+"` again") || strings.Contains(out, "HTTPS certificate for vault2.example.com (issued by") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
		if ran(t, "public-url-changed") || ran(t, "reenroll") {
			t.Fatalf("varlatchd ran %q", calls(t, dir))
		}
		if after, err := os.ReadFile(journal); err != nil || string(after) != string(before) {
			t.Fatalf("the journal changed: %v %s", err, after)
		}
	})

	t.Run("untrusted after the passkeys were removed", func(t *testing.T) {
		conf, _ := open(t, "", "2026-12-03T00:01:00Z")
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitUnavailable || !strings.Contains(errText, "which this host does not trust (unknown authority)") ||
			!strings.Contains(errText, "had already removed the old address's passkeys") || strings.Contains(errText, "NOT removed") || ran(t, "reenroll") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
	})

	// Giving the move up waits for no trusted certificate: nothing follows
	// it, so an untrusted one is reported and the command ends.
	t.Run("abandon", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(filepath.Join(dir, "systemctl")) })
		conf, journal := open(t, "")
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--abandon", "--config", conf)
		if code != 0 || !strings.Contains(out, "  ! HTTPS certificate for vault2.example.com issued by Test Move CA, which this host does not trust (unknown authority)") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
		if _, err := os.Stat(journal); !os.IsNotExist(err) {
			t.Fatal("the journal is still there")
		}
	})

	t.Run("acme_ca_root with no certificate", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		conf, _ := open(t, "acme_ca_root = "+empty+"\n")
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitConfig || !strings.Contains(errText, "acme_ca_root "+empty+" holds no PEM certificate") || ran(t, "public-url-changed") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
		missing := filepath.Join(t.TempDir(), "absent.pem")
		conf, _ = open(t, "acme_ca_root = "+missing+"\n")
		answer(t, dir, facts, "", 0)
		if code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf); code != ExitConfig || !strings.Contains(errText, "cannot read acme_ca_root "+missing) || ran(t, "public-url-changed") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
	})

	t.Run("acme_ca_root trusted", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(root, ca.pem(), 0o644); err != nil {
			t.Fatal(err)
		}
		conf, _ := open(t, "acme_ca_root = "+root+"\n")
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitTempfail || !strings.Contains(out, "  ✓ HTTPS certificate for vault2.example.com (issued by Test Move CA)") || !ran(t, "public-url-changed") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
	})
}
