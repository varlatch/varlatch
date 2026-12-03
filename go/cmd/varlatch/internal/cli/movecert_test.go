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

// intermediate is a certificate authority ca signs.
func (ca *testCA) intermediate(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key}
}

// leaf is a server certificate for name, valid from notBefore to notAfter,
// served with ca's certificate after it.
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
// trusted (expired); one signed by an intermediate verifies with only the
// root trusted when the intermediate is served, and is not trusted when
// it is not; with no listener there is none.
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

	issuing := ca.intermediate(t, "Test Move Intermediate")
	chained := issuing.leaf(t, host, now.Add(-time.Minute), now.Add(time.Hour))
	if got := certificateFor(serveTLS(t, chained), host, ca.pool()); got.state != certTrusted || got.issuer != "Test Move Intermediate" {
		t.Fatalf("the intermediate served, the root trusted: %+v", got)
	}
	alone := chained
	alone.Certificate = alone.Certificate[:1]
	if got := certificateFor(serveTLS(t, alone), host, ca.pool()); got.state != certUntrusted || got.issuer != "Test Move Intermediate" || got.reason != "unknown authority" {
		t.Fatalf("the intermediate not served: %+v", got)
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

// TestMoveWaitsForATrustedCertificate: a move to the public ingress goes
// on to remove the old address's passkeys only once the running varlatchd
// serves the journal's destination on the journal's ingress, and the
// destination's certificate verifies. An untrusted one, still served at
// the deadline, ends the move (exit 69, the journal kept, public-url-
// changed never run) with whether the passkeys were removed, as varlatchd
// records it when the journal does not, and the command that starts the
// same move again; --abandon accepts it and says whether to restore the
// archive. acme_ca_root's roots count, read as varlatchd reads the path;
// one that is missing or holds no certificate is refused before varlatchd
// restarts.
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
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// One answer serves config check and move-facts alike: varlatchd runs
	// with address on ingress, extra (JSON members) added.
	factsOf := func(address, ingress, extra string) string {
		https := "null"
		if ingress == "public" {
			https = `"` + tlsAddr + `"`
		}
		return `{"publicUrl":"` + address + `","ingress":"` + ingress + `","listen":"` + plainAddr + `","listenHttps":` + https + `,"tailnet":false,"installationAdmins":1` + extra + `}`
	}
	facts := factsOf(to, "public", "")

	// open is an open move from the external ingress to the public one,
	// stopped after the configuration was written.
	open := func(t *testing.T, extra, retiredAt string) (string, string) {
		t.Helper()
		confDir := t.TempDir()
		conf := filepath.Join(confDir, "varlatchd.conf")
		moved := "public_url = " + to + "\nlisten_https = " + tlsAddr + "\n" + extra
		if err := os.WriteFile(conf, []byte(moved), 0o644); err != nil {
			t.Fatal(err)
		}
		state, _ := json.Marshal(moveState{From: from, FromIngress: "external", To: to, ToIngress: "public", Archive: "/var/lib/varlatch/backups/a.vlbackup",
			StartedAt: "2026-12-03T00:00:00Z", PreviousConfig: "public_url = " + from + "\n", Config: moved, PasskeysRetiredAt: retiredAt})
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
	rootFile := func(t *testing.T) string {
		t.Helper()
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "ca.pem"), ca.pem(), 0o644); err != nil {
			t.Fatal(err)
		}
		return d
	}

	t.Run("untrusted", func(t *testing.T) {
		conf, journal := open(t, "", "")
		before, _ := os.ReadFile(journal)
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		again := "varlatch move --public-url " + to + " --ingress public --listen-https " + tlsAddr + " --config " + shellWord(conf)
		if code != ExitUnavailable || !strings.Contains(out, "  ✓ varlatchd answers") ||
			!strings.Contains(errText, "the HTTPS certificate for vault2.example.com is issued by Test Move CA, which this host does not trust (unknown authority)") ||
			!strings.Contains(errText, "were NOT removed") || !strings.Contains(errText, "`varlatch move --abandon --config "+shellWord(conf)+"`") ||
			!strings.Contains(errText, "run `"+again+"` again") || strings.Contains(out, "HTTPS certificate for vault2.example.com (issued by") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
		if ran(t, "public-url-changed") || ran(t, "reenroll") {
			t.Fatalf("varlatchd ran %q", calls(t, dir))
		}
		if after, err := os.ReadFile(journal); err != nil || string(after) != string(before) {
			t.Fatalf("the journal changed: %v %s", err, after)
		}
	})

	// The journal records the removal, or varlatchd does (the move stopped
	// between removing the passkeys and writing the journal).
	for name, c := range map[string]struct{ retiredAt, facts string }{
		"untrusted after the passkeys were removed":                 {"2026-12-03T00:01:00Z", facts},
		"untrusted after the passkeys were removed, journal behind": {"", factsOf(to, "public", `,"recordedPublicUrl":"`+to+`"`)},
	} {
		t.Run(name, func(t *testing.T) {
			conf, _ := open(t, "", c.retiredAt)
			answer(t, dir, c.facts, "", 0)
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
			if code != ExitUnavailable || !strings.Contains(errText, "which this host does not trust (unknown authority)") ||
				!strings.Contains(errText, "had already removed the old address's passkeys") || strings.Contains(errText, "NOT removed") || strings.Contains(errText, "--abandon") ||
				ran(t, "public-url-changed") || ran(t, "reenroll") {
				t.Fatalf("%d %q %q", code, out, errText)
			}
		})
	}

	// Giving the move up waits for no trusted certificate: nothing follows
	// it, so an untrusted one is reported and the command ends. The archive
	// is named unless varlatchd says the passkeys were not removed.
	for name, c := range map[string]struct{ facts, says string }{
		"abandon":                   {facts, ""},
		"abandon, journal behind":   {factsOf(to, "public", `,"recordedPublicUrl":"`+to+`"`), "The passkeys of " + from + " were removed (the move stopped before recording it). To get them back, restore the archive the move took, /var/lib/varlatch/backups/a.vlbackup"},
		"abandon, varlatchd silent": {`{"publicUrl":"` + to + `","listen":"` + plainAddr + `"}`, "Whether the passkeys of " + from + " were removed is unknown (varlatchd did not say). If they were, to get them back, restore the archive the move took, /var/lib/varlatch/backups/a.vlbackup"},
	} {
		t.Run(name, func(t *testing.T) {
			conf, journal := open(t, "", "")
			answer(t, dir, c.facts, "", 0)
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--abandon", "--config", conf)
			if code != 0 || c.says == "" && strings.Contains(out, "restore") || c.says != "" && !strings.Contains(out, c.says) {
				t.Fatalf("%d %q %q", code, out, errText)
			}
			if strings.Contains(c.facts, `"ingress":"public"`) && !strings.Contains(out, "  ! HTTPS certificate for vault2.example.com issued by Test Move CA, which this host does not trust (unknown authority)") {
				t.Fatalf("the certificate: %q", out)
			}
			if _, err := os.Stat(journal); !os.IsNotExist(err) {
				t.Fatal("the journal is still there")
			}
		})
	}

	// The running varlatchd must serve the journal's destination on the
	// journal's ingress, whatever the configuration file says now: before
	// the certificate is checked, and again right before the passkeys go.
	for name, c := range map[string]struct{ running, says string }{
		"running on the external ingress": {factsOf(to, "external", ""), "nothing was removed"},
		"running at another address":      {factsOf("https://elsewhere.example.com", "public", ""), "nothing was removed"},
		"running elsewhere, journal behind": {factsOf("https://elsewhere.example.com", "public", `,"recordedPublicUrl":"`+to+`"`),
			"the move had already removed the old address's passkeys"},
	} {
		t.Run(name, func(t *testing.T) {
			conf, journal := open(t, "", "")
			before, _ := os.ReadFile(journal)
			answer(t, dir, c.running, "", 0)
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
			if code != ExitUsage || !strings.Contains(errText, "not the move's destination, "+to+" (public ingress); "+c.says) ||
				ran(t, "public-url-changed") || strings.Contains(out, "HTTPS certificate") {
				t.Fatalf("%d %q %q", code, out, errText)
			}
			if after, _ := os.ReadFile(journal); string(after) != string(before) {
				t.Fatalf("the journal changed: %s", after)
			}
		})
	}
	t.Run("ingress changed before the removal", func(t *testing.T) {
		conf, _ := open(t, "acme_ca_root = "+rootFile(t)+"/ca.pem\n", "")
		answer(t, dir, facts, "", 0)
		// config check, move-facts (servesNewAddress), config check,
		// move-facts (awaitServing), then move-facts right before the removal.
		answerNth(t, dir, 5, factsOf(to, "external", ""), "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitUsage || !strings.Contains(out, "  ✓ HTTPS certificate for vault2.example.com (issued by Test Move CA)") ||
			!strings.Contains(errText, "varlatchd runs with "+to+" (external ingress), not the move's destination") || ran(t, "public-url-changed") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
	})

	t.Run("acme_ca_root unusable", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		missing := filepath.Join(t.TempDir(), "absent.pem")
		for value, want := range map[string]string{
			empty:    "acme_ca_root " + empty + " holds no PEM certificate",
			missing:  "cannot read acme_ca_root " + missing,
			"ca.pem": "acme_ca_root ca.pem is not an absolute path",
		} {
			conf, _ := open(t, "acme_ca_root = "+value+"\n", "")
			answer(t, dir, facts, "", 0)
			// Refused before varlatchd is asked anything, let alone restarted.
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
			if code != ExitConfig || !strings.Contains(errText, want) || calls(t, dir) != nil {
				t.Fatalf("%s: %d %q %q %q", value, code, out, errText, calls(t, dir))
			}
		}
	})

	// A new move to the public ingress checks acme_ca_root before it takes
	// the archive or changes anything.
	t.Run("acme_ca_root unusable, new move", func(t *testing.T) {
		confDir := t.TempDir()
		conf := filepath.Join(confDir, "varlatchd.conf")
		text := "public_url = " + from + "\nacme_ca_root = " + filepath.Join(confDir, "absent.pem") + "\n"
		if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		answer(t, dir, factsOf(from, "external", ""), "", 0)
		answerNth(t, dir, 3, facts, "", 0) // the candidate configuration's check
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--public-url", to, "--ingress", "public", "--yes", "--config", conf)
		if code != ExitConfig || !strings.Contains(errText, "cannot read acme_ca_root") || !strings.Contains(errText, "Nothing changed.") || ran(t, "backup") {
			t.Fatalf("%d %q %q %q", code, out, errText, calls(t, dir))
		}
		if raw, _ := os.ReadFile(conf); string(raw) != text {
			t.Fatalf("the configuration changed: %q", raw)
		}
		if _, err := os.Stat(filepath.Join(confDir, moveJournal)); !os.IsNotExist(err) {
			t.Fatal("a journal was written")
		}
	})

	// The path is read as varlatchd reads it: "dir/x/../ca.pem" is dir/ca.pem.
	t.Run("acme_ca_root trusted", func(t *testing.T) {
		conf, _ := open(t, "acme_ca_root =  "+rootFile(t)+"/x/../ca.pem  \n", "")
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitTempfail || !strings.Contains(out, "  ✓ HTTPS certificate for vault2.example.com (issued by Test Move CA)") || !ran(t, "public-url-changed") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
	})
}
