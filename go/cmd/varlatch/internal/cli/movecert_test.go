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
// serves the journal's destination on the journal's ingress and the
// destination's certificate verifies, and then asks varlatchd to remove
// them only while it runs with exactly that (public-url-changed --to
// --ingress --listen-https). An untrusted certificate, still served at the
// deadline, ends the move (exit 69, the journal kept, public-url-changed
// never run) saying this run removed no passkeys, with the command that
// starts the same move again; --abandon accepts it and names the archive
// to restore, conditionally unless the journal records the removal.
// acme_ca_root's roots count, read as varlatchd reads the path; one that is
// missing or holds no certificate is refused before varlatchd restarts. A
// varlatchd too old to guard the removal is refused before anything
// changes; one move at a time holds the journal's lock.
func TestMoveWaitsForATrustedCertificate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a Go installation's move runs on Linux")
	}
	noRoots(t)
	savedCert, savedPoll := moveCertTimeout, movePoll
	moveCertTimeout, movePoll = 0, 20*time.Millisecond // the certificate is polled once: an untrusted one ends the move at once
	t.Cleanup(func() { moveCertTimeout, movePoll = savedCert, savedPoll })

	const from, to = "https://vault.example.com", "https://vault2.example.com"
	const archive = "/var/lib/varlatch/backups/before move.vlbackup"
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
	// with address on ingress.
	factsOf := func(address, ingress string) string {
		https := "null"
		if ingress == "public" {
			https = `"` + tlsAddr + `"`
		}
		return `{"publicUrl":"` + address + `","ingress":"` + ingress + `","listen":"` + plainAddr + `","listenHttps":` + https + `,"tailnet":false,"installationAdmins":1,"publicUrlChangedGuard":true}`
	}
	facts := factsOf(to, "public")

	// open is an open move from the external ingress to the public one
	// (links for 6 hours), stopped after the configuration was written, in
	// a directory whose name holds a space.
	open := func(t *testing.T, extra, retiredAt string) (string, string) {
		t.Helper()
		confDir := filepath.Join(t.TempDir(), "my installation")
		if err := os.Mkdir(confDir, 0o755); err != nil {
			t.Fatal(err)
		}
		conf := filepath.Join(confDir, "varlatchd.conf")
		moved := "public_url = " + to + "\nlisten_https = " + tlsAddr + "\n" + extra
		if err := os.WriteFile(conf, []byte(moved), 0o644); err != nil {
			t.Fatal(err)
		}
		state, _ := json.Marshal(moveState{From: from, FromIngress: "external", To: to, ToIngress: "public", Archive: archive,
			StartedAt: "2026-12-03T00:00:00Z", PreviousConfig: "public_url = " + from + "\n", Config: moved, PasskeysRetiredAt: retiredAt, ReenrollHours: 6})
		journal := filepath.Join(confDir, moveJournal)
		if err := os.WriteFile(journal, state, 0o600); err != nil {
			t.Fatal(err)
		}
		return conf, journal
	}
	callOf := func(t *testing.T, sub string) []string {
		t.Helper()
		for _, c := range calls(t, dir) {
			if len(c) > 1 && c[1] == sub {
				return c
			}
		}
		return nil
	}
	ran := func(t *testing.T, sub string) bool { t.Helper(); return callOf(t, sub) != nil }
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
		quoted := "'" + conf + "'"
		again := "varlatch move --public-url " + to + " --ingress public --listen-https " + tlsAddr + " --reenroll-hours 6 --config " + quoted
		if code != ExitUnavailable || !strings.Contains(out, "  ✓ varlatchd answers") ||
			!strings.Contains(errText, "the HTTPS certificate for vault2.example.com is issued by Test Move CA, which this host does not trust (unknown authority)") ||
			!strings.Contains(errText, "; this run removed no passkeys.") || strings.Contains(errText, "NOT removed") ||
			!strings.Contains(errText, "`varlatch move --abandon --config "+quoted+"`") ||
			!strings.Contains(errText, "run `"+again+"`") || strings.Contains(out, "HTTPS certificate for vault2.example.com (issued by") {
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
			!strings.Contains(errText, "had already removed the old address's passkeys") || strings.Contains(errText, "removed no passkeys") || strings.Contains(errText, "--abandon") ||
			ran(t, "public-url-changed") || ran(t, "reenroll") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
	})

	// Giving the move up waits for no trusted certificate: nothing follows
	// it, so an untrusted one is reported and the command ends. The archive
	// is always named, and its restore command carries --config, quoted;
	// definitely when the journal records the removal, conditionally when
	// it does not (the removal can precede the record).
	restore := "`varlatch admin backup restore --in '" + archive + "' --config '"
	for name, c := range map[string]struct{ retiredAt, says string }{
		"abandon":                         {"", "If the passkeys of " + from + " were removed (a move that stopped right after removing them leaves no record), restore the archive the move took, " + archive + ": " + restore},
		"abandon after the passkeys went": {"2026-12-03T00:01:00Z", "The passkeys of " + from + " were removed at 2026-12-03T00:01:00Z. To get them back, restore the archive the move took, " + archive + ": " + restore},
	} {
		t.Run(name, func(t *testing.T) {
			conf, journal := open(t, "", c.retiredAt)
			answer(t, dir, facts, "", 0)
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--abandon", "--config", conf)
			if code != 0 || !strings.Contains(out, c.says+conf+"'` with varlatchd stopped") ||
				!strings.Contains(out, "  ! HTTPS certificate for vault2.example.com issued by Test Move CA, which this host does not trust (unknown authority)") {
				t.Fatalf("%d %q %q", code, out, errText)
			}
			if _, err := os.Stat(journal); !os.IsNotExist(err) {
				t.Fatal("the journal is still there")
			}
		})
	}

	// The running varlatchd must serve the journal's destination on the
	// journal's ingress, whatever the configuration file says now.
	for name, c := range map[string]struct{ running, retiredAt, says string }{
		"running on the external ingress":  {factsOf(to, "external"), "", "this run removed no passkeys"},
		"running at another address":       {factsOf("https://elsewhere.example.com", "public"), "", "this run removed no passkeys"},
		"running elsewhere, passkeys gone": {factsOf("https://elsewhere.example.com", "public"), "2026-12-03T00:01:00Z", "the move had already removed the old address's passkeys"},
	} {
		t.Run(name, func(t *testing.T) {
			conf, journal := open(t, "", c.retiredAt)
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

	// varlatchd itself refuses when it no longer runs with what was checked
	// (here: it says so, as a varlatchd restarted on another listener
	// would); the move stops with its answer and records nothing.
	t.Run("varlatchd refuses the removal", func(t *testing.T) {
		conf, journal := open(t, "acme_ca_root = "+rootFile(t)+"/ca.pem\n", "")
		answer(t, dir, facts, "", 0)
		// config check, move-facts (servesNewAddress), config check,
		// move-facts (awaitServing), move-facts (finish), then the removal.
		answerNth(t, dir, 6, "", "varlatchd admin public-url-changed: varlatchd runs with "+to+" (public ingress, listen_https 127.0.0.1:1), not listen_https "+tlsAddr+"; nothing was removed\n", 78)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitConfig || !strings.Contains(errText, "nothing was removed") || ran(t, "reenroll") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
		if raw, _ := os.ReadFile(journal); strings.Contains(string(raw), "passkeysRetiredAt") {
			t.Fatalf("the journal records a removal: %s", raw)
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

	// A new move checks, before it takes the archive or changes anything,
	// that the varlatchd program and the running daemon guard the removal,
	// and that acme_ca_root is usable.
	for name, c := range map[string]struct {
		first, second, third, extra, says string
	}{
		"old varlatchd program": {strings.Replace(factsOf(from, "external"), `,"publicUrlChangedGuard":true`, "", 1), factsOf(from, "external"), facts, "", "this varlatchd is older than this varlatch"},
		"old running varlatchd": {factsOf(from, "external"), strings.Replace(factsOf(from, "external"), `,"publicUrlChangedGuard":true`, "", 1), facts, "", "the running varlatchd is older than this varlatch"},
		"acme_ca_root unusable": {factsOf(from, "external"), factsOf(from, "external"), facts, "acme_ca_root = /nonexistent/ca.pem\n", "cannot read acme_ca_root /nonexistent/ca.pem"},
	} {
		t.Run("new move, "+name, func(t *testing.T) {
			confDir := t.TempDir()
			conf := filepath.Join(confDir, "varlatchd.conf")
			text := "public_url = " + from + "\n" + c.extra
			if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			answer(t, dir, c.first, "", 0)
			answerNth(t, dir, 2, c.second, "", 0)
			answerNth(t, dir, 3, c.third, "", 0) // the candidate configuration's check
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--public-url", to, "--ingress", "public", "--yes", "--config", conf)
			if code == 0 || !strings.Contains(errText, c.says) || !strings.Contains(errText, "Nothing changed.") || ran(t, "backup") {
				t.Fatalf("%d %q %q %q", code, out, errText, calls(t, dir))
			}
			if raw, _ := os.ReadFile(conf); string(raw) != text {
				t.Fatalf("the configuration changed: %q", raw)
			}
			if _, err := os.Stat(filepath.Join(confDir, moveJournal)); !os.IsNotExist(err) {
				t.Fatal("a journal was written")
			}
		})
	}

	// One move at a time: a second `varlatch move`, or --abandon, while one
	// runs ends at once and changes nothing.
	t.Run("another move is running", func(t *testing.T) {
		conf, journal := open(t, "", "")
		release, held, err := moveLock(journal + ".lock")
		if err != nil || !held {
			t.Fatal(held, err)
		}
		defer release()
		answer(t, dir, facts, "", 0)
		for _, args := range [][]string{{"--no-wait"}, {"--abandon"}} {
			code, out, errText := runMove(t, MapEnv{"PATH": dir}, append(args, "--config", conf)...)
			if code != ExitTempfail || !strings.Contains(errText, "another `varlatch move` is running") || calls(t, dir) != nil {
				t.Fatalf("%v: %d %q %q", args, code, out, errText)
			}
			if _, err := os.Stat(journal); err != nil {
				t.Fatalf("%v: the journal: %v", args, err)
			}
		}
	})

	// The path is read as varlatchd reads it: "dir/x/../ca.pem" is dir/ca.pem.
	// varlatchd is told what was checked, and the move's links last 6 hours.
	t.Run("acme_ca_root trusted", func(t *testing.T) {
		conf, _ := open(t, "acme_ca_root =  "+rootFile(t)+"/x/../ca.pem  \n", "")
		answer(t, dir, facts, "", 0)
		code, out, errText := runMove(t, MapEnv{"PATH": dir}, "--no-wait", "--config", conf)
		if code != ExitTempfail || !strings.Contains(out, "  ✓ HTTPS certificate for vault2.example.com (issued by Test Move CA)") {
			t.Fatalf("%d %q %q", code, out, errText)
		}
		want := "admin public-url-changed --from " + from + " --to " + to + " --ingress public --listen-https " + tlsAddr + " --config " + conf
		if got := strings.Join(callOf(t, "public-url-changed"), " "); got != want {
			t.Fatalf("varlatchd ran %q, not %q", got, want)
		}
		if got := strings.Join(callOf(t, "reenroll"), " "); !strings.Contains(got, "--hours 6") {
			t.Fatalf("reenroll: %q", got)
		}
	})
}
