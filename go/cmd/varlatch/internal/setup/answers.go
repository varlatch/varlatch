// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/varlatch/varlatch/go/lib/tailcontrol"
)

// Answers are setup's answers: one per question, each with its flag (the
// JSON name is the answers file's, the flag the same words with dashes).
// Nothing in them is secret: a key is never an answer, and the tailnet's
// auth key is a file's path.
type Answers struct {
	// Ingress is how people reach Varlatch: public (varlatchd serves HTTPS
	// with ACME), proxy (your own reverse proxy in front of the plain
	// listener), localhost (this machine only) or tailnet.
	Ingress   string `json:"ingress,omitempty"`
	PublicURL string `json:"publicUrl,omitempty"`
	// Listen is the plain listener (127.0.0.1:8686 by default).
	Listen         string `json:"listen,omitempty"`
	TrustedProxies string `json:"trustedProxies,omitempty"`
	// Public HTTPS (ingress public).
	ListenHTTPS        string `json:"listenHttps,omitempty"`
	ListenHTTPRedirect string `json:"listenHttpRedirect,omitempty"`
	ACMEEmail          string `json:"acmeEmail,omitempty"`
	ACMECA             string `json:"acmeCa,omitempty"`
	ACMECARoot         string `json:"acmeCaRoot,omitempty"`
	// The tailnet (ingress tailnet).
	TailnetHostname    string `json:"tailnetHostname,omitempty"`
	TailnetTags        string `json:"tailnetTags,omitempty"`
	TailnetPort        string `json:"tailnetPort,omitempty"`
	TailnetAuthKeyFile string `json:"tailnetAuthKeyFile,omitempty"`
	// TailnetHTTPSPort is the tailnet browser endpoint's port (off unless
	// given): the dashboard reads tailnet-protected values through it.
	TailnetHTTPSPort string `json:"tailnetHttpsPort,omitempty"`
	// TailscaleOAuthClientFile is a restore's authority over the tailnet
	// (an OAuth client with the devices:core scope only, go-step7 O4): the
	// restored node takes the dead one's name over, by rename, rather than
	// waiting for it to be deleted. A path; varlatchd reads it.
	TailscaleOAuthClientFile string `json:"tailscaleOAuthClientFile,omitempty"`
	// TailnetControlURL is a self-hosted control server's URL (Headscale:
	// https://<its IP>[:port], tailnet_control_url), canonical; "" for
	// Tailscale's. A restore's only, for now.
	TailnetControlURL string `json:"tailnetControlUrl,omitempty"`
	// HeadscaleAPIKeyFile is a restore's authority over a self-hosted
	// control server: a Headscale API key expiring within the hour, in a
	// file (0600); varlatchd reads it, takes the dead node's name over and
	// expires the key.
	HeadscaleAPIKeyFile string `json:"headscaleApiKeyFile,omitempty"`
	// Backups: where archives go (Decision 7). Backups is "host" (this host
	// only), "bucket" (an S3-compatible destination), "hosted"
	// (Varlatch's hosted backup service, paired with a Pairing Code:
	// ADR-0040, "Setup") or "bucket,hosted" (both: the hosted destination is
	// additional to the bucket).
	Backups                string `json:"backups,omitempty"`
	BackupDestinationsFile string `json:"backupDestinationsFile,omitempty"`
	BackupDestination      string `json:"backupDestination,omitempty"`
	// HostedEndpoint is the hosted backup service's origin (default
	// https://backup.varlatch.com); ArchiveStore pins the archive store an
	// Archive Read Key reads (<origin>,<region>,<bucket>), for a service
	// other than the default one. PairingCodeFile is a file holding the
	// Pairing Code, for a run without a terminal: its path only is kept
	// here, never the code.
	HostedEndpoint  string `json:"hostedEndpoint,omitempty"`
	ArchiveStore    string `json:"archiveStore,omitempty"`
	PairingCodeFile string `json:"pairingCodeFile,omitempty"`
	// KeyProtection is how the two keys setup makes, or a restore installs,
	// are encrypted on this host: tpm2, host+tpm2 or host (systemd-creds
	// --with-key), off for root-only files, "" when it was not answered
	// (root-only files). TPM2PCRs also binds them to these TPM registers.
	KeyProtection string `json:"keyProtection,omitempty"`
	TPM2PCRs      string `json:"tpm2Pcrs,omitempty"`
}

// HasBucket is whether archives go to a bucket the operator named.
func (a *Answers) HasBucket() bool { return a.Backups == "bucket" || a.Backups == "bucket,hosted" }

// HasHosted is whether archives go to the hosted backup service.
func (a *Answers) HasHosted() bool { return a.Backups == "hosted" || a.Backups == "bucket,hosted" }

// backupsValue is --backups as kept: "hosted,bucket" is "bucket,hosted".
func backupsValue(v string) string {
	if v == "hosted,bucket" {
		return "bucket,hosted"
	}
	return v
}

// Flag is one answer's flag.
type Flag struct {
	Name string // as on the command line, without the dashes
	Set  func(a *Answers, v string)
	Get  func(a *Answers) string
}

// Flags are the answers' flags, in the order the questions come.
var Flags = []Flag{
	{"ingress", func(a *Answers, v string) { a.Ingress = v }, func(a *Answers) string { return a.Ingress }},
	{"public-url", func(a *Answers, v string) { a.PublicURL = v }, func(a *Answers) string { return a.PublicURL }},
	{"listen", func(a *Answers, v string) { a.Listen = v }, func(a *Answers) string { return a.Listen }},
	{"trusted-proxies", func(a *Answers, v string) { a.TrustedProxies = v }, func(a *Answers) string { return a.TrustedProxies }},
	{"listen-https", func(a *Answers, v string) { a.ListenHTTPS = v }, func(a *Answers) string { return a.ListenHTTPS }},
	{"listen-http-redirect", func(a *Answers, v string) { a.ListenHTTPRedirect = v }, func(a *Answers) string { return a.ListenHTTPRedirect }},
	{"acme-email", func(a *Answers, v string) { a.ACMEEmail = v }, func(a *Answers) string { return a.ACMEEmail }},
	{"acme-ca", func(a *Answers, v string) { a.ACMECA = v }, func(a *Answers) string { return a.ACMECA }},
	{"acme-ca-root", func(a *Answers, v string) { a.ACMECARoot = v }, func(a *Answers) string { return a.ACMECARoot }},
	{"tailnet-hostname", func(a *Answers, v string) { a.TailnetHostname = v }, func(a *Answers) string { return a.TailnetHostname }},
	{"tailnet-tags", func(a *Answers, v string) { a.TailnetTags = v }, func(a *Answers) string { return a.TailnetTags }},
	{"tailnet-port", func(a *Answers, v string) { a.TailnetPort = v }, func(a *Answers) string { return a.TailnetPort }},
	{"tailnet-auth-key-file", func(a *Answers, v string) { a.TailnetAuthKeyFile = v }, func(a *Answers) string { return a.TailnetAuthKeyFile }},
	{"tailnet-https-port", func(a *Answers, v string) { a.TailnetHTTPSPort = v }, func(a *Answers) string { return a.TailnetHTTPSPort }},
	{"tailscale-oauth-client-file", func(a *Answers, v string) { a.TailscaleOAuthClientFile = v }, func(a *Answers) string { return a.TailscaleOAuthClientFile }},
	{"tailnet-control-url", func(a *Answers, v string) { a.TailnetControlURL = v }, func(a *Answers) string { return a.TailnetControlURL }},
	{"headscale-api-key-file", func(a *Answers, v string) { a.HeadscaleAPIKeyFile = v }, func(a *Answers) string { return a.HeadscaleAPIKeyFile }},
	{"backups", func(a *Answers, v string) { a.Backups = backupsValue(v) }, func(a *Answers) string { return a.Backups }},
	{"backup-destinations-file", func(a *Answers, v string) { a.BackupDestinationsFile = v }, func(a *Answers) string { return a.BackupDestinationsFile }},
	{"backup-destination", func(a *Answers, v string) { a.BackupDestination = v }, func(a *Answers) string { return a.BackupDestination }},
	{"hosted-endpoint", func(a *Answers, v string) { a.HostedEndpoint = v }, func(a *Answers) string { return a.HostedEndpoint }},
	{"archive-store", func(a *Answers, v string) { a.ArchiveStore = v }, func(a *Answers) string { return a.ArchiveStore }},
	{"pairing-code-file", func(a *Answers, v string) { a.PairingCodeFile = v }, func(a *Answers) string { return a.PairingCodeFile }},
	{"key-protection", func(a *Answers, v string) { a.KeyProtection = v }, func(a *Answers) string { return a.KeyProtection }},
	{"tpm2-pcrs", func(a *Answers, v string) { a.TPM2PCRs = v }, func(a *Answers) string { return a.TPM2PCRs }},
}

// FlagNamed is the flag of that name.
func FlagNamed(name string) (Flag, bool) {
	for _, f := range Flags {
		if f.Name == name {
			return f, true
		}
	}
	return Flag{}, false
}

// Ingress modes.
const (
	Public    = "public"
	Proxy     = "proxy"
	Localhost = "localhost"
	Tailnet   = "tailnet"
)

// Defaults.
const (
	DefaultListen          = "127.0.0.1:8686"
	DefaultLocalhostURL    = "http://localhost:8686"
	DefaultTrustedProxies  = "127.0.0.1,::1"
	DefaultListenHTTPS     = ":443"
	DefaultTailnetHostname = "varlatch"
	DefaultTailnetTags     = "tag:varlatch"
	DefaultTailnetPort     = "8687"
	// DefaultTailnetHTTPSPort is the browser endpoint's, when it is asked for.
	DefaultTailnetHTTPSPort = "8688"
	DefaultDestination      = "offsite"
	// Off answers a question with no.
	Off = "off"
)

// Merge fills what a is missing from b, and says which answers of b differ
// from a's (a set answer is kept: the journal's answers are final).
func (a *Answers) Merge(b Answers) (differ []string) {
	for _, f := range Flags {
		got, given := f.Get(a), f.Get(&b)
		switch {
		case given == "":
		case got == "":
			f.Set(a, given)
		case got != given:
			differ = append(differ, f.Name)
		}
	}
	return differ
}

// Missing is the first question without an answer that the answers so far
// call for, "" when every one is answered.
func (a *Answers) Missing() string { return a.missing(false) }

// missing is Missing; answered is a journal whose answers are done: one of
// a release that did not ask a tailnet installation for its address is
// complete without it.
func (a *Answers) missing(answered bool) string {
	if a.Ingress == "" {
		return "ingress"
	}
	if a.PublicURL == "" && (a.Ingress == Public || a.Ingress == Proxy || a.Ingress == Tailnet && !answered) {
		return "public-url"
	}
	if a.Ingress == Tailnet {
		if a.TailnetAuthKeyFile == "" {
			return "tailnet-auth-key-file"
		}
	}
	if a.Backups == "" {
		return "backups"
	}
	if a.HasBucket() && a.BackupDestinationsFile == "" {
		return "backup-destinations-file"
	}
	return ""
}

// optional is the first question without an answer that has a default, and
// is asked where there is someone to ask.
func (a *Answers) optional() string {
	if a.Ingress == Tailnet && a.TailnetControlURL == "" && a.TailnetHTTPSPort == "" {
		return "tailnet-https-port"
	}
	return ""
}

// Defaults fills the answers that have a default.
func (a *Answers) Defaults() {
	if a.Listen == "" {
		a.Listen = DefaultListen
	}
	switch a.Ingress {
	case Localhost:
		if a.PublicURL == "" {
			a.PublicURL = "http://localhost:" + portOf(a.Listen)
		}
	case Proxy:
		if a.TrustedProxies == "" {
			a.TrustedProxies = DefaultTrustedProxies
		}
	case Public:
		if a.ListenHTTPS == "" {
			a.ListenHTTPS = DefaultListenHTTPS
		}
	case Tailnet:
		// The address people open is a proxy's on this host, as with
		// ingress proxy.
		if a.TrustedProxies == "" && strings.HasPrefix(a.PublicURL, "https://") {
			a.TrustedProxies = DefaultTrustedProxies
		}
		if a.TailnetHostname == "" {
			a.TailnetHostname = DefaultTailnetHostname
		}
		if a.TailnetTags == "" {
			a.TailnetTags = DefaultTailnetTags
		}
		if a.TailnetPort == "" {
			a.TailnetPort = DefaultTailnetPort
		}
		if a.TailnetHTTPSPort == "" {
			a.TailnetHTTPSPort = Off
		}
	}
	if a.HasBucket() && a.BackupDestination == "" {
		a.BackupDestination = DefaultDestination
	}
}

func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return "8686"
}

// isLoopback: localhost or a loopback address (an empty host is every
// address).
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var (
	dnsName  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// emailAddress is varlatchd's own check of acme_email.
	emailAddress = regexp.MustCompile(`^[^\s@:/]+@[^\s@:/]+\.[^\s@:/]+$`)
)

// checkPublicURL is the check of the address people open. Its error never
// repeats the address, whose user name or password it could hold.
func checkPublicURL(ingress, address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be an origin such as https://varlatch.example.com, without a user name, password, path or query")
	}
	host := strings.ToLower(u.Hostname())
	loopback := isLoopback(host)
	switch {
	case ingress == Localhost && (u.Scheme != "http" || !loopback):
		return errors.New("with ingress localhost, must be http://localhost:<port>")
	case ingress == Tailnet && u.Scheme == "http" && loopback:
		// Reached through a tunnel to the plain listener.
	case ingress != Localhost && u.Scheme != "https":
		return errors.New("must be https")
	case ingress == Public && (net.ParseIP(host) != nil || !dnsName.MatchString(host)):
		return errors.New("with ingress public, must name a DNS name a certificate can hold")
	}
	return nil
}

// CheckSignInAddress is the check of an address someone signs in at: https,
// or http to this machine (a local trial, or a tunnel to the plain
// listener), the only two a browser allows a passkey on. It is
// checkPublicURL's rule for a tailnet installation, whose address is either.
func CheckSignInAddress(address string) error {
	if address == "" {
		return errors.New("an address is needed here")
	}
	return checkPublicURL(Tailnet, address)
}

// TypedAddress is the address as someone types it: a bare domain name is
// its https:// address.
func TypedAddress(v string) string {
	v = strings.TrimRight(strings.TrimSpace(v), "/")
	host, _, _ := strings.Cut(v, ":")
	if dnsName.MatchString(strings.ToLower(host)) {
		return "https://" + v
	}
	return v
}

// Check is the answers' own checks (varlatchd checks the configuration they
// make, too): a usage error names the flag. Nothing in an error repeats a
// URL's user name or password.
func (a *Answers) Check() error {
	bad := func(flag, msg string) error { return fmt.Errorf("--%s: %s", flag, msg) }
	switch a.Ingress {
	case Public, Proxy, Localhost, Tailnet:
	default:
		return bad("ingress", "must be public, proxy, localhost or tailnet")
	}
	if a.PublicURL != "" {
		if err := checkPublicURL(a.Ingress, a.PublicURL); err != nil {
			return bad("public-url", err.Error())
		}
	}
	for _, l := range []struct{ flag, v string }{{"listen", a.Listen}, {"listen-https", a.ListenHTTPS}} {
		if l.v == "" {
			continue
		}
		if _, p, err := net.SplitHostPort(l.v); err != nil || p == "" {
			return bad(l.flag, "must be host:port, such as 127.0.0.1:8686")
		}
	}
	if r := a.ListenHTTPRedirect; r != "" && r != "off" {
		if _, _, err := net.SplitHostPort(r); err != nil {
			return bad("listen-http-redirect", "must be host:port or off")
		}
	}
	tailnetPort := 0 // compared as varlatchd does, by value
	if a.Ingress == Tailnet {
		if !hostName.MatchString(a.TailnetHostname) {
			return bad("tailnet-hostname", "must be a host name (lower-case letters, digits and -)")
		}
		n, err := strconv.Atoi(a.TailnetPort)
		if err != nil || n < 1 || n > 65535 {
			return bad("tailnet-port", "must be a port from 1 to 65535")
		}
		tailnetPort = n
		if !strings.HasPrefix(a.TailnetAuthKeyFile, "/") {
			return bad("tailnet-auth-key-file", "must be an absolute path")
		}
	}
	if p := a.TailnetHTTPSPort; p != "" && p != Off {
		n, err := strconv.Atoi(p)
		switch {
		case a.Ingress != Tailnet:
			return bad("tailnet-https-port", "goes with ingress tailnet only")
		case err != nil || n < 1 || n > 65535:
			return bad("tailnet-https-port", "must be a port from 1 to 65535, or off")
		case n == tailnetPort:
			return bad("tailnet-https-port", "must differ from --tailnet-port ("+a.TailnetPort+")")
		case a.TailnetControlURL != "":
			return bad("tailnet-https-port", "serves a Tailscale certificate, which a self-hosted control server (--tailnet-control-url) does not issue")
		}
	}
	if a.TailscaleOAuthClientFile != "" {
		if a.Ingress != Tailnet {
			return bad("tailscale-oauth-client-file", "goes with ingress tailnet only: it takes the old node's tailnet name over")
		}
		if !strings.HasPrefix(a.TailscaleOAuthClientFile, "/") {
			return bad("tailscale-oauth-client-file", "must be an absolute path (the client is read by varlatchd, never by setup)")
		}
		if a.TailnetControlURL != "" {
			return bad("tailscale-oauth-client-file", "is Tailscale's authority, and --tailnet-control-url names a self-hosted control server: give --headscale-api-key-file instead")
		}
	}
	if a.TailnetControlURL != "" {
		if a.Ingress != Tailnet {
			return bad("tailnet-control-url", "goes with ingress tailnet only")
		}
		canonical, why := tailcontrol.CanonicalControlURL(a.TailnetControlURL)
		if why != "" {
			return bad("tailnet-control-url", why)
		}
		if canonical != a.TailnetControlURL {
			return bad("tailnet-control-url", "is written "+canonical+" (as varlatchd and varlatch migrate spell it)")
		}
	}
	if a.HeadscaleAPIKeyFile != "" {
		if a.TailnetControlURL == "" {
			return bad("headscale-api-key-file", "goes with --tailnet-control-url: it is a self-hosted control server's authority (Tailscale's is --tailscale-oauth-client-file)")
		}
		if !strings.HasPrefix(a.HeadscaleAPIKeyFile, "/") {
			return bad("headscale-api-key-file", "must be an absolute path (the key is read by varlatchd, never by setup)")
		}
	}
	for _, p := range []struct{ flag, v string }{{"acme-ca-root", a.ACMECARoot}, {"backup-destinations-file", a.BackupDestinationsFile}} {
		if p.v != "" && !strings.HasPrefix(p.v, "/") {
			return bad(p.flag, "must be an absolute path")
		}
	}
	switch a.Backups {
	case "host", "bucket", "hosted", "bucket,hosted":
	default:
		return bad("backups", "must be host, bucket, hosted or bucket,hosted")
	}
	if err := a.validHosted(); err != nil {
		return err
	}
	if a.Ingress == Localhost {
		// This machine only: the listener on a loopback address, and no
		// proxy in front of it to trust.
		if host, _, err := net.SplitHostPort(a.Listen); a.Listen != "" && err == nil && !isLoopback(host) {
			return bad("listen", "with ingress localhost, must be on a loopback address, such as 127.0.0.1:8686")
		}
		if a.TrustedProxies != "" {
			return bad("trusted-proxies", "is for --ingress proxy, not localhost")
		}
	}
	if a.Ingress != Public && (a.ListenHTTPS != "" || a.ACMEEmail != "" || a.ACMECA != "" || a.ACMECARoot != "" || a.ListenHTTPRedirect != "") {
		return errors.New("--listen-https, --listen-http-redirect and --acme-* are for --ingress public")
	}
	return nil
}
