// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/setup"
	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica"
)

// `varlatch setup` (internal docs/design/go-step6.md, decision 7, slice
// 6.4a): a Go installation on this host, from an empty one to a running
// unit. It changes the host (a user, /etc/varlatch, /var/lib/varlatch,
// the unit), so it runs as root and says so before anything. The work is
// package setup's; this reads the command line and the answers file, asks
// on a terminal, and shows the keys there.
//
// A Compose installation's setup is the TypeScript CLI's (decision 11):
// --dir names one, and is refused with the command to use.

// setupUsage is the Go installation's setup: what `varlatch help setup`
// prints (an accepted difference, go/README.md: the TypeScript usage is a
// Compose installation's).
const setupUsage = `Usage:
  sudo varlatch setup [--answers <file>] [--ingress public|proxy|localhost|tailnet] [--public-url <url>]
                      [--listen <host:port>] [--trusted-proxies <list>]
                      [--listen-https <host:port>] [--listen-http-redirect <host:port>|off]
                      [--acme-email <address>] [--acme-ca <url>] [--acme-ca-root <file>]
                      [--tailnet-hostname <name>] [--tailnet-tags <tags>] [--tailnet-port <port>]
                      [--tailnet-auth-key-file <file>] [--tailnet-https-port <port>]
                      [--backups host|bucket|hosted|bucket,hosted] [--backup-destinations-file <file>] [--backup-destination <name>]
                      [--pairing-code-file <file>] [--hosted-endpoint <https origin>] [--archive-store <origin>,<region>,<bucket>]
                      [--key-protection tpm2|host+tpm2|host|off] [--tpm2-pcrs <list>]
                      [--root-kek-out <file> --backup-key-out <file>] [--accept-slow-disk] [--accept-existing-user]
                      [--admin-link-out <file>] [--admin-wait <duration>] [--attest]
  sudo varlatch setup --restore <archive> --root-kek-file <file> --backup-key-file <file> [the flags above]
  sudo varlatch setup --restore-latest --download-token-file <file> --root-kek-file <file> --backup-key-file <file>
                       [--endpoint <https origin>] [--from replica|archive] [--chain <id> | --at <chain>:<sequence>]
  sudo varlatch setup --restore-latest --read-key-file <file> --archive-store <origin>,<region>,<bucket>
                       --root-kek-file <file> --backup-key-file <file> [--from replica|archive] [--chain <id> | --at <chain>:<sequence>]
                      [--tailscale-oauth-client-file <file> | --tailnet-control-url <https://IP[:port]> --headscale-api-key-file <file>]
               (a Go installation on this host: the varlatch user, /etc/varlatch/varlatchd.conf, the Root KEK and
                the backup key (root, 0600), the data directory after an fsync probe of its disk, and the varlatchd
                unit started; then the first administrator's passkey, from a one-time link shown on a terminal or,
                without one, written to --admin-link-out (setup waits --admin-wait, default 15m; 0s stops for a
                rerun); the keys, shown once on a terminal and pasted back, or without one written to the files
                --root-kek-out and --backup-key-out name; your Custody Attestation (asked, or --attest once the
                copies are stored off this host); the first backup, verified; and varlatch doctor. With --backups bucket,
                give --backup-destinations-file or set up a bucket on a terminal. The upload key is never a
                flag. On a terminal, setup offers to encrypt the two keys with the server's TPM when it has one that
                works; --key-protection answers that (off keeps root-only files), and --tpm2-pcrs also binds them to
                the machine's boot state. This does not protect against root on the running server. --answers names a JSON file of answers (flag names in camel case, such as publicUrl).
                A varlatch user that exists already must be a system account, or --accept-existing-user
                uses it anyway. A rerun continues where setup stopped and changes nothing
                once done; its journal is /etc/varlatch/setup.json. --restore restores an archive onto this fresh
                host with your two keys (installed root-only, never shown or copied) before varlatchd first
                starts; the archive's installation keeps its address (--public-url) and its passkeys. Exit 75
                when setup waits for you (the passkey, the keys' custody). A Compose installation's setup is the
                TypeScript CLI's, varlatch-ts)`

// SetupHelp is setupUsage, for the transcripts' accepted difference.
const SetupHelp = setupUsage

// setupArgs is setup's command line.
type setupArgs struct {
	given                  setup.Answers
	kekOut, bekOut         string
	acceptSlow, acceptUser bool
	linkOut                string
	adminWait              time.Duration
	attest                 bool
	restore, kekIn, bekIn  string
	hostedRestore          *setup.HostedRestore
}

// parseSetupArgs reads setup's command line and the answers file it names.
func parseSetupArgs(argv []string) (setupArgs, error) {
	p := setupArgs{adminWait: 15 * time.Minute}
	var answersFile string
	var latest bool
	var remote setup.HostedRestore
	var at string
	usage := func(msg string) error { return UsageErrorWithUsage("varlatch setup: "+msg, "\n"+setupUsage) }
	for i := 0; i < len(argv); i++ {
		// --name=value is --name value, split at the first "=", as the
		// other commands' options are.
		a, attached, hasValue := argv[i], "", false
		if strings.HasPrefix(a, "--") {
			if name, v, ok := strings.Cut(a, "="); ok {
				a, attached, hasValue = name, v, true
			}
		}
		value := func() (string, error) {
			if hasValue {
				if attached == "" {
					return "", usage(a + " needs a value")
				}
				return attached, nil
			}
			if i+1 >= len(argv) || argv[i+1] == "" {
				return "", usage(a + " needs a value")
			}
			i++
			return argv[i], nil
		}
		switch {
		case a == "--dir":
			return p, UsageError("varlatch setup: --dir names a Compose installation, which the Go CLI does not set up; run varlatch-ts setup --dir <directory> for one")
		case (a == "--accept-slow-disk" || a == "--accept-existing-user" || a == "--attest") && hasValue:
			return p, usage(a + " takes no value")
		case a == "--attest":
			p.attest = true
		case a == "--admin-link-out":
			v, err := value()
			if err != nil {
				return p, err
			}
			p.linkOut = v
		case a == "--admin-wait":
			v, err := value()
			if err != nil {
				return p, err
			}
			d, err := time.ParseDuration(v)
			if err != nil || d < 0 || d > 24*time.Hour {
				return p, usage("--admin-wait must be a duration from 0s to 24h, such as 15m (0s issues the link and stops)")
			}
			p.adminWait = d
		case a == "--accept-slow-disk":
			p.acceptSlow = true
		case a == "--accept-existing-user":
			p.acceptUser = true
		case a == "--restore-latest":
			if hasValue {
				return p, usage(a + " takes no value")
			}
			latest = true
		case a == "--download-token-file" || a == "--read-key-file" || a == "--endpoint" || a == "--storage-allow" || a == "--from" || a == "--chain" || a == "--at":
			v, err := value()
			if err != nil {
				return p, err
			}
			switch a {
			case "--download-token-file":
				remote.TokenFile = v
			case "--read-key-file":
				remote.ReadKeyFile = v
			case "--endpoint":
				origin, err := backup.HTTPSOrigin(v)
				if err != nil {
					return p, usage("--endpoint needs an HTTPS origin")
				}
				remote.Endpoint = origin
			case "--storage-allow":
				if _, err := hosted.ParseAllowPrefixes(v); err != nil {
					return p, usage(err.Error())
				}
				remote.StorageAllow = v
			case "--from":
				remote.From = v
			case "--chain":
				remote.Chain = v
			case "--at":
				at = v
			}
		case a == "--restore" || a == "--root-kek-file" || a == "--backup-key-file":
			v, err := value()
			if err != nil {
				return p, err
			}
			switch a {
			case "--restore":
				p.restore = v
			case "--root-kek-file":
				p.kekIn = v
			default:
				p.bekIn = v
			}
		case a == "--answers" || a == "--root-kek-out" || a == "--backup-key-out":
			v, err := value()
			if err != nil {
				return p, err
			}
			switch a {
			case "--answers":
				answersFile = v
			case "--root-kek-out":
				p.kekOut = v
			default:
				p.bekOut = v
			}
		case strings.HasPrefix(a, "--"):
			f, ok := setup.FlagNamed(strings.TrimPrefix(a, "--"))
			if !ok {
				return p, usage("unknown option " + shownArgument(argv[i]))
			}
			v, err := value()
			if err != nil {
				return p, err
			}
			f.Set(&p.given, v)
		default:
			return p, usage("unexpected argument " + shownArgument(a))
		}
	}
	if answersFile != "" {
		fromFile, err := readAnswers(answersFile)
		if err != nil {
			return p, err
		}
		// A flag wins over the file; the two never disagree silently.
		if differ := p.given.Merge(fromFile); len(differ) > 0 {
			return p, usage("--" + strings.Join(differ, ", --") + " differs from the answers file " + answersFile)
		}
	}
	if (p.kekOut == "") != (p.bekOut == "") {
		return p, usage("--root-kek-out and --backup-key-out go together")
	}
	if latest {
		if p.restore != "" || (remote.TokenFile == "") == (remote.ReadKeyFile == "") {
			return p, usage("--restore-latest needs one credential file (--download-token-file or --read-key-file) and cannot be combined with --restore")
		}
		if remote.ReadKeyFile != "" {
			if remote.Endpoint != "" || p.given.ArchiveStore == "" {
				return p, usage("--read-key-file needs --archive-store <origin>,<region>,<bucket> for a direct storage restore")
			}
			if _, err := parseRecover("list", []string{"--read-key-file", remote.ReadKeyFile, "--archive-store", p.given.ArchiveStore}); err != nil {
				return p, usage(err.Error())
			}
			remote.ArchiveStore, p.given.ArchiveStore = p.given.ArchiveStore, ""
		}
		if remote.From != "" && remote.From != "replica" && remote.From != "archive" {
			return p, usage("--from must be replica or archive")
		}
		if at != "" {
			chain, seq, ok := strings.Cut(at, ":")
			if _, err := strconv.ParseUint(seq, 10, 64); !ok || err != nil || remote.Chain != "" {
				return p, usage("--at needs <chain>:<sequence> and cannot be combined with --chain")
			}
			remote.Chain, remote.Sequence = chain, seq
		}
		if at != "" || remote.Chain != "" {
			chain, err := replica.ParseChainID(remote.Chain)
			if err != nil || chain.IsZero() || remote.From == "archive" {
				return p, usage("select a valid replica chain with --chain or --at, and omit --from archive")
			}
		}
		p.hostedRestore = &remote
	} else if remote != (setup.HostedRestore{}) || at != "" {
		return p, usage("hosted options require --restore-latest")
	}
	restoring := p.restore != "" || latest
	switch {
	case !restoring && (p.kekIn != "" || p.bekIn != ""):
		return p, usage("--root-kek-file and --backup-key-file are a restore's keys: give them with --restore <archive>")
	case restoring && (p.kekIn == "" || p.bekIn == ""):
		return p, usage("--restore needs your two keys: --root-kek-file <file> --backup-key-file <file>")
	case restoring && p.kekOut != "":
		return p, usage("--restore installs the keys you give: it writes no copies (--root-kek-out, --backup-key-out)")
	}
	return p, nil
}

// setupCommand is `setup`'s partial: every form of it.
func setupCommand(r *Run) (bool, error) {
	args, err := parseSetupArgs(r.Args)
	if err != nil {
		return true, err
	}
	if runtime.GOOS != "linux" {
		return true, Fail("varlatch setup: a Go installation is set up on a Linux host with systemd", ExitFailure)
	}
	if os.Geteuid() != 0 {
		return true, Fail("varlatch setup changes this host (the varlatch user, /etc/varlatch, /var/lib/varlatch, the unit): run it as root: sudo varlatch setup", ExitDenied)
	}
	varlatchd, err := r.locateVarlatchd("varlatch setup")
	if err != nil {
		return true, err
	}
	o := setup.Options{
		Host:  setup.SystemHost{Varlatchd: varlatchd, Env: varlatchdEnviron(r)},
		Given: args.given, RootKEKOut: args.kekOut, BackupKeyOut: args.bekOut, AcceptSlowDisk: args.acceptSlow, AcceptExistingUser: args.acceptUser,
		AdminLinkOut: args.linkOut, AdminWait: args.adminWait, Attest: args.attest,
		Restore: args.restore, HostedRestore: args.hostedRestore, RootKEKIn: args.kekIn, BackupKeyIn: args.bekIn,
		Doctor:    func(context.Context) (bool, error) { return r.setupDoctor() },
		Say:       func(line string) error { return r.out(line + "\n") },
		StopAfter: r.Getenv("VARLATCH_SETUP_STOP_AFTER"),
	}
	// In assisted mode a coding agent reads the terminal: setup asks and
	// shows nothing there, so the link and the keys go to the files named.
	if !r.Assisted.On && isTerminal(r.Stdin) && isTerminal(r.Stdout) {
		o.Ask = setupAsker{newTerminalPrompter(r)}
		o.ShowKeys = func(kek, bek []byte) error { return r.showKeys(kek, bek) }
		o.ShowLink = func(link, expires string) error { return r.showEnrollLink(link, expires) }
	}
	err = setup.Run(context.Background(), o)
	var usageErr *setup.UsageError
	switch {
	case err == nil:
		return true, r.setupWebUpgrade(o.Ask, varlatchd)
	case errors.Is(err, setup.ErrPending):
		return true, Fail("varlatch "+strings.TrimPrefix(err.Error(), "setup: "), ExitTempfail)
	case errors.Is(err, setup.ErrDoctor):
		return true, Fail("varlatch setup is done, but "+strings.TrimPrefix(err.Error(), "setup: "), ExitFailure)
	case errors.Is(err, setup.ErrStopped):
		return true, Fail("varlatch setup: stopped after "+o.StopAfter+" (VARLATCH_SETUP_STOP_AFTER); run setup again to continue", ExitTempfail)
	case errors.As(err, &usageErr), errors.Is(err, setup.ErrNotAnswered):
		return true, UsageError("varlatch " + strings.TrimPrefix(err.Error(), "setup: "))
	case errors.Is(err, errInputEnded):
		return true, Fail("varlatch setup: the input ended before an answer; run setup again to continue", ExitFailure)
	default:
		return true, Fail("varlatch "+strings.TrimPrefix(err.Error(), "setup: "), ExitFailure)
	}
}

// readAnswers reads an answers file: a JSON object of answers, nothing
// else.
func readAnswers(path string) (setup.Answers, error) {
	var a setup.Answers
	raw, err := os.ReadFile(path)
	if err != nil {
		return a, Fail("varlatch setup: cannot read the answers file "+filepath.Clean(path)+": "+err.Error(), ExitFailure)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, UsageError("varlatch setup: the answers file " + filepath.Clean(path) + " is not a JSON object of answers: " + err.Error())
	}
	return a, nil
}

// showKeys shows the two keys on the terminal, once, with what to do with
// them (setup checks they are kept with 6.4b).
func (r *Run) showKeys(kek, bek []byte) error {
	return r.out("\nThe installation's two keys. Store each in your password manager now, off this host: without them,\n" +
		"no backup of this installation can ever be restored. They are shown this once; setup keeps no other copy\n" +
		"than the unit's own, root-only, in /etc/varlatch.\n\n" +
		"  Root KEK:   " + string(kek) + "\n" +
		"  Backup key: " + string(bek) + "\n\n")
}

// setupAsker is the terminal prompter as package setup asks.
type setupAsker struct{ p *terminalPrompter }

func (a setupAsker) Choose(q string, options []string, preselected int) (int, error) {
	return a.p.choose(q, options, preselected)
}
func (a setupAsker) Confirm(q string, defaultYes bool) (bool, error) {
	return a.p.confirm(q, defaultYes)
}
func (a setupAsker) Text(q, defaultValue string) (string, error) { return a.p.text(q, defaultValue) }

// Secret is the hidden prompt (secretinput's): nothing typed is echoed.
func (a setupAsker) Secret(q string) ([]byte, error) {
	v, err := a.p.r.promptHidden(q)
	return []byte(v), err
}

// enrollLinkPattern is a first administrator's link as varlatchd prints it:
// the public URL, /enroll#, and the token of its bootstrap, or, for an
// administrator who never enrolled a passkey, of its recovery.
var enrollLinkPattern = regexp.MustCompile(`^https?://[^\s#/]+(/[^\s#]*)?/enroll#(vlt_(?:setup|recover)_[A-Za-z0-9_-]+)$`)

// showEnrollLink shows the first administrator's one-time link on the
// terminal, once per run: the one writer that shows its token, which the
// fail-safe redacts everywhere else.
func (r *Run) showEnrollLink(link, expires string) error {
	m := enrollLinkPattern.FindStringSubmatch(link)
	if m == nil {
		return Fail("varlatch setup: varlatchd answered an enrollment link this varlatch does not recognise; nothing of it was printed", ExitFailure)
	}
	if err := r.out("\nOpen this one-time link in the browser where you will sign in, and create the first administrator's\n" +
		"passkey. It works once and expires " + Printable(expires) + "; setup waits for it, and a rerun gives a new one.\n\n"); err != nil {
		return err
	}
	return r.outShowing("  "+link+"\n\n", m[2])
}

// setupDoctor is setup's last step: what `varlatch doctor` found, and
// whether every mandatory check passed. With a mandatory check failing the
// whole report is shown; otherwise one line, each advisory check that
// failed, and each mandatory one that could not be made: on a new
// installation most of the report says that what was just made is there.
func (r *Run) setupDoctor() (bool, error) {
	report, err := r.varlatchdDoctor("")
	if err != nil {
		return false, err
	}
	report.Checks = append(report.Checks, doctorCLIChecks(report, "")...)
	var later []string
	for _, c := range report.Checks {
		// Whether live updates reach a browser, only a browser can tell.
		unknown := c.Status == "unknown" && c.Class == "mandatory" && c.ID != "realtime.browser"
		if c.Status != "fail" && !unknown {
			continue
		}
		if c.Status == "fail" && c.Class == "mandatory" {
			if err := r.out("\nvarlatch doctor:\n"); err != nil {
				return false, err
			}
			return false, r.showDoctor(report)
		}
		line := "  - " + c.Title
		if unknown {
			line += " (could not be checked)"
		}
		if c.Detail != "" {
			line += ": " + c.Detail
		}
		if c.Remedy != "" {
			line += "\n    to do: " + c.Remedy
		}
		later = append(later, clientctx.MaskUserinfoInText(line)+"\n")
	}
	if len(later) == 0 {
		return true, r.out("\nvarlatch doctor found no problem.\n")
	}
	return true, r.out("\nvarlatch doctor found nothing that stops Varlatch. Worth a look (sudo varlatch doctor shows everything):\n" + strings.Join(later, ""))
}
