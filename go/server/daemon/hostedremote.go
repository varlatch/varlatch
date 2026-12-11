// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
)

// Remote checks of a hosted copy from the host (ADR-0040):
//
//	varlatchd admin backup run --json --verify-remote (--download-token-file <f> | --read-key-file <f>)
//	varlatchd admin backup verify-remote --archive <id> [--destination <name>] (--download-token-file <f> | --read-key-file <f>) [--json]
//
// The host command, as root, reads the file and hands its content to
// varlatchd for that one call through the control socket (the request's
// secret, never an argument), or to its offline run in this process.
// varlatchd never writes it, logs it or puts it in an error. Over the
// socket, the file's option becomes --read-credential token|key, which is
// refused without the secret beside it.

// readCredentialFlags are the public options naming a credential's file,
// and the kind each is.
var readCredentialFlags = map[string]string{"--download-token-file": "token", "--read-key-file": "key"}

// remoteArgs are a remote check's arguments.
type remoteArgs struct {
	verb        string // run or verify-remote
	json        bool
	archive     string
	destination string
	// file and kind are the public form's credential file; kind alone, the
	// socket's form (--read-credential).
	file string
	kind string
}

var archiveIDForm = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

const (
	verifyRemoteForms = "varlatchd admin backup run --json --verify-remote [--download-token-file <file> | --read-key-file <file>] | " +
		"varlatchd admin backup verify-remote --archive <id> [--destination <name>] (--download-token-file <file> | --read-key-file <file>) [--json]"
	verifyRemoteUsage = "Usage: " + verifyRemoteForms
)

// parseRemoteArgs reads run's and verify-remote's options. public is the
// host command's form (a credential file); otherwise the socket's
// (--read-credential). ok false is a usage error.
func parseRemoteArgs(rest []string, public bool) (remoteArgs, bool) {
	if len(rest) == 0 || rest[0] != "run" && rest[0] != "verify-remote" {
		return remoteArgs{}, false
	}
	a := remoteArgs{verb: rest[0]}
	verify := false
	seen := map[string]bool{}
	for i := 1; i < len(rest); i++ {
		flag := rest[i]
		if seen[flag] {
			return a, false
		}
		seen[flag] = true
		switch flag {
		case "--json":
			a.json = true
			continue
		case "--verify-remote":
			verify = true
			continue
		}
		if i+1 >= len(rest) || rest[i+1] == "" {
			return a, false
		}
		v := rest[i+1]
		i++
		switch kind, isFile := readCredentialFlags[flag]; {
		case isFile && public && a.kind == "":
			a.file, a.kind = v, kind
		case flag == "--read-credential" && !public && a.kind == "" && (v == "token" || v == "key"):
			a.kind = v
		case flag == "--archive" && a.verb == "verify-remote" && archiveIDForm.MatchString(v):
			a.archive = v
		case flag == "--destination" && a.verb == "verify-remote" && backup.HostedNamePattern.MatchString(v):
			a.destination = v
		default:
			return a, false
		}
	}
	if a.verb == "run" {
		return a, a.json && verify && a.kind != ""
	}
	return a, !verify && a.archive != "" && a.kind != ""
}

// hasReadCredentialFile is whether a backup command names a hosted
// credential's file: the host command then reads it
// (routeWithReadCredential). Without one, run and verify-remote are a
// bucket's check (backup.go).
func hasReadCredentialFile(rest []string) bool {
	for _, a := range rest {
		if _, ok := readCredentialFlags[a]; ok {
			return true
		}
	}
	return false
}

// routeWithReadCredential is the host command: it reads the credential's
// file (as root; varlatchd's user cannot), checks its form before
// anything is made, and sends the command with the content beside it.
func routeWithReadCredential(cfg *config.Config, configPath string, rest []string, stdout, stderr io.Writer) int {
	a, ok := parseRemoteArgs(rest, true)
	if !ok {
		fmt.Fprintln(stderr, verifyRemoteUsage)
		return 64
	}
	what := "varlatchd admin backup " + a.verb
	var raw []byte
	var err error
	if a.file == "-" {
		// Its content on standard input (varlatch migrate --finish hands
		// it over so, read as root by the CLI).
		raw, err = hosted.ReadSecret(adminStdin())
	} else {
		raw, err = hosted.ReadSecretFile(a.file)
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s: cannot read the %s file: %v; nothing was made or sent\n", what, credentialKind(a.kind), err)
		return ExitFailure
	}
	defer clear(raw)
	c, err := hosted.ParseReadCredential(a.kind, raw)
	c.Clear()
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v; nothing was made or sent\n", what, a.file, err)
		return ExitConfig
	}
	args := []string{"backup", a.verb}
	if a.verb == "run" {
		args = append(args, "--json", "--verify-remote")
	} else {
		args = append(args, "--archive", a.archive)
		if a.destination != "" {
			args = append(args, "--destination", a.destination)
		}
		if a.json {
			args = append(args, "--json")
		}
	}
	args = append(args, "--read-credential", a.kind)
	return routeWithSecret(cfg, filepath.Dir(configPath), args, raw, stdout, stderr)
}

func credentialKind(kind string) string {
	if kind == "key" {
		return "Archive Read Key"
	}
	return "Download Token"
}

// secretKey carries a command's secret (a read credential) in its
// context: the control request's, or the offline command's.
type secretKey struct{}

func withSecret(ctx context.Context, secret []byte) context.Context {
	if len(secret) == 0 {
		return ctx
	}
	return context.WithValue(ctx, secretKey{}, secret)
}

func secretOf(ctx context.Context) []byte {
	b, _ := ctx.Value(secretKey{}).([]byte)
	return b
}

// readCredentialOf is the command's read credential, parsed from the
// secret beside it.
func readCredentialOf(ctx context.Context, kind string) (hosted.ReadCredential, error) {
	raw := secretOf(ctx)
	if len(raw) == 0 {
		return hosted.ReadCredential{}, errors.New("no read credential came with the command: give --download-token-file or --read-key-file to the host command")
	}
	return hosted.ParseReadCredential(kind, raw)
}

// runRemoteCheck is run --json --verify-remote with a hosted read
// credential, and verify-remote, in the daemon or offline.
func runRemoteCheck(ctx context.Context, env *hostEnv, rest []string, stdout, stderr io.Writer) int {
	a, _ := parseRemoteArgs(rest, false)
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin backup %s: %s\n", a.verb, err.Error())
		return ExitFailure
	}
	cred, err := readCredentialOf(ctx, a.kind)
	defer cred.Clear()
	if err != nil {
		return fail(err)
	}
	if a.verb == "verify-remote" {
		// A remote check ends when its client hangs up (control.go).
		vctx, stop := remoteCheckContext(ctx)
		hc, err := env.backups.VerifyHosted(vctx, a.destination, a.archive, cred)
		stop()
		if err != nil {
			return fail(err)
		}
		if a.json {
			b, _ := json.Marshal(hc)
			fmt.Fprintln(stdout, string(b))
		} else {
			v := hc.Verification
			fmt.Fprintf(stdout, "The hosted copy of %s at %s (version %s, SHA-256 %s) was downloaded with the %s and checked: integrity %t, compatibility %t, Root KEK match %t.\n",
				hc.ArchiveID, hc.Destination, hc.VersionID, hc.SHA256, cred.Kind(), v.Integrity, v.Compatibility, v.KeyMatch)
		}
		if !hc.Passed() {
			return fail(fmt.Errorf("the hosted copy of %s failed its check", hc.ArchiveID))
		}
		return ExitOK
	}
	return runVerifyRemoteHosted(ctx, env, cred, stdout, fail)
}

// verifyRunResult is run --json --verify-remote's answer with a hosted
// check: the run's, and the hosted copy's check.
type verifyRunResult struct {
	backups.Result
	HostedRemote *backups.HostedCheck `json:"hostedRemoteVerification,omitempty"`
}

// hostedWait is how long a run --verify-remote waits for its hosted
// delivery's confirmation: the run's reserve.
var hostedWait = 10 * time.Minute

// s3LockWait is how long a run --verify-remote's S3 check waits, at least,
// for the run lock after its hosted wait: until the budget's end, and no
// sooner than this from when it is asked.
var s3LockWait = 2 * time.Minute

// runVerifyRemoteHosted makes an archive, delivers it with operator
// priority and the verify-remote operation (it is held meanwhile), checks
// the named S3 copy as today when there is one, waits for the hosted
// confirmation within the run's reserve, and checks that hosted copy with
// cred. Everything that can refuse is asked before the archive is made.
func runVerifyRemoteHosted(ctx context.Context, env *hostEnv, cred hosted.ReadCredential, stdout io.Writer, fail func(error) int) int {
	dest, named, err := env.backups.HostedCheckTarget("")
	if err != nil {
		return fail(err)
	}
	if err := env.backups.CheckCredentialFor(dest, cred); err != nil {
		return fail(fmt.Errorf("%w; no archive was made", err))
	}
	op := env.backups.NewVerifyOperation()
	// The confirmation's budget (the run's reserve) starts once the
	// archive is in place, and bounds everything after it: the run's own
	// hosted deliveries (the hash pass and every step, after an S3 upload
	// too) and the wait below. The snapshot never eats into it.
	res, err := env.backups.RunWith(ctx, backups.RunOptions{Operator: true, Operation: op, Budget: hostedWait})
	deadline := res.Deadline
	if deadline.IsZero() {
		deadline = time.Now().Add(hostedWait)
	}
	out := verifyRunResult{Result: res}
	if res.ArchiveID == "" {
		_ = env.backups.EndOperation(context.WithoutCancel(ctx), "", op)
		if err == nil {
			err = errors.New("the run made no archive")
		}
		return fail(err)
	}
	defer func() {
		// A terminal check does not resume: its archive becomes routine.
		if eerr := env.backups.EndOperation(context.WithoutCancel(ctx), res.ArchiveID, op); eerr != nil {
			env.log.Warn("backup: the verify-remote hold could not be ended", "archiveId", res.ArchiveID, "error", eerr)
		}
	}()
	// What is left of the budget, before the S3 copy's check (which
	// downloads it) can spend it.
	werr := env.backups.WaitConfirmed(ctx, dest, res.ArchiveID, deadline)
	// The named S3 copy, as today, beside the hosted one.
	if !named && err == nil && env.backups.HasDestination() {
		lockBy := time.Now().Add(s3LockWait)
		if deadline.After(lockBy) {
			lockBy = deadline
		}
		vctx, stop := remoteCheckContext(ctx)
		rres, verr := env.backups.VerifyRemoteBy(vctx, res.ArchiveID, lockBy)
		stop()
		v := rres.Verification
		switch {
		case verr != nil:
			err = fmt.Errorf("the archive %s's remote copy could not be verified: %w", res.ArchiveID, verr)
		case !rres.Passed():
			err = fmt.Errorf("the archive %s's remote copy failed its check (integrity %t, compatibility %t, Root KEK match %t)", res.ArchiveID, v.Integrity, v.Compatibility, v.KeyMatch)
		}
		// Only what the check recorded: a refused key or no room on this
		// host records nothing, and the run says nothing of the copy.
		if rres.Recorded && out.Delivery != nil {
			out.Delivery.RemoteVerification = &v
		}
	}
	if named && werr == nil {
		// The named hosted delivery is confirmed now: the run's own
		// "not confirmed" is past.
		out.UploadError = ""
		if err != nil && res.UploadError != "" && err.Error() == res.UploadError {
			err = nil
		}
	}
	if werr == nil {
		vctx, stop := remoteCheckContext(ctx)
		hc, verr := env.backups.VerifyHosted(vctx, dest, res.ArchiveID, cred)
		stop()
		out.HostedRemote = &hc
		switch {
		case verr != nil:
			werr = fmt.Errorf("the archive %s's hosted copy could not be verified: %w", res.ArchiveID, verr)
		case !hc.Passed():
			werr = fmt.Errorf("the archive %s's hosted copy failed its check (integrity %t, compatibility %t, Root KEK match %t)", res.ArchiveID,
				hc.Verification.Integrity, hc.Verification.Compatibility, hc.Verification.KeyMatch)
		}
		if named && verr == nil {
			if rec, rerr := backup.ReadStatusRecord(env.cfg.DataDir, res.ArchiveID); rerr == nil {
				out.Delivery = rec.Delivery
			}
		}
	}
	b, _ := json.Marshal(out)
	fmt.Fprintln(stdout, string(b))
	if err = errors.Join(err, werr); err != nil {
		return fail(err)
	}
	return ExitOK
}

// hostedLive is doctor's view of the hosted destinations: their
// summaries, or why they could not be made.
func hostedLive(env *hostEnv) ([]hosted.Summary, string) {
	sums, err := env.backups.HostedSummaries()
	if err != nil {
		return nil, err.Error()
	}
	return sums, ""
}
