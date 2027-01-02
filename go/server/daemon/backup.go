// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
)

// The backup and maintenance host commands (ADR-0059 step 4.14), through
// the control socket like every host command (decision 11): in a running
// varlatchd they use its maintenance admission and its backup service, so
// a lease takes effect at once and a backup never runs beside a scheduled
// one; offline, under the data directory's lock, the command's own.
//
//	varlatchd admin backup run [--json]
//	varlatchd admin backup status
//	varlatchd admin backup test-bucket [--json]
//	varlatchd admin backup restore --in <archive> [--backup-key-file <file>] [--check]   (offline only, but for --check)
//	varlatchd admin backup restore --replica-dir <dir> --chain <id> [--seq <number>] [--backup-key-file <file>]
//	varlatchd admin maintenance begin --ttl <duration>
//	varlatchd admin maintenance end <lease id>
//	varlatchd admin maintenance status
//
// backup status and maintenance begin and status print JSON: the status
// getInstallationBackups answers, and the gate (maintenance.json's form,
// null when none is open).

// backupRunTimeout bounds `admin backup run` on the socket: the paced
// snapshot and sealing of a large database, its check and its upload.
const backupRunTimeout = 12 * time.Hour

// commandTimeout is how long the socket waits for a command.
func commandTimeout(args []string) time.Duration {
	if len(args) == 2 && args[0] == "replication" && args[1] == "self-check" {
		return backups.RemoteVerifyTimeout + time.Minute
	}
	if len(args) >= 4 && args[0] == "kek" && args[1] == "rotate" && args[2] == "_db" && (args[3] == "run" || args[3] == "abort") {
		return time.Hour
	}
	if len(args) >= 2 && args[0] == "backup" && args[1] == "verify-remote" && !slices.Contains(args[2:], "--read-credential") {
		return backups.RemoteVerifyTimeout + time.Minute
	}
	// A run, and a hosted copy's check (hostedremote.go).
	if len(args) >= 2 && args[0] == "backup" && (args[1] == "run" || args[1] == "verify-remote") {
		return backupRunTimeout
	}
	if len(args) >= 2 && args[0] == "backup" && args[1] == "test-bucket" {
		return time.Hour
	}
	if len(args) >= 2 && args[0] == "backup" && args[1] == "_hosted" {
		return hostedOpTimeout
	}
	// A tailnet certificate's obtain waits as long as it asked to try.
	if len(args) >= 3 && args[0] == "tailnet" && args[1] == "certificate" && args[2] == "obtain" {
		for i := 3; i+1 < len(args); i++ {
			if d, err := time.ParseDuration(args[i+1]); args[i] == "--timeout" && err == nil && d+30*time.Second > controlTimeout {
				return d + 30*time.Second
			}
		}
	}
	return controlTimeout
}

const (
	backupUsage         = "Usage: varlatchd admin backup run [--local-only] [--json] | varlatchd admin backup run --json --verify-remote [--read-credentials-file <file> | --request <upgrade request id>] | varlatchd admin backup verify-remote [--archive <id>] [--read-credentials-file <file>] [--ask] [--json] | varlatchd admin backup status | varlatchd admin backup restore --in <archive> [--backup-key-file <file>] [--check [--opens] [--json]] | varlatchd admin backup test-bucket [--json] | varlatchd admin backup pair [--endpoint <https origin>] [--name <name>] [--archive-store <origin>,<region>,<bucket>] | varlatchd admin backup unpair [--name <name>] | " + verifyRemoteForms
	replicaRestoreUsage = "varlatchd admin backup restore --replica-dir <dir> --chain <id> [--seq <number>] [--backup-key-file <file>]"
	hostedRestoreUsage  = "varlatchd admin backup restore (--download-token-file <file> [--endpoint <https origin>] | --read-key-file <file> --archive-store <origin>,<region>,<bucket>) [--from replica|archive] [--chain <id> [--seq <number>]]"
	maintenanceUsage    = "Usage: varlatchd admin maintenance begin --ttl <duration> | varlatchd admin maintenance end <lease id> | varlatchd admin maintenance status"
)

type backupRunOpts struct {
	asJSON              bool
	localOnly           bool
	verifyRemote        bool
	readCredentialsFile string
}

// queueAdditional is whether a run leaves additional hosted deliveries to
// varlatchd's follow-up: a managed container's --verify-remote run does, which is
// how both backups of its upgrade are made (and one made by hand), since only
// the named destination's copy counts for it. The one made while serving
// has the launcher's limit (defaultBackupTimeout), which a hosted service that
// is slow or away would use up; the offline one runs while Varlatch is down. A
// host's offline run may be its last, so it delivers.
func queueAdditional(env *hostEnv, o backupRunOpts) bool {
	return o.verifyRemote && env.cfg.Releases == config.ReleasesManaged
}

func backupRunArgs(rest []string) (backupRunOpts, bool) {
	var o backupRunOpts
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--json":
			if o.asJSON {
				return o, false
			}
			o.asJSON = true
		case "--local-only":
			if o.localOnly {
				return o, false
			}
			o.localOnly = true
		case "--verify-remote":
			if o.verifyRemote {
				return o, false
			}
			o.verifyRemote = true
		case "--read-credentials-file":
			if i+1 >= len(rest) || rest[i+1] == "" || o.readCredentialsFile != "" {
				return o, false
			}
			o.readCredentialsFile = rest[i+1]
			i++
		default:
			return o, false
		}
	}
	if o.verifyRemote && (!o.asJSON || o.localOnly) {
		return o, false
	}
	if o.readCredentialsFile != "" && !o.verifyRemote {
		return o, false
	}
	return o, true
}

type verifyRemoteOpts struct {
	archive             string
	readCredentialsFile string
	ask                 bool
	asJSON              bool
}

func verifyRemoteArgs(rest []string) (verifyRemoteOpts, bool) {
	var o verifyRemoteOpts
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--archive":
			if i+1 >= len(rest) || rest[i+1] == "" || o.archive != "" {
				return o, false
			}
			o.archive = rest[i+1]
			i++
		case "--read-credentials-file":
			if i+1 >= len(rest) || rest[i+1] == "" || o.readCredentialsFile != "" {
				return o, false
			}
			o.readCredentialsFile = rest[i+1]
			i++
		case "--ask":
			if o.ask {
				return o, false
			}
			o.ask = true
		case "--json":
			if o.asJSON {
				return o, false
			}
			o.asJSON = true
		default:
			return o, false
		}
	}
	if o.ask && o.readCredentialsFile != "" {
		return o, false
	}
	return o, true
}

// stripBackupReadCredsFlag removes --read-credentials-file <file> from rest
// and returns the file path and remaining arguments.
func stripBackupReadCredsFlag(rest []string) (credFile string, out []string) {
	out = make([]string, 0, len(rest))
	for i := 0; i < len(rest); i++ {
		if rest[i] == "--read-credentials-file" && i+1 < len(rest) {
			credFile = rest[i+1]
			i++
			continue
		}
		out = append(out, rest[i])
	}
	return credFile, out
}

func stripAskFlag(rest []string) []string {
	out := make([]string, 0, len(rest))
	for _, a := range rest {
		if a == "--ask" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// Hooks replaced in tests for interactive read-key prompts.
var (
	backupVerifyIsTTY  = isStdinTerminal
	backupVerifyPrompt = readSecretLines
)

// promptReadCredentials asks for the read key's ID and secret on the
// terminal, echo off for both (one terminal session), after keeping the
// process out of core dumps again (a change of user since the first time
// may have undone it). The key's bytes are the caller's to clear.
func promptReadCredentials(stderr io.Writer) (*backup.ReadKey, error) {
	if err := guardSecretsHook(); err != nil {
		return nil, fmt.Errorf("cannot keep the read key out of core dumps (%v); nothing was asked", err)
	}
	answers, ok, err := backupVerifyPrompt(stderr, "Bucket read key ID: ", "Bucket read key secret: ")
	if err != nil {
		return nil, fmt.Errorf("the read key was not read from the terminal: %w", err)
	}
	if !ok {
		return nil, errors.New("cannot prompt for read credentials: standard input is not a terminal; pass --read-credentials-file <file>")
	}
	k := &backup.ReadKey{AccessKeyID: bytes.TrimSpace(answers[0]), SecretAccessKey: bytes.TrimSpace(answers[1])}
	if len(k.AccessKeyID) == 0 || len(k.SecretAccessKey) == 0 {
		for _, a := range answers {
			clear(a)
		}
		return nil, errors.New("read credentials prompt cancelled: the key ID or the secret is empty")
	}
	return k, nil
}

// probeUploadOnly asks whether the configured destination's write key is known
// to be upload-only (one HEAD, no content downloaded): through the running
// daemon's control socket when one answers, else offline.
func probeUploadOnly(cfg *config.Config, archiveID string) bool {
	if cfg.BackupDestinationsFile == "" || cfg.BackupDestination == "" {
		return false
	}
	var ka backups.KeyAccess
	if owner, _, err := checkClientDir(cfg.DataDir, os.Getuid()); err == nil {
		var discard bytes.Buffer
		if uc, status := daemonConn(cfg, owner, "varlatchd admin backup", &discard); status == ExitOK && uc != nil {
			var out, errBuf bytes.Buffer
			probeArgs := []string{"backup", "_key-access"}
			if archiveID != "" {
				probeArgs = append(probeArgs, archiveID)
			}
			if viaSocket(uc, "varlatchd admin backup", probeArgs, &out, &errBuf) == ExitOK && json.Unmarshal(out.Bytes(), &ka) == nil {
				return ka.Reads != nil && !*ka.Reads
			}
			return false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), bucketKeyWait)
	defer cancel()
	ka = backups.New(backups.Options{Config: cfg}).KeyAccessFor(ctx, archiveID)
	return ka.Reads != nil && !*ka.Reads
}

// runBackupVerifyRemote runs `varlatchd admin backup verify-remote`.
// Interactive rule: when stdin is a terminal and no --read-credentials-file
// was given, prompt with no echo for key ID and secret if --ask was passed
// or the destination's write key is known to be upload-only. Otherwise use
// the destination's write key.
func runBackupVerifyRemote(cfg *config.Config, configDir string, rest []string, readCreds *backup.ReadKey, stdout, stderr io.Writer) int {
	opts, _ := verifyRemoteArgs(rest[1:])
	if cfg.BackupDestinationsFile == "" || cfg.BackupDestination == "" {
		fmt.Fprintf(stderr, "varlatchd admin backup verify-remote: %s\n", backups.ErrNoDestination.Error())
		return ExitFailure
	}
	// An archive delivered elsewhere is refused before any key is asked for
	// or any destination asked about it.
	var wrong *backups.WrongDestinationError
	if err := backups.New(backups.Options{Config: cfg}).CheckRemoteTarget(opts.archive); errors.As(err, &wrong) {
		fmt.Fprintf(stderr, "varlatchd admin backup verify-remote: %s\n", err.Error())
		return ExitFailure
	}
	if readCreds == nil {
		switch {
		case opts.ask:
			if !backupVerifyIsTTY(os.Stdin) {
				fmt.Fprintln(stderr, "varlatchd admin backup verify-remote: cannot prompt for read credentials: standard input is not a terminal; pass --read-credentials-file <file>")
				return ExitFailure
			}
			c, err := promptReadCredentials(stderr)
			if err != nil {
				fmt.Fprintf(stderr, "varlatchd admin backup verify-remote: %s\n", err.Error())
				return ExitFailure
			}
			readCreds = c
			defer readCreds.Clear()
			rest = stripAskFlag(rest)
		case backupVerifyIsTTY(os.Stdin) && probeUploadOnly(cfg, opts.archive):
			fmt.Fprintln(stderr, "The configured destination key is upload-only. Enter a read key for this check (never stored):")
			c, err := promptReadCredentials(stderr)
			if err != nil {
				fmt.Fprintf(stderr, "varlatchd admin backup verify-remote: %s\n", err.Error())
				return ExitFailure
			}
			readCreds = c
			defer readCreds.Clear()
		}
	}
	return routeWith(cfg, configDir, append([]string{"backup"}, rest...), readCreds, stdout, stderr)
}

// remoteResultText is a remote check's outcome in words: what each check
// found, and whether it was recorded. "verified" only for a copy that
// passed every check, with the result saved. A line before it names each
// newer archive the check went past (an older database schema).
func remoteResultText(res backups.RemoteResult) string {
	var skipped string
	for _, a := range res.Skipped {
		skipped += fmt.Sprintf("Skipped %s: an older database schema than this release restores; nothing was recorded for it.\n", a)
	}
	v := res.Verification
	checks := fmt.Sprintf("integrity %t, compatibility %t, Root KEK match %t", v.Integrity, v.Compatibility, v.KeyMatch)
	switch {
	case res.Passed() && res.Recorded:
		return skipped + fmt.Sprintf("Remote copy verified: %s from %s (%s).", res.ArchiveID, res.Destination, checks)
	case res.Passed():
		return skipped + fmt.Sprintf("Remote copy checked: %s from %s (%s), but the result was not recorded.", res.ArchiveID, res.Destination, checks)
	case res.Recorded:
		return skipped + fmt.Sprintf("Remote copy check failed: %s from %s (%s); the failure was recorded.", res.ArchiveID, res.Destination, checks)
	}
	return skipped + fmt.Sprintf("Remote copy check failed: %s from %s (%s); the failure was not recorded.", res.ArchiveID, res.Destination, checks)
}

// backupArgs checks `admin backup` and `admin maintenance`'s arguments
// (--config already taken out): "" when they are well formed, else the
// usage. ttl is maintenance begin's lease.
func backupArgs(sub string, rest []string) (ttl time.Duration, msg string) {
	if sub == "backup" {
		switch {
		case len(rest) == 1 && rest[0] == "status",
			len(rest) == 1 && rest[0] == "test-bucket", len(rest) == 2 && rest[0] == "test-bucket" && rest[1] == "--json":
			return 0, ""
		case isRequestRun(rest):
			return 0, ""
		case len(rest) > 0 && (rest[0] == "run" || rest[0] == "verify-remote"):
			// A hosted copy's check: the host command's form (a credential
			// file) and the socket's (hostedremote.go).
			if _, ok := parseRemoteArgs(rest, true); ok {
				return 0, ""
			}
			if _, ok := parseRemoteArgs(rest, false); ok {
				return 0, ""
			}
			// A bucket's: the destination's key, or a read key for this
			// one call.
			if rest[0] == "run" {
				if _, ok := backupRunArgs(rest[1:]); ok {
					return 0, ""
				}
			} else if _, ok := verifyRemoteArgs(rest[1:]); ok {
				return 0, ""
			}
		case len(rest) > 0 && rest[0] == "restore":
			if _, ok := restoreArgs(rest[1:]); ok {
				return 0, ""
			}
		case len(rest) > 0 && (rest[0] == "pair" || rest[0] == "unpair"):
			_, msg := pairArgs(rest[1:], rest[0] == "unpair")
			return 0, msg
		case len(rest) > 0 && rest[0] == "_hosted":
			if _, _, _, ok := hostedArgs(rest[1:]); ok {
				return 0, ""
			}
		}
		return 0, backupUsage + " | " + replicaRestoreUsage + " | " + hostedRestoreUsage
	}
	switch {
	case len(rest) == 3 && rest[0] == "begin" && rest[1] == "--ttl":
		d, err := time.ParseDuration(rest[2])
		if err != nil {
			return 0, maintenanceUsage + " (a duration such as 30s or 10m)"
		}
		return d, ""
	case len(rest) == 2 && rest[0] == "end" && rest[1] != "", len(rest) == 1 && rest[0] == "status":
		return 0, ""
	}
	return 0, maintenanceUsage
}

func runBackupCommand(ctx context.Context, env *hostEnv, sub string, rest []string, readCreds *backup.ReadKey, stdout, stderr io.Writer) int {
	if sub == "backup" && len(rest) >= 1 && rest[0] == "_key-access" {
		archiveID := ""
		if len(rest) == 2 {
			archiveID = rest[1]
		}
		bctx, cancel := context.WithTimeout(ctx, bucketKeyWait)
		ka := env.backups.KeyAccessFor(bctx, archiveID)
		cancel()
		b, err := json.Marshal(ka)
		if err != nil {
			return ExitFailure
		}
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	ttl, msg := backupArgs(sub, rest)
	if msg != "" {
		fmt.Fprintln(stderr, msg)
		return 64
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin %s %s: %s\n", sub, rest[0], err.Error())
		return ExitFailure
	}
	printJSON := func(v any) int {
		b, err := json.Marshal(v)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	if sub == "maintenance" {
		switch rest[0] {
		case "begin":
			g, err := env.admission.Begin(ttl)
			if err != nil {
				return fail(err)
			}
			return printJSON(g)
		case "end":
			if err := env.admission.End(rest[1]); err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "Maintenance ended.")
			return ExitOK
		default:
			g, err := env.admission.Gate()
			if err != nil {
				return fail(err)
			}
			return printJSON(g)
		}
	}
	if rest[0] == "test-bucket" {
		r, err := env.backups.TestBucket(ctx)
		if err != nil {
			return fail(err)
		}
		if len(rest) == 2 {
			printJSON(r)
		} else {
			mark := func(ok bool) string {
				if ok {
					return "ok"
				}
				return "FAILED"
			}
			fmt.Fprintf(stdout, "Bucket test with %s:\n", r.Key)
			fmt.Fprintf(stdout, "  delivery:       %s: %s\n", mark(r.Delivery.OK), r.Delivery.Detail)
			fmt.Fprintf(stdout, "  retention:      %s: %s\n", map[bool]string{true: "ok", false: "UNPROTECTED"}[r.Retention.Protected], r.Retention.Detail)
			fmt.Fprintf(stdout, "  recoverability: %s: %s\n", mark(r.Recoverability.OK), r.Recoverability.Detail)
		}
		if !r.Passed() {
			return ExitFailure
		}
		return ExitOK
	}
	if rest[0] == "_hosted" {
		return runHostedOp(ctx, env, rest[1:], stdout, stderr)
	}
	if isRequestRun(rest) {
		// A web upgrade's snapshot, with the read credential it claims
		// (upgradecredential.go).
		return runRequestRun(ctx, env, rest[4], stdout, stderr)
	}
	if _, ok := parseRemoteArgs(rest, true); ok {
		// A credential file reaches varlatchd only as its content, read by
		// the host command (routeWithReadCredential).
		return fail(errors.New("a read credential's file is read by the host command, varlatchd admin, not over the control socket"))
	}
	if a, ok := parseRemoteArgs(rest, false); ok && a.kind != "" {
		// A hosted copy's check with a read credential (hostedremote.go).
		return runRemoteCheck(ctx, env, rest, stdout, stderr)
	}
	if rest[0] == "status" {
		st, err := env.backups.StatusAnswer()
		if err != nil {
			return fail(err)
		}
		return printJSON(st)
	}
	if rest[0] == "verify-remote" {
		opts, _ := verifyRemoteArgs(rest[1:])
		if env.backups.HostedNamed() {
			// A hosted destination's copy is checked with a hosted read
			// credential (hostedremote.go), never a bucket key.
			return fail(backups.ErrHostedCredentialNeeded)
		}
		vctx, stop := remoteCheckContext(ctx)
		res, err := env.backups.VerifyRemoteWith(vctx, opts.archive, readCreds)
		stop()
		if err == nil && !res.Passed() {
			v := res.Verification
			err = fmt.Errorf("the archive %s's remote copy failed its check (integrity %t, compatibility %t, Root KEK match %t)", res.ArchiveID, v.Integrity, v.Compatibility, v.KeyMatch)
		}
		if opts.asJSON {
			if res.ArchiveID != "" {
				printJSON(res)
			}
			if err != nil {
				return fail(err)
			}
			return ExitOK
		}
		if res.ArchiveID != "" {
			fmt.Fprintln(stdout, remoteResultText(res))
		}
		if err != nil {
			return fail(err)
		}
		return ExitOK
	}
	runOpts, _ := backupRunArgs(rest[1:])
	if runOpts.verifyRemote && !env.backups.HasDestination() {
		// Refused before an archive is made: only its remote copy counts.
		return fail(backups.ErrNoDestination)
	}
	if runOpts.verifyRemote && env.backups.HostedNamed() {
		// Hosted-only: the Delivery Credential cannot read, so the check
		// needs a read credential, asked for before an archive is made.
		return fail(backups.ErrHostedCredentialNeeded)
	}
	// An operator's run: it may use the daily cap's reserved place.
	res, err := env.backups.RunWith(ctx, backups.RunOptions{Operator: true, LocalOnly: runOpts.localOnly,
		QueueAdditional: queueAdditional(env, runOpts)})
	if runOpts.verifyRemote && err == nil {
		// --verify-remote: the uploaded copy downloaded back, checked
		// byte-for-byte against the local archive SHA-256, and verified to
		// restore (varlatch migrate --finish and ADR-0076 container upgrades).
		vctx, stop := remoteCheckContext(ctx)
		rres, verr := env.backups.VerifyRemoteExact(vctx, res.ArchiveID, readCreds, res.SHA256)
		stop()
		res.RemoteSHA256 = rres.SHA256
		if rres.Recorded && res.Delivery != nil {
			v := rres.Verification
			res.Delivery.RemoteVerification = &v
		}
		switch {
		case verr != nil:
			err = fmt.Errorf("the archive %s's remote copy could not be verified: %w", res.ArchiveID, verr)
		case !rres.Passed():
			err = fmt.Errorf("the archive %s's remote copy failed its check (integrity %t, compatibility %t, Root KEK match %t)", res.ArchiveID, rres.Verification.Integrity, rres.Verification.Compatibility, rres.Verification.KeyMatch)
		case res.SHA256 == "" || rres.SHA256 != res.SHA256:
			err = fmt.Errorf("the archive %s's remote copy SHA-256 (%s) does not match the local copy (%s)", res.ArchiveID, rres.SHA256, res.SHA256)
		}
	}
	if runOpts.asJSON {
		if res.ArchiveID != "" {
			printJSON(res)
		}
		if err != nil {
			return fail(err)
		}
		return ExitOK
	}
	if res.ArchiveID != "" {
		v := res.Verification
		fmt.Fprintf(stdout, "Archive created: %s (%s)\n", res.Path, res.ArchiveID)
		fmt.Fprintf(stdout, "Snapshot %.1f s, sealing %.1f s, %.1f MiB sealed as %.1f MiB; checks: integrity %t, compatibility %t, Root KEK match %t.\n",
			float64(res.Capture.SnapshotHeldMs)/1000, float64(res.Capture.DumpMs)/1000, float64(res.Capture.DumpBytes)/(1<<20), float64(res.Bytes)/(1<<20), v.Integrity, v.Compatibility, v.KeyMatch)
		if res.Delivery != nil {
			fmt.Fprintf(stdout, "Upload completed to %s; remote retrieval has not been verified.\n", res.Delivery.Destination)
		}
		if len(res.Removed) > 0 {
			fmt.Fprintf(stdout, "Removed %d archive(s) beyond backup_keep from this host.\n", len(res.Removed))
		}
	}
	if err != nil {
		return fail(err)
	}
	return ExitOK
}

// newBackups is the backup service of a host environment.
func newBackups(env *hostEnv) *backups.Service {
	o := backups.Options{Config: env.cfg, ConfigDir: clouddir.Dir(env.configDir), Store: env.store, RootKEK: env.rootKEK, RootKeys: env.rootKeys, Admission: env.admission, Log: env.log}
	if env.replication != nil {
		o.EvictSpool = env.replication.EvictSpool
	}
	if env.tune != nil {
		env.tune(&o)
	}
	return backups.New(o)
}

// restoreArgs reads `backup restore`'s flags: --in (required),
// --backup-key-file, --check and, with it, --opens and --json.
func restoreArgs(rest []string) (map[string]string, bool) {
	v := map[string]string{}
	for i := 0; i < len(rest); i += 2 {
		if a := rest[i]; a == "--check" || a == "--opens" || a == "--json" {
			v[a] = "yes"
			i--
			continue
		}
		if i+1 >= len(rest) || rest[i+1] == "" {
			return nil, false
		}
		switch rest[i] {
		case "--in", "--backup-key-file", "--replica-dir", "--chain", "--seq", "--download-token-file", "--read-key-file", "--archive-store", "--endpoint", "--storage-allow", "--from":
		default:
			return nil, false
		}
		v[rest[i]] = rest[i+1]
	}
	if v["--download-token-file"] != "" || v["--read-key-file"] != "" {
		if v["--in"] != "" || v["--replica-dir"] != "" || v["--check"] != "" || v["--opens"] != "" || v["--json"] != "" {
			return nil, false
		}
		if v["--read-key-file"] != "" {
			if _, err := parseArchiveStore(v["--archive-store"]); err != nil || v["--endpoint"] != "" || v["--download-token-file"] != "" {
				return nil, false
			}
		} else if v["--archive-store"] != "" {
			return nil, false
		}
		if endpoint := v["--endpoint"]; endpoint != "" {
			if _, err := backup.HTTPSOrigin(endpoint); err != nil {
				return nil, false
			}
		}
		if from := v["--from"]; from != "" && from != "archive" && from != "replica" {
			return nil, false
		}
		if v["--chain"] == "" {
			return v, v["--seq"] == ""
		}
		return v, v["--from"] != "archive" && validReplicaPoint(v)
	}
	if v["--endpoint"] != "" || v["--archive-store"] != "" || v["--storage-allow"] != "" || v["--from"] != "" {
		return nil, false
	}
	if v["--replica-dir"] != "" {
		return v, validReplicaPoint(v) &&
			v["--in"] == "" && v["--check"] == "" && v["--opens"] == "" && v["--json"] == ""
	}
	if v["--chain"] != "" || v["--seq"] != "" {
		return nil, false
	}
	return v, v["--in"] != "" && (v["--check"] != "" || v["--opens"] == "" && v["--json"] == "")
}

func validReplicaPoint(args map[string]string) bool {
	chain, chainErr := replica.ParseChainID(args["--chain"])
	_, seqErr := strconv.ParseUint(args["--seq"], 10, 64)
	return chainErr == nil && !chain.IsZero() && (args["--seq"] == "" || seqErr == nil)
}

// restoreKeys reads a restore's two keys; its status is 0 when both are
// there.
func restoreKeys(cfg *config.Config, args map[string]string, fail func(status int, format string, args ...any) int) (backup.BEK, []byte, int) {
	var none backup.BEK
	bekFile := args["--backup-key-file"]
	if bekFile == "" {
		bekFile = cfg.BackupKeyFile
	}
	if bekFile == "" {
		return none, nil, fail(ExitConfig, "no Backup Encryption Key: give --backup-key-file, or set backup_key_file")
	}
	raw, err := preread.ReadKey(bekFile)
	if err != nil {
		return none, nil, fail(ExitFailure, "cannot read the Backup Encryption Key file: %v", err)
	}
	material, err := backup.ParseKey(string(raw))
	clear(raw)
	if err != nil {
		return none, nil, fail(ExitConfig, "%v", err)
	}
	bek, err := backup.KeyBEK(material)
	clear(material)
	if err != nil {
		return none, nil, fail(ExitConfig, "%v", err)
	}
	raw, err = preread.ReadKey(cfg.RootKEKFile)
	if err != nil {
		bek.Clear()
		return none, nil, fail(ExitFailure, "cannot read the Root KEK file: %v", err)
	}
	rootKEK, err := envelope.ParseRootKEK(string(raw))
	clear(raw)
	if err != nil {
		bek.Clear()
		return none, nil, fail(ExitConfig, "the Root KEK file does not hold a Root KEK: %v", err)
	}
	return bek, rootKEK, 0
}

// checkRestore is `varlatchd admin backup restore --check`.
func checkRestore(cfg *config.Config, args map[string]string, stdout io.Writer, fail func(status int, format string, args ...any) int) int {
	bek, rootKEK, status := restoreKeys(cfg, args, fail)
	if status != 0 {
		return status
	}
	defer bek.Clear()
	defer clear(rootKEK)
	res, err := backups.CheckRestore(context.Background(), cfg, args["--in"], bek, rootKEK, args["--opens"] != "")
	if err != nil {
		return fail(ExitFailure, "%v", err)
	}
	if args["--json"] != "" {
		b, err := json.Marshal(res)
		if err != nil {
			return fail(ExitFailure, "%v", err)
		}
		fmt.Fprintln(stdout, string(b))
		return ExitOK
	}
	says := "this release restores it"
	if !res.Restores {
		says = "another release restores it, not this one"
	}
	fmt.Fprintf(stdout, "The archive %s of %s (created %s, its last audit position %d) opens with these keys, and %s; nothing was changed.\n", res.ArchiveID, res.Installation, res.CreatedAt, res.History, says)
	return ExitOK
}

// restoreOffline is `varlatchd admin backup restore`: never through the
// socket, since it replaces the database a running varlatchd holds. It
// takes the data directory's lock (a running varlatchd holds it, and is
// refused) and restores in this process, from the archive, the Backup
// Encryption Key (--backup-key-file, else backup_key_file) and the Root
// KEK (root_kek_file): the two keys held apart from the archive.
//
// With --check it only checks that the archive would restore: it opens, this
// release restores it, and the Root KEK opens its canaries. It writes
// nothing to keep, so a varlatchd may run. With --opens an archive of a
// release this one does not restore passes too: it opens, and is this
// installation's.
func restoreOffline(cfg *config.Config, configDir string, rest []string, stdout, stderr io.Writer) int {
	const what = "varlatchd admin backup restore"
	fail := func(status int, format string, args ...any) int {
		fmt.Fprintf(stderr, what+": "+format+"\n", args...)
		return status
	}
	args, _ := restoreArgs(rest)
	check := args["--check"] != ""
	owner, id, err := checkClientDir(cfg.DataDir, os.Getuid())
	if err != nil {
		return fail(ExitConfig, "%v; nothing was written", err)
	}
	if check {
		return checkRestore(cfg, args, stdout, fail)
	}
	if err := restoreBesideUpgrade(configDir); err != nil {
		return fail(ExitFailure, "%v; nothing was written", err)
	}
	if conn, err := net.DialTimeout("unix", filepath.Join(cfg.DataDir, ControlSocket), 5*time.Second); err == nil {
		_ = conn.Close()
		return fail(ExitFailure, "varlatchd is running on %s: stop it before a restore; nothing was written", cfg.DataDir)
	}
	unlock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return fail(ExitFailure, "a varlatchd holds the data directory %s: stop it before a restore; nothing was written", cfg.DataDir)
	}
	if err != nil {
		return fail(ExitFailure, "cannot lock the data directory %s: %v", cfg.DataDir, err)
	}
	defer unlock()
	if owner >= 0 {
		if err := sameDir(cfg.DataDir, id); err != nil {
			return fail(ExitFailure, "%v; nothing was written", err)
		}
	}
	bek, rootKEK, status := restoreKeys(cfg, args, fail)
	if status != 0 {
		return status
	}
	defer bek.Clear()
	defer clear(rootKEK)
	ctx := context.Background()
	var res backups.RestoreResult
	source := "archive"
	switch {
	case args["--download-token-file"] != "" || args["--read-key-file"] != "":
		res, source, err = restoreHostedCopy(ctx, cfg, args, bek, rootKEK, stdout)
	case args["--replica-dir"] != "":
		dir := args["--replica-dir"]
		objects, sourceErr := replica.NewDirObjectSource(dir)
		if sourceErr != nil {
			return fail(ExitFailure, "%v", sourceErr)
		}
		chain, _ := replica.ParseChainID(args["--chain"])
		target := replica.ExplicitTarget{ChainID: chain}
		if raw := args["--seq"]; raw != "" {
			seq, _ := strconv.ParseUint(raw, 10, 64)
			target.Seq = &seq
		}
		source = "replica"
		res, err = backups.RestoreReplica(ctx, cfg, objects, target, bek, rootKEK, nil)
	default:
		res, err = backups.Restore(ctx, cfg, args["--in"], bek, rootKEK, nil)
	}
	if err != nil {
		return fail(ExitFailure, "%v", err)
	}
	fmt.Fprintf(stdout, "Restore completed for %s from %s %s (created %s): the database is restored and its canary verified.\n", res.InstallationID, source, res.ArchiveID, res.CreatedAt)
	if len(res.Settings) > 0 {
		names := make([]string, 0, len(res.Settings))
		for k := range res.Settings {
			names = append(names, k)
		}
		slices.Sort(names)
		fmt.Fprintf(stdout, "The %s's settings, to compare with this host's varlatchd.conf:\n", source)
		for _, k := range names {
			fmt.Fprintf(stdout, "  %s = %s\n", k, res.Settings[k])
		}
	}
	fmt.Fprintf(stdout, "The installation is held: its background work (sync, webhooks, audit export, organization deletion) does not run. It is as the %s has it: what was revoked or removed since works again, and what people and clients ask for is done.\n", source)
	fmt.Fprintln(stdout, "A restore brings no pairing with it. On a new machine, pair again what was on: hosted backups (`varlatchd admin backup pair`), the watcher (`varlatchd admin watcher pair`), then replication (`varlatchd admin replication enable`). Until then none of them runs here.")
	fmt.Fprintf(stdout, "Next: start varlatchd, put right what changed since the %s, end the hold (`varlatchd admin restore resume`), then take and check a fresh archive (`varlatchd admin backup run`).\n", source)
	return ExitOK
}
