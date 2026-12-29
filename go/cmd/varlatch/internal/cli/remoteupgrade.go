// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
	"github.com/varlatch/varlatch/go/lib/managedbackup"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// Remote upgrade and fast-path rollback (`varlatch upgrade --remote [<version>]
// [--rollback]`, ADR-0076 owner decisions 5, 7, 10): runs from any machine
// signed in to the installation, asks for passkey approval (printing the
// approval link so it can happen on a phone), waits for the launcher's phases
// across the server restart, and prints the final outcome.

var (
	remoteUpgradePollInterval = time.Second
	// remoteUpgradeTimeout bounds asking for and filing the request,
	// passkey approval included (an approval is valid for 10 minutes).
	remoteUpgradeTimeout = 15 * time.Minute
	// remoteUpgradeWaitTimeout bounds waiting for the launcher after the
	// request is filed. It starts at filing and outlasts the launcher's own
	// budgets (pre-flight backup, data steps up to 15 minutes, held start),
	// as the host upgrade's 30 minutes do.
	remoteUpgradeWaitTimeout  = 30 * time.Minute
	remoteUpgradeNewRequestID = func() (string, error) {
		const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
		var b [26]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		out := make([]byte, len(b))
		for i, v := range b {
			out[i] = alphabet[v&31]
		}
		return "upr_" + string(out), nil
	}
)

// remoteUpgradeIsTerminal is isTerminal; the tests replace it to answer the
// typed confirmation.
var remoteUpgradeIsTerminal = isTerminal

type remoteUpgradeOptions struct {
	Version   string
	Rollback  bool
	FromDir   string
	Server    string
	RequestID string
	JSON      bool

	// WithoutOffsiteBackup asks the launcher to upgrade with only its local
	// snapshot, when no off-site destination can be used (confirmed by the
	// typed phrase on a terminal, or --yes).
	WithoutOffsiteBackup bool
	Yes                  bool
}

func (r *Run) remoteUpgradeServer(flag string) (string, error) {
	cwd, err := Cwd()
	if err != nil {
		return "", err
	}
	resolved, err := clientctx.ResolveServer(cwd, flag, r.Env)
	if err != nil {
		if _, isContext := clientctx.IsContextError(err); !isContext {
			return "", err
		}
		resolved = nil
	}
	if resolved == nil {
		stored, err := clientctx.StoredServers(r.Env)
		if err != nil {
			return "", err
		}
		if len(stored) == 1 {
			return stored[0], nil
		}
		if len(stored) > 1 {
			return "", UsageErrorWithUsage("varlatch upgrade --remote: credentials are stored for "+shownServers(stored)+"; pass --server <url>", "\n"+upgradeUsage)
		}
		return "", UsageErrorWithUsage("varlatch upgrade --remote: no server; pass --server <url>, set VARLATCH_SERVER, or run inside a varlatch repository", "\n"+upgradeUsage)
	}
	server, err := serverString(resolved.Server)
	if err != nil {
		return "", err
	}
	return clientctx.StoredServerKey(server), nil
}

func (r *Run) upgradeRemote(opts remoteUpgradeOptions) error {
	if opts.Rollback && opts.Version != "" {
		return UsageErrorWithUsage("varlatch upgrade --remote --rollback: returns to the previous release and takes no version", "\n"+upgradeUsage)
	}
	if opts.Rollback && opts.FromDir != "" {
		return UsageErrorWithUsage("varlatch upgrade --remote: --from-dir cannot be used with --rollback", "\n"+upgradeUsage)
	}
	if opts.WithoutOffsiteBackup && opts.Rollback {
		return UsageErrorWithUsage("varlatch upgrade --remote: --without-offsite-backup goes with an upgrade, not --rollback", "\n"+upgradeUsage)
	}
	if opts.WithoutOffsiteBackup && opts.FromDir != "" {
		return UsageErrorWithUsage("varlatch upgrade --remote: --without-offsite-backup cannot be used with --from-dir yet", "\n"+upgradeUsage)
	}
	if opts.Version != "" && !release.ValidVersion(opts.Version) {
		return UsageErrorWithUsage("varlatch upgrade --remote: "+shownArgument(opts.Version)+" is not a release version", "\n"+upgradeUsage)
	}
	if opts.WithoutOffsiteBackup && !opts.Yes && opts.JSON {
		return UsageErrorWithUsage("varlatch upgrade --remote --without-offsite-backup --json: pass --yes, as --json asks nothing", "\n"+upgradeUsage)
	}
	if opts.WithoutOffsiteBackup && !opts.Yes && !remoteUpgradeIsTerminal(r.Stdin) {
		return Fail("varlatch upgrade --remote --without-offsite-backup: not a terminal: pass --yes to upgrade without an off-site copy and without a prompt. Nothing was changed.", ExitFailure)
	}
	reqID := opts.RequestID
	if reqID != "" {
		if !upgraderequest.ValidRequestID(reqID) {
			return UsageErrorWithUsage("varlatch upgrade --remote: --request-id must be a valid upr_ id", "\n"+upgradeUsage)
		}
	} else {
		var err error
		reqID, err = remoteUpgradeNewRequestID()
		if err != nil {
			return err
		}
		// In assisted mode, include the generated --request-id in the printed
		// rerun command so the approval binding matches on the second run.
		if r.Assisted.On && !slices.Contains(r.argv, "--request-id") {
			r.argv = append(append([]string(nil), r.argv...), "--request-id", reqID)
		}
	}

	server, err := r.remoteUpgradeServer(opts.Server)
	if err != nil {
		return err
	}
	api, err := r.connectClient(server)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), remoteUpgradeTimeout)
	defer cancel()

	rel, err := api.InstallationRelease(ctx)
	if err != nil {
		return err
	}
	deployment := strField(rel, "deployment")
	launcherMode := strField(rel, "launcherMode")
	runningVersion := strField(rel, "running")

	if deployment == "image" && launcherMode != "managed" {
		return Fail("varlatch upgrade --remote: this container installation is running in pinned mode (not managed by the launcher); adopt managed mode or deploy a new image by digest.", ExitFailure)
	}
	if deployment == "systemd" {
		return Fail("varlatch upgrade --remote: this installation runs on a systemd host; remote CLI upgrades are supported for launcher-managed containers (use the Release tab in the web app or sudo varlatch upgrade on the host).", ExitFailure)
	}

	kind := upgraderequest.KindUpgrade
	targetVersion := opts.Version
	runningLauncher := nestedStrField(rel, "launcher", "version")
	launcherArch := nestedStrField(rel, "launcher", "arch")

	var filed any
	if opts.FromDir != "" {
		prepared, perr := prepareFromDirUpload(opts.FromDir, opts.Version, launcherArch, runningLauncher)
		if perr != nil {
			return Fail("varlatch upgrade --remote --from-dir: "+perr.Error(), ExitFailure)
		}
		targetVersion = prepared.Version
		if runningVersion != "" && targetVersion == runningVersion {
			if opts.JSON {
				return r.printJSON(jsjson.Object{
					{Key: "status", Value: "up-to-date"},
					{Key: "version", Value: runningVersion},
				})
			}
			return r.println("varlatchd " + runningVersion + " is already running.")
		}
		if !opts.JSON {
			tufNote := ""
			if prepared.TUFFiles > 0 {
				tufNote = fmt.Sprintf(" (+ %d TUF metadata files)", prepared.TUFFiles)
			}
			_ = r.println(fmt.Sprintf("Uploading release %s (%s)%s from %s…", targetVersion, prepared.Arch, tufNote, opts.FromDir))
		}
		filed, err = api.UploadInstallationUpgradeRequest(ctx, targetVersion, reqID, prepared.SumsSHA256, prepared.Parts)
		if err != nil {
			return err
		}
	} else {
		if opts.Rollback {
			kind = upgraderequest.KindRollback
			prev := nestedStrField(rel, "launcher", "previous")
			if prev == "" {
				return Fail("varlatch upgrade --remote --rollback: no previous release is recorded in the launcher; fast-path rollback is unavailable.", ExitFailure)
			}
			targetVersion = prev
		} else {
			if targetVersion == "" {
				latest := nestedStrField(rel, "latest", "version")
				if latest == "" {
					if boolField(rel, "outboundGitHubDenied") || nestedStrField(rel, "lastAttempt", "failed") == "unreachable" {
						return Fail("varlatch upgrade --remote: the server cannot reach GitHub (denied by outbound policy or offline). Download the release elsewhere and run `varlatch upgrade --remote --from-dir <dir>`, or deploy a newer container image.", ExitFailure)
					}
					return Fail("varlatch upgrade --remote: no newer release is recorded on the server yet; pass a version explicitly (varlatch upgrade --remote <version>) or use --from-dir <dir>.", ExitFailure)
				}
				if runningVersion != "" {
					if cmp, ok := release.CompareVersions(latest, runningVersion); ok && cmp <= 0 {
						if opts.JSON {
							return r.printJSON(jsjson.Object{
								{Key: "status", Value: "up-to-date"},
								{Key: "version", Value: runningVersion},
							})
						}
						return r.println("varlatchd " + runningVersion + " is up to date.")
					}
				}
				next, path := r.nextRemoteRelease(ctx, rel, runningVersion, latest)
				targetVersion = next
				if len(path) > 1 && !opts.JSON {
					_ = r.println(fmt.Sprintf("%s is %d releases after %s, and releases go one at a time: upgrading to %s next. To go on to %s, run this again after it%s.", latest, len(path), runningVersion, next, latest, r.orAll(opts, path)))
				}
				// The rerun after an approval asks for what was approved.
				if r.Assisted.On {
					r.argv = append(append([]string(nil), r.argv...), next)
				}
			} else if runningVersion != "" && targetVersion == runningVersion {
				if opts.JSON {
					return r.printJSON(jsjson.Object{
						{Key: "status", Value: "up-to-date"},
						{Key: "version", Value: runningVersion},
					})
				}
				return r.println("varlatchd " + runningVersion + " is already running.")
			}

			// Surface minimumLauncher early as a guided image update with digest hint.
			if nestedStrField(rel, "target", "version") == targetVersion {
				if minL := nestedStrField(rel, "target", "verified", "minimumLauncher"); minL != "" && runningLauncher != "" {
					if cmp, ok := release.CompareVersions(runningLauncher, minL); !ok || cmp < 0 {
						img := nestedStrField(rel, "target", "verified", "image")
						msg := fmt.Sprintf("varlatch upgrade --remote: release %s requires launcher %s or newer (running %s); update the image instead.", targetVersion, minL, runningLauncher)
						if d := imageDigestHint(img); d != "" {
							msg += " Digest " + d + "."
						}
						return Fail(msg, ExitFailure)
					}
				}
			}
		}

		if opts.WithoutOffsiteBackup {
			if err := r.confirmWithoutOffsite(rel, targetVersion, opts); err != nil {
				return err
			}
		}

		body := jsjson.Object{
			{Key: "kind", Value: kind},
			{Key: "requestId", Value: reqID},
		}
		if kind == upgraderequest.KindUpgrade {
			body = append(body, jsjson.Member{Key: "version", Value: targetVersion})
		}
		if opts.WithoutOffsiteBackup {
			body = append(body, jsjson.Member{Key: "withoutOffsiteBackup", Value: true})
		}

		filed, err = api.RequestInstallationUpgrade(ctx, body)
		if err != nil {
			var apiErr *apiclient.APIError
			if errors.As(err, &apiErr) && apiErr.CodeIs("STATE_CHANGED") {
				reason := strField(apiErr.Details, "reason")
				if reason == "outbound-refused" || reason == "unreachable" {
					return Fail("varlatch upgrade --remote: "+apiErr.Message+". Use `varlatch upgrade --remote --from-dir <dir>` to upload release files offline, or deploy a newer container image.", ExitFailure)
				}
			}
			if kind == upgraderequest.KindUpgrade && !remoteAccepts(rel, targetVersion) {
				return r.jumpRefusal(ctx, err, rel, runningVersion, targetVersion, opts)
			}
			return err
		}
	}

	if reqVersion := nestedStrField(filed, "request", "version"); reqVersion != "" {
		targetVersion = reqVersion
	}

	if !opts.JSON {
		if kind == upgraderequest.KindRollback {
			if runningVersion != "" {
				_ = r.println(fmt.Sprintf("Rollback request %s filed: %s -> %s", reqID, runningVersion, targetVersion))
			} else {
				_ = r.println(fmt.Sprintf("Rollback request %s filed: target %s", reqID, targetVersion))
			}
		} else {
			if runningVersion != "" {
				_ = r.println(fmt.Sprintf("Upgrade request %s filed: %s -> %s", reqID, runningVersion, targetVersion))
			} else {
				_ = r.println(fmt.Sprintf("Upgrade request %s filed: target %s", reqID, targetVersion))
			}
		}
	}

	poller, token, err := r.upgradePoller(server)
	if err != nil {
		return err
	}
	// Second-approval client for irreversible upgrades: fresh step-up handler,
	// never reusing the first request's --approval id.
	var stepPoller *apiclient.Client
	stepPolling := func() *apiclient.Client {
		if stepPoller == nil {
			stepPoller = r.plainClient(server, token)
		}
		return stepPoller
	}
	confirmer := r.newClient(apiclient.Options{
		Server:              server,
		Token:               token,
		UserAgent:           r.UserAgent(),
		OnMaintenance:       r.maintenanceNotice,
		OnCredentialExpires: r.credentialExpiryNotice(server, token),
		OnStepUp:            r.stepUpHandler(stepPolling),
		Env:                 r.Env,
	})

	waitCtx, waitCancel := context.WithTimeout(context.Background(), remoteUpgradeWaitTimeout)
	defer waitCancel()
	return r.waitRemoteUpgrade(waitCtx, poller, confirmer, kind, reqID, targetVersion, filed, opts.JSON)
}

// upgradePoller is a client without the 180s internal maintenance retry
// loop, so that a wait observes restarts/503s directly and prints progress
// cleanly.
func (r *Run) upgradePoller(server string) (*apiclient.Client, string, error) {
	token, err := r.loadToken(server)
	if err != nil {
		return nil, "", err
	}
	zero := time.Duration(0)
	return r.newClient(apiclient.Options{
		Server:           server,
		Token:            token,
		UserAgent:        r.UserAgent(),
		MaintenanceRetry: &zero,
		Env:              r.Env,
	}), token, nil
}

// interruptible is ctx, ended by the first interrupt, which the function it
// answers tells; the second one exits. stop releases it.
func interruptible(ctx context.Context) (waitCtx context.Context, wasInterrupted func() bool, stop func()) {
	signals, stopSignals := interrupts()
	waitCtx, cancel := context.WithCancel(ctx)
	interrupted, finished := make(chan struct{}), make(chan struct{})
	go func() {
		for {
			select {
			case <-finished:
				return
			case <-signals:
				select {
				case <-interrupted:
					exitNow(ExitInterrupted)
				default:
					close(interrupted)
					cancel()
				}
			}
		}
	}()
	return waitCtx, func() bool {
		select {
		case <-interrupted:
			return true
		default:
			return false
		}
	}, func() { close(finished); cancel(); stopSignals() }
}

func (r *Run) waitRemoteUpgrade(ctx context.Context, poller, confirmer *apiclient.Client, kind, reqID, targetVersion string, current any, asJSON bool) error {
	waitCtx, wasInterrupted, stop := interruptible(ctx)
	defer stop()

	lastPrinted := ""
	restartingPrinted := false
	confirmedOpID := ""
	printProgress := func(stateVal any) {
		if asJSON {
			return
		}
		msg := describeRemoteProgress(stateVal)
		if msg != "" && msg != lastPrinted {
			lastPrinted = msg
			_ = r.println(msg)
		}
	}
	maybeConfirm := func(stateVal any) error {
		if strField(stateVal, "state") != "awaiting-approval" || confirmer == nil {
			return nil
		}
		opID := strField(stateVal, "operationId")
		if opID == "" {
			opID = strField(stateVal, "journalId")
		}
		if opID == "" {
			opID = reqID
		}
		if confirmedOpID == opID {
			return nil
		}
		if !asJSON {
			if remoteUpgradeWaived(stateVal) {
				_ = r.println(waivedApprovalProgress + ".")
			} else {
				_ = r.println("Pre-flight backup succeeded. This upgrade is irreversible and requires a second passkey approval before stopping Varlatch.")
			}
			_ = r.println("Going back means restoring the backup taken during this upgrade; every change after it would be lost.")
			if opID != "" {
				_ = r.println("  Operation: " + Printable(opID))
			}
			fromDigest := strField(stateVal, "fromDigest")
			toDigest := strField(stateVal, "toDigest")
			if fromDigest != "" && toDigest != "" {
				_ = r.println("  Digests:   " + Printable(fromDigest) + " -> " + Printable(toDigest))
			}
		}
		if _, err := confirmer.ConfirmInstallationUpgradeRequest(waitCtx, reqID); err != nil {
			return err
		}
		confirmedOpID = opID
		if !asJSON {
			_ = r.println("Second approval confirmed; waiting for launcher to continue...")
		}
		return nil
	}

	if current != nil {
		if isTerminalUpgradeState(strField(current, "state")) && nestedStrField(current, "request", "id") == reqID {
			return r.finishRemoteUpgrade(kind, reqID, targetVersion, current, asJSON)
		}
		printProgress(current)
		if nestedStrField(current, "request", "id") == reqID {
			if err := maybeConfirm(current); err != nil {
				return err
			}
		}
	}

	for {
		select {
		case <-waitCtx.Done():
			if wasInterrupted() {
				_ = r.warn("Stopped waiting (request " + reqID + " remains on the server).")
				return ExitWith(ExitInterrupted)
			}
			return Fail("varlatch upgrade --remote: stopped waiting for request "+reqID+" after "+remoteUpgradeWaitTimeout.String()+"; it may still be running on the server (see the Release tab, or run varlatch upgrade --remote again to follow it).", ExitTempfail)
		case <-time.After(remoteUpgradePollInterval):
		}

		st, err := poller.GetInstallationUpgradeRequest(waitCtx)
		if err != nil {
			if waitCtx.Err() != nil {
				continue
			}
			if isTransientUpgradePollError(err) {
				if !asJSON && !restartingPrinted {
					restartingPrinted = true
					_ = r.println("Server is restarting; waiting for it to come back...")
				}
				continue
			}
			return err
		}
		restartingPrinted = false

		respReqID := nestedStrField(st, "request", "id")
		stateName := strField(st, "state")

		if respReqID == reqID {
			if isTerminalUpgradeState(stateName) {
				return r.finishRemoteUpgrade(kind, reqID, targetVersion, st, asJSON)
			}
			printProgress(st)
			if err := maybeConfirm(st); err != nil {
				return err
			}
			continue
		}

		// If state is "none" after restart, check /v1/installation/release to
		// see whether the target version is already serving.
		if stateName == "none" && targetVersion != "" {
			if rel, rerr := poller.InstallationRelease(waitCtx); rerr == nil {
				if strField(rel, "running") == targetVersion {
					synth := jsjson.Object{
						{Key: "state", Value: "done"},
						{Key: "request", Value: jsjson.Object{
							{Key: "id", Value: reqID},
							{Key: "kind", Value: kind},
							{Key: "version", Value: targetVersion},
						}},
					}
					return r.finishRemoteUpgrade(kind, reqID, targetVersion, synth, asJSON)
				}
			}
		}
	}
}

func (r *Run) finishRemoteUpgrade(kind, reqID, targetVersion string, st any, asJSON bool) error {
	stateName := strField(st, "state")
	reason := strField(st, "reason")
	detail := strField(st, "reasonDetail")
	snapshotID := strField(st, "snapshotArchiveId")
	snapshotSHA := strField(st, "snapshotSha256")
	snapshotPath := strField(st, "snapshotPath")
	warning := strField(st, "warning")
	if v := nestedStrField(st, "request", "version"); v != "" {
		targetVersion = v
	}

	if asJSON {
		if err := r.printJSON(st); err != nil {
			return err
		}
		if stateName == "done" {
			return nil
		}
		return ExitWith(ExitFailure)
	}

	label := "Upgrade"
	if kind == upgraderequest.KindRollback {
		label = "Rollback"
	}
	why := detail
	if why == "" {
		why = reason
	}
	suffix := ""
	if why != "" {
		suffix = " (" + Printable(why) + ")"
	}
	if snapshotID != "" && !strings.Contains(why, snapshotID) {
		snap := "snapshot " + Printable(snapshotID)
		if snapshotSHA != "" {
			snap += " (SHA-256 " + Printable(snapshotSHA) + ")"
		}
		if snapshotPath != "" {
			snap += ", path " + Printable(snapshotPath)
		}
		suffix += "; " + snap
	}

	switch stateName {
	case "done":
		if warning != "" {
			_ = r.warn(Printable(warning))
		}
		return r.println(fmt.Sprintf("%s to %s complete.", label, targetVersion))
	case "undone":
		return Fail(fmt.Sprintf("%s to %s was undone by the launcher%s.", label, targetVersion, suffix), ExitFailure)
	case "refused":
		return Fail(fmt.Sprintf("%s request %s was refused%s. Nothing was changed.", label, reqID, suffix), ExitFailure)
	case "cancelled":
		return Fail(fmt.Sprintf("%s request %s was cancelled.", label, reqID), ExitFailure)
	case "expired":
		return Fail(fmt.Sprintf("%s request %s expired before the launcher claimed it.", label, reqID), ExitFailure)
	default:
		return Fail(fmt.Sprintf("%s request %s ended %s%s.", label, reqID, Printable(stateName), suffix), ExitFailure)
	}
}

func isTerminalUpgradeState(state string) bool {
	switch state {
	case "done", "undone", "refused", "failed", "cancelled", "expired", "interrupted":
		return true
	default:
		return false
	}
}

func describeRemoteProgress(st any) string {
	lp := strField(st, "launcherPhase")
	state := strField(st, "state")
	if remoteUpgradeWaived(st) {
		switch {
		case lp == "verified" || lp == "" && state == "backing-up":
			return "Phase: release checks passed; no off-site copy; local snapshot after stop"
		case lp == "awaiting-approval" || lp == "" && state == "awaiting-approval":
			return "Phase: " + waivedApprovalProgress
		}
	}
	if lp != "" {
		return "Phase: " + launcherPhaseLabel(lp)
	}
	switch state {
	case "waiting":
		return "Waiting for launcher to claim request..."
	case "taken":
		return "Request claimed by launcher..."
	case "verifying":
		return "Phase: verifying release"
	case "backing-up":
		return "Phase: taking pre-upgrade backup and snapshot"
	case "awaiting-approval":
		return "Phase: pre-flight backup succeeded; awaiting second passkey approval"
	case "upgrading":
		return "Phase: swapping release and restarting server"
	case "checking":
		return "Phase: verifying new release health"
	default:
		return ""
	}
}

const waivedApprovalProgress = "Pre-flight checks passed; awaiting second passkey approval (no off-site copy; local snapshot after stop)"

func remoteUpgradeWaived(st any) bool {
	req, _ := jsval.Get(st, "request")
	return boolField(req, "withoutOffsiteBackup")
}

func launcherPhaseLabel(phase string) string {
	switch phase {
	case "claimed":
		return "claimed request; verifying release signature and hashes"
	case "verified":
		return "release verified; taking pre-flight backup"
	case "awaiting-approval":
		return "pre-flight backup succeeded; awaiting second passkey approval"
	case "stopping":
		return "stopping current server"
	case "stopped":
		return "server stopped; taking offline snapshot"
	case "backed-up":
		return "offline snapshot verified; preparing database"
	case "copied":
		return "migrating database copy"
	case "kept":
		return "setting aside previous database"
	case "swap-intent":
		return "preparing release swap"
	case "swapped":
		return "active release swapped; starting new release"
	case "held":
		return "verifying new release health"
	case "committed":
		return "committing upgrade and opening traffic"
	case "undoing":
		return "undoing upgrade"
	case "putting-back":
		return "restoring previous database"
	case "put-back":
		return "previous database restored; starting previous release"
	case "undo-held":
		return "verifying previous release health after undo"
	case "undo-blocked":
		return "undo blocked; inspect launcher status"
	default:
		return phase
	}
}

func isTransientUpgradePollError(err error) bool {
	var apiErr *apiclient.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Status {
		case 502, 503, 504:
			return true
		}
		return apiErr.CodeIs("MAINTENANCE")
	}
	var fetchErr *apiclient.FetchError
	if errors.As(err, &fetchErr) {
		return true
	}
	return false
}

func strField(v any, key string) string {
	got, ok := jsval.Get(v, key)
	if !ok || got == nil {
		return ""
	}
	s, _ := got.(string)
	return s
}

func nestedStrField(v any, keys ...string) string {
	cur := v
	for _, k := range keys {
		got, ok := jsval.Get(cur, k)
		if !ok || got == nil {
			return ""
		}
		cur = got
	}
	s, _ := cur.(string)
	return s
}

func boolField(v any, key string) bool {
	got, ok := jsval.Get(v, key)
	if !ok || got == nil {
		return false
	}
	b, _ := got.(bool)
	return b
}

type preparedFromDir struct {
	Version    string
	Arch       string
	SumsSHA256 string
	Parts      []apiclient.UploadPart
	TUFFiles   int
}

// prepareFromDirUpload validates a local offline release directory (release.json,
// SHA256SUMS, signature bundle or UNSIGNED, Linux binaries for arch, and optional
// tuf/ metadata), verifying hashes, bounds, and minimumLauncher before upload.
func prepareFromDirUpload(dir, wantVersion, wantArch, runningLauncher string) (*preparedFromDir, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}

	readSmallRegular := func(path string, maxBytes int64) ([]byte, error) {
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", path)
		}
		if fi.Size() > maxBytes {
			return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > maxBytes {
			return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
		}
		return b, nil
	}

	manifestPath := filepath.Join(dir, release.ManifestAsset)
	manifestBytes, err := readSmallRegular(manifestPath, upgraderequest.MaxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", release.ManifestAsset, err)
	}
	manifest, err := release.ParseManifest(manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", release.ManifestAsset, err)
	}
	version := manifest.Version
	if wantVersion != "" && version != wantVersion {
		return nil, fmt.Errorf("%s declares version %s, but %s was requested", release.ManifestAsset, version, wantVersion)
	}

	if manifest.MinimumLauncher != nil && runningLauncher != "" {
		if cmp, ok := release.CompareVersions(runningLauncher, *manifest.MinimumLauncher); !ok || cmp < 0 {
			msg := fmt.Sprintf("release %s requires launcher %s or newer (running %s); update the image instead.", version, *manifest.MinimumLauncher, runningLauncher)
			if imgBytes, ierr := readSmallRegular(filepath.Join(dir, "varlatchd-image.txt"), 4<<10); ierr == nil {
				if d := imageDigestHint(strings.TrimSpace(string(imgBytes))); d != "" {
					msg += " Digest " + d + "."
				}
			}
			return nil, errors.New(msg)
		}
	}

	arch := wantArch
	if arch == "" {
		hasAMD64 := isRegularFile(filepath.Join(dir, "varlatchd-"+version+"-linux-amd64"))
		hasARM64 := isRegularFile(filepath.Join(dir, "varlatchd-"+version+"-linux-arm64"))
		switch {
		case hasAMD64 && !hasARM64:
			arch = "amd64"
		case hasARM64 && !hasAMD64:
			arch = "arm64"
		case hasAMD64:
			arch = "amd64"
		default:
			return nil, fmt.Errorf("missing Linux server binary varlatchd-%s-linux-amd64 (or arm64) in %s", version, dir)
		}
	}

	sumsPath := filepath.Join(dir, "SHA256SUMS")
	sumsBytes, err := readSmallRegular(sumsPath, upgraderequest.MaxSumsBytes)
	if err != nil {
		return nil, fmt.Errorf("reading SHA256SUMS: %w", err)
	}
	sums, err := release.ParseSumsWithRole(release.RoleRelease, version, sumsBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid SHA256SUMS: %w", err)
	}
	sumsHash := sha256.Sum256(sumsBytes)

	var parts []apiclient.UploadPart
	parts = append(parts, apiclient.UploadPart{Name: "SHA256SUMS", Path: sumsPath})

	bundlePath := filepath.Join(dir, "SHA256SUMS.sigstore.json")
	unsignedPath := filepath.Join(dir, "UNSIGNED")
	hasBundle := isRegularFile(bundlePath)
	hasUnsigned := isRegularFile(unsignedPath)
	if hasBundle && hasUnsigned {
		return nil, errors.New("directory contains both SHA256SUMS.sigstore.json and UNSIGNED")
	}
	if !hasBundle && !hasUnsigned {
		return nil, errors.New("missing SHA256SUMS.sigstore.json in " + dir)
	}
	if hasBundle {
		if _, err := readSmallRegular(bundlePath, upgraderequest.MaxBundleBytes); err != nil {
			return nil, err
		}
		parts = append(parts, apiclient.UploadPart{Name: "SHA256SUMS.sigstore.json", Path: bundlePath})
	} else {
		if _, err := readSmallRegular(unsignedPath, upgraderequest.MaxUnsignedMarkerBytes); err != nil {
			return nil, err
		}
		parts = append(parts, apiclient.UploadPart{Name: "UNSIGNED", Path: unsignedPath})
	}

	// Verify release.json and both binaries against SHA256SUMS and size bounds before upload.
	for _, spec := range upgraderequest.StagedReleaseFiles(version, arch) {
		if spec.Name == "SHA256SUMS" || spec.Name == "SHA256SUMS.sigstore.json" || spec.Name == "UNSIGNED" {
			continue
		}
		p := filepath.Join(dir, spec.Name)
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("missing required file %s: %w", spec.Name, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", p)
		}
		if fi.Size() > spec.MaxBytes {
			return nil, fmt.Errorf("%s exceeds %d bytes", spec.Name, spec.MaxBytes)
		}
		wantSum, listed := sums[spec.Name]
		if !listed {
			return nil, fmt.Errorf("SHA256SUMS does not list %s", spec.Name)
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(f, spec.MaxBytes+1))
		_ = f.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("hashing %s: %w", spec.Name, copyErr)
		}
		if n > spec.MaxBytes {
			return nil, fmt.Errorf("%s exceeds %d bytes", spec.Name, spec.MaxBytes)
		}
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != wantSum {
			return nil, fmt.Errorf("%s does not match SHA256SUMS (got %x, expected %x)", spec.Name, got, wantSum)
		}
		parts = append(parts, apiclient.UploadPart{Name: spec.Name, Path: p})
	}

	// Optional TUF metadata directory (`tuf/` and optional `tuf/targets/`).
	tufFiles := 0
	var tufTotal int64
	tufSeen := map[string]bool{}
	tufDir := filepath.Join(dir, upgraderequest.StagedTUFDir)
	if tfi, err := os.Lstat(tufDir); err == nil {
		if !tfi.IsDir() {
			return nil, fmt.Errorf("%s must be a directory", tufDir)
		}
		scanDirs := []string{tufDir}
		if subInfo, serr := os.Lstat(filepath.Join(tufDir, "targets")); serr == nil && subInfo.IsDir() {
			scanDirs = append(scanDirs, filepath.Join(tufDir, "targets"))
		}
		var tufParts []apiclient.UploadPart
		for _, sd := range scanDirs {
			entries, rerr := os.ReadDir(sd)
			if rerr != nil {
				return nil, fmt.Errorf("reading %s: %w", sd, rerr)
			}
			for _, e := range entries {
				if e.IsDir() && sd == tufDir && e.Name() == "targets" {
					continue
				}
				name := e.Name()
				if !release.IsValidStagedTUFFile(name) {
					return nil, fmt.Errorf("disallowed TUF file %q in %s", name, sd)
				}
				if tufSeen[name] {
					continue
				}
				p := filepath.Join(sd, name)
				fi, lerr := os.Lstat(p)
				if lerr != nil {
					return nil, lerr
				}
				if !fi.Mode().IsRegular() {
					return nil, fmt.Errorf("TUF file %s must be a regular file", p)
				}
				if fi.Size() > upgraderequest.MaxTUFFileBytes {
					return nil, fmt.Errorf("TUF file %s exceeds %d bytes", name, upgraderequest.MaxTUFFileBytes)
				}
				tufFiles++
				if tufFiles > upgraderequest.MaxTUFFiles {
					return nil, fmt.Errorf("TUF directory contains more than %d files", upgraderequest.MaxTUFFiles)
				}
				tufTotal += fi.Size()
				if tufTotal > upgraderequest.MaxTUFTotalBytes {
					return nil, fmt.Errorf("TUF directory exceeds %d bytes", upgraderequest.MaxTUFTotalBytes)
				}
				tufSeen[name] = true
				tufParts = append(tufParts, apiclient.UploadPart{
					Name: upgraderequest.StagedTUFDir + "/" + name,
					Path: p,
				})
			}
		}
		sort.Slice(tufParts, func(i, j int) bool { return tufParts[i].Name < tufParts[j].Name })
		parts = append(parts, tufParts...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("inspecting %s: %w", tufDir, err)
	}

	return &preparedFromDir{
		Version:    version,
		Arch:       arch,
		SumsSHA256: hex.EncodeToString(sumsHash[:]),
		Parts:      parts,
		TUFFiles:   tufFiles,
	}, nil
}

func isRegularFile(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// imageDigestHint extracts the "sha256:<hex>" digest from an image reference
// (e.g. "ghcr.io/varlatch/varlatchd:0.61.0@sha256:...") so CLI error output
// never contains a ":...@" sequence that trips the URL-credential redactor.
func imageDigestHint(img string) string {
	if _, after, ok := strings.Cut(img, "@"); ok && after != "" {
		return after
	}
	return ""
}

// confirmWithoutOffsite prints the no-off-site warning (the Release tab's
// text) and, on a terminal without --yes, asks for the typed phrase. varlatchd
// accepts the flag only when its pre-flight finds no usable off-site
// destination, and the launcher checks again before stopping Varlatch.
func (r *Run) confirmWithoutOffsite(rel any, targetVersion string, opts remoteUpgradeOptions) error {
	// The warning goes to stderr, so --json output stays one document.
	if err := r.warn("No off-site copy. " + managedbackup.OffsiteWarning); err != nil {
		return err
	}
	if reason := offsiteWarningReason(rel); reason != "" {
		if err := r.warn("Why: " + Printable(reason)); err != nil {
			return err
		}
	}
	if opts.Yes {
		return nil
	}
	typed, err := newTerminalPrompter(r).text(`Type "`+managedbackup.ConfirmPhrase+`" to upgrade to `+targetVersion+` without an off-site copy`, "")
	if err != nil {
		return err
	}
	if !managedbackup.Confirmed(typed) {
		return Fail("varlatch upgrade --remote --without-offsite-backup: the confirmation did not match. Nothing was changed.", ExitFailure)
	}
	return nil
}

// offsiteWarningReason is the first sentence of the pre-flight's backup line
// when it warns that no off-site destination can be used.
func offsiteWarningReason(rel any) string {
	lines, _ := jsval.Get(rel, "preflight")
	list, _ := lines.([]any)
	for _, l := range list {
		if strField(l, "id") != "backup" || strField(l, "status") != "warn" {
			continue
		}
		detail := strField(l, "detail")
		if i := strings.Index(detail, ". "); i >= 0 {
			return detail[:i+1]
		}
		return detail
	}
	return ""
}
