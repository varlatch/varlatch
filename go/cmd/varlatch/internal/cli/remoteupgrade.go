// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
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

type remoteUpgradeOptions struct {
	Version   string
	Rollback  bool
	Server    string
	RequestID string
	JSON      bool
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
	if opts.Version != "" && !release.ValidVersion(opts.Version) {
		return UsageErrorWithUsage("varlatch upgrade --remote: "+shownArgument(opts.Version)+" is not a release version", "\n"+upgradeUsage)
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
				return Fail("varlatch upgrade --remote: no newer release is recorded on the server yet; pass a version explicitly (varlatch upgrade --remote <version>).", ExitFailure)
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
			targetVersion = latest
		} else if runningVersion != "" && targetVersion == runningVersion {
			if opts.JSON {
				return r.printJSON(jsjson.Object{
					{Key: "status", Value: "up-to-date"},
					{Key: "version", Value: runningVersion},
				})
			}
			return r.println("varlatchd " + runningVersion + " is already running.")
		}
	}

	body := jsjson.Object{
		{Key: "kind", Value: kind},
		{Key: "requestId", Value: reqID},
	}
	if kind == upgraderequest.KindUpgrade {
		body = append(body, jsjson.Member{Key: "version", Value: targetVersion})
	}

	filed, err := api.RequestInstallationUpgrade(ctx, body)
	if err != nil {
		return err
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

	// Build a polling client without the 180s internal maintenance retry loop so
	// we observe restarts/503s directly and print progress cleanly.
	token, err := r.loadToken(server)
	if err != nil {
		return err
	}
	zero := time.Duration(0)
	poller := r.newClient(apiclient.Options{
		Server:           server,
		Token:            token,
		UserAgent:        r.UserAgent(),
		MaintenanceRetry: &zero,
		Env:              r.Env,
	})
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

func (r *Run) waitRemoteUpgrade(ctx context.Context, poller, confirmer *apiclient.Client, kind, reqID, targetVersion string, current any, asJSON bool) error {
	signals, stop := interrupts()
	defer stop()
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	interrupted := make(chan struct{})
	finished := make(chan struct{})
	defer close(finished)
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
			_ = r.println("Pre-flight backup succeeded. This upgrade is irreversible and requires a second passkey approval before stopping Varlatch.")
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
			select {
			case <-interrupted:
				_ = r.warn("Stopped waiting (request " + reqID + " remains on the server).")
				return ExitWith(ExitInterrupted)
			default:
				return Fail("varlatch upgrade --remote: stopped waiting for request "+reqID+" after "+remoteUpgradeWaitTimeout.String()+"; it may still be running on the server (see the Release tab, or run varlatch upgrade --remote again to follow it).", ExitTempfail)
			}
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
	if lp != "" {
		return "Phase: " + launcherPhaseLabel(lp)
	}
	switch strField(st, "state") {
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
