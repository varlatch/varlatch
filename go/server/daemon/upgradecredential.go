// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/backups"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

// A web upgrade's snapshot on a hosted-only installation (ADR-0040):
//
//	varlatchd admin backup run --json --verify-remote --request <upgrade request id>
//
// Root's host helper runs it with the request's ID only: it never had the
// read credential the Installation Admin pasted, which varlatchd holds in
// memory under that ID (upgraderequests.Staging). It is a control-socket
// call to the running varlatchd, never an offline run, accepted from a
// root peer only and only for a request the helper has taken. The run
// claims the credential once, checks the hosted destination is still the
// one it was pasted against, makes the archive, delivers it with operator
// priority and the web upgrade's operation, waits for its confirmation,
// downloads and checks its confirmed version with the credential, drops
// the credential, and runs the restore check; it records the result in
// the archive's hosted progress record (source supplied-credential, the
// request ID), which root re-checks before the stop, and one audit event.

// UpgradeBackupVerifiedEvent is that check's audit event: that it ran, its
// result, the archive ID, the version ID, the request ID and who asked.
// Never the credential, nor anything derived from it.
const UpgradeBackupVerifiedEvent = "installation.upgrade_backup_verified"

// isRequestRun is whether rest is `run --json --verify-remote --request
// <id>`, exactly.
func isRequestRun(rest []string) bool {
	return len(rest) == 5 && rest[0] == "run" && rest[1] == "--json" && rest[2] == "--verify-remote" && rest[3] == "--request" &&
		upgraderequest.ValidRequestID(rest[4])
}

// peerKey carries the control socket peer's uid in a command's context.
type peerKey struct{}

func withPeer(ctx context.Context, uid int) context.Context {
	return context.WithValue(ctx, peerKey{}, uid)
}

// peerOf is the control socket peer's uid; ok false offline.
func peerOf(ctx context.Context) (int, bool) {
	uid, ok := ctx.Value(peerKey{}).(int)
	return uid, ok
}

// routeRunning is route for a command that runs in the running varlatchd
// only: with no daemon answering it is refused, never run offline.
func routeRunning(cfg *config.Config, configDir string, args []string, stdout, stderr io.Writer) int {
	what := "varlatchd admin " + args[0] + " " + args[1]
	owner, _, err := checkClientDir(cfg.DataDir, os.Getuid())
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v; nothing was sent or made\n", what, err)
		return ExitConfig
	}
	uc, status := daemonConn(cfg, owner, what, stderr)
	if status != ExitOK {
		return status
	}
	if uc == nil {
		fmt.Fprintf(stderr, "%s: no varlatchd answers on the data directory's control socket: --request claims what the running varlatchd holds, and is never run offline; no archive was made\n", what)
		return ExitFailure
	}
	return viaSocket(uc, what, args, stdout, stderr)
}

// requestTaken is whether the helper has taken requestID: no longer
// pending, and its status record names it at a step before the stop.
func requestTaken(dataDir, requestID string) error {
	if r, err := upgraderequest.ReadRequest(dataDir); err != nil {
		return fmt.Errorf("the pending upgrade request cannot be read: %w", err)
	} else if r != nil && r.ID == requestID {
		return errors.New("the upgrade request has not been taken by the host helper")
	}
	st, err := upgraderequest.ReadStatus(dataDir)
	if err != nil {
		return fmt.Errorf("the upgrade request's status cannot be read: %w", err)
	}
	if st == nil || st.RequestID != requestID {
		return errors.New("no taken upgrade request has this ID")
	}
	switch st.Phase {
	case upgraderequest.Taken, upgraderequest.Verifying, upgraderequest.BackingUp:
		return nil
	}
	return fmt.Errorf("the upgrade request is %s, not taken", st.Phase)
}

// runRequestRun is the command in the daemon.
func runRequestRun(ctx context.Context, env *hostEnv, requestID string, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "varlatchd admin backup run --request: %s\n", err.Error())
		return ExitFailure
	}
	if uid, ok := peerOf(ctx); !ok || uid != 0 {
		return fail(errors.New("only root's host helper, through the running varlatchd's control socket, runs a web upgrade's snapshot; no archive was made"))
	}
	if env.staging == nil {
		return fail(errors.New("this varlatchd holds no read credentials; no archive was made"))
	}
	if err := requestTaken(env.cfg.DataDir, requestID); err != nil {
		return fail(fmt.Errorf("%w; no archive was made", err))
	}
	// Claimed once: a second claim, at once or later, finds nothing.
	staged := env.staging.Claim(requestID)
	if staged == nil {
		return fail(errors.New("the read credential is no longer held: request the upgrade again; no archive was made"))
	}
	defer staged.Drop()
	// Too little left of its 30 minutes for the run, the download and the
	// check: refused before an archive is made.
	if left := env.staging.Left(staged); left < upgraderequests.MinLeftAtClaim {
		staged.Drop()
		return fail(fmt.Errorf("the read credential has %s left of its 30 minutes, and the snapshot's check needs %s: request the upgrade again; no archive was made",
			max(left, 0).Round(time.Second), upgraderequests.MinLeftAtClaim))
	}
	// The hard ceiling bounds every call that carries it, and drops it.
	ceiling := time.AfterFunc(time.Until(staged.Ceiling), staged.Drop)
	defer ceiling.Stop()
	cctx, cancel := context.WithDeadline(ctx, staged.Ceiling)
	defer cancel()
	ident, err := env.backups.HostedOnlyIdentity()
	if err != nil || ident != staged.Identity {
		return fail(fmt.Errorf("%w; the read credential was dropped and no archive was made", backups.ErrIdentityChanged))
	}
	secret := staged.Secret()
	if secret == nil {
		return fail(errors.New("the read credential is no longer held (its 30 minutes are over): request the upgrade again; no archive was made"))
	}
	cred, err := hosted.ParseReadCredential(staged.Kind, secret)
	clear(secret)
	// The parsed copy is this run's: cleared at its last use, or when the
	// run ends (best effort, hosted.ReadCredential).
	defer cred.Clear()
	if err != nil {
		return fail(errors.New("the read credential held is not one; no archive was made"))
	}
	if suppliedTestHooks.parsed != nil {
		suppliedTestHooks.parsed(&cred)
	}
	// The download is its last authenticated use: the held bytes and the
	// parsed copy go together then, before the restore check.
	lastUse := func() {
		staged.Drop()
		cred.Clear()
		if suppliedTestHooks.lastUse != nil {
			suppliedTestHooks.lastUse(&cred)
		}
	}
	ev := verifiedEvent{requestID: requestID, by: staged.RequestedBy}
	defer func() { recordVerified(context.WithoutCancel(ctx), env, ev) }()
	op := env.backups.NewWebUpgradeOperation(requestID)
	// The confirmation's budget starts once the archive is in place and
	// bounds the run's own hosted delivery and the wait (as run
	// --verify-remote's, hostedremote.go).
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
	ev.archiveID = res.ArchiveID
	defer func() {
		// A web upgrade never resumes: its archive becomes routine now.
		if eerr := env.backups.EndOperation(context.WithoutCancel(ctx), res.ArchiveID, op); eerr != nil {
			env.log.Warn("backup: the web upgrade's hold could not be ended", "archiveId", res.ArchiveID, "error", eerr)
		}
	}()
	werr := env.backups.WaitConfirmed(ctx, ident.Name, res.ArchiveID, deadline)
	if werr == nil {
		// The named hosted delivery is confirmed: the run's own "not
		// confirmed" is past.
		out.UploadError = ""
		if err != nil && res.UploadError != "" && err.Error() == res.UploadError {
			err = nil
		}
		hc, verr := env.backups.VerifySupplied(cctx, ident, res.ArchiveID, cred, requestID, lastUse)
		ev.versionID = hc.VersionID
		out.HostedRemote = &hc
		switch {
		case verr != nil:
			werr = fmt.Errorf("the archive %s's hosted copy could not be verified: %w", res.ArchiveID, verr)
		case !hc.Passed():
			werr = fmt.Errorf("the archive %s's hosted copy failed its check (integrity %t, compatibility %t, Root KEK match %t)", res.ArchiveID,
				hc.Verification.Integrity, hc.Verification.Compatibility, hc.Verification.KeyMatch)
		default:
			ev.passed = err == nil
		}
		if verr == nil {
			if rec, rerr := backup.ReadStatusRecord(env.cfg.DataDir, res.ArchiveID); rerr == nil {
				out.Delivery = rec.Delivery
			}
		}
	}
	staged.Drop()
	cred.Clear()
	b, _ := json.Marshal(out)
	fmt.Fprintln(stdout, string(b))
	if err = errors.Join(err, werr); err != nil {
		return fail(err)
	}
	return ExitOK
}

// suppliedTestHooks are set by tests only: parsed sees the run's parsed
// read credential, lastUse sees it once its last use is over.
var suppliedTestHooks struct {
	parsed, lastUse func(*hosted.ReadCredential)
}

// verifiedEvent is UpgradeBackupVerifiedEvent's members.
type verifiedEvent struct {
	requestID, archiveID, versionID, by string
	passed                              bool
}

// recordVerified records the event, logged when it cannot be: the gate is
// root's re-check of the progress record, not the audit.
func recordVerified(ctx context.Context, env *hostEnv, e verifiedEvent) {
	if env.store == nil {
		return
	}
	orNil := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	result := "failed"
	if e.passed {
		result = "passed"
	}
	ev := audit.Event{Type: UpgradeBackupVerifiedEvent, Decision: audit.Info, Metadata: jsvalue.Object{
		{Key: "requestId", Value: e.requestID}, {Key: "archiveId", Value: orNil(e.archiveID)}, {Key: "versionId", Value: orNil(e.versionID)},
		{Key: "result", Value: result},
	}}
	if e.by != "" {
		by := e.by
		ev.ActorIdentityID = &by
	}
	w := &write.Writer{Store: env.store, Gates: env.gates}
	if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		_, err := audit.Record(ctx, tx, ev)
		return err
	}); err != nil {
		env.log.Warn("the web upgrade's backup check could not be recorded in the audit log", "requestId", e.requestID, "error", err)
	}
}

// newStaging is a running varlatchd's store of pasted read credentials.
func newStaging() *upgraderequests.Staging { return &upgraderequests.Staging{} }
