// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/server/config"
)

func runManagedServe(paths Paths, confPath string, args []string, dec *startDecision, dataDir *dataDirHandle, seedVer string, signed bool, log *slog.Logger, stderr io.Writer) int {
	paths = paths.withDefaults(confPath)
	// Close any fd opened during evaluateStart; realChildStarter re-verifies
	// and opens a fresh descriptor right before execveat.
	if dec.target != nil && dec.target.file != nil {
		_ = dec.target.file.Close()
		dec.target.file = nil
	}

	rec := dec.record
	if rec != nil && rec.Current != nil {
		signed = rec.Current.Verification.Signed
	}
	if !signed {
		ver := seedVer
		if rec != nil && rec.Current != nil {
			ver = rec.Current.Version
		}
		log.Warn("running unsigned development release; Sigstore signature verification is disabled because UNSIGNED marker is present",
			"launcherVersion", paths.LauncherVersion,
			"version", ver,
			"mode", dec.mode,
		)
	}

	initialState := "starting"
	if dec.needsRecovery {
		initialState = "operation"
	}
	initialVer := ""
	if rec != nil && rec.Current != nil {
		initialVer = rec.Current.Version
	}
	initialHealth := HealthReport{
		Healthy:         false,
		State:           initialState,
		LauncherVersion: paths.LauncherVersion,
		Arch:            paths.Arch,
		Mode:            dec.mode,
		Signed:          signed,
		Unsigned:        !signed,
		SeedVersion:     seedVer,
		SeedNotice:      dec.seedNotice,
		Sandbox:         dec.sandbox,
		Runtime:         dec.runtime,
		Record:          dec.recordSummary,
		Accept:          acceptStatusOf(dec.acceptEnv, rec),
		Child: launcherchan.ChildStatus{
			State:   "none",
			Version: initialVer,
			Healthy: false,
		},
		Warnings: dec.warnings,
	}
	if rec != nil {
		initialHealth.LastOperation = summarizeLastOperation(rec.LastOperation)
		initialHealth.LastTrustUpdate = summarizeTrustUpdate(rec.LastTrustUpdate)
	}

	hs, err := startHealthServer(paths, initialHealth, dataDir)
	if err != nil {
		log.Error("could not bind health socket", "error", err)
		fmt.Fprintf(stderr, "launcher: could not bind health socket: %v\n", err)
		return exitFail
	}
	defer hs.Close()

	var eng opEngine
	if paths.Engine != nil {
		eng = paths.Engine
	} else {
		eng = &realOpEngine{
			paths:    paths,
			confPath: confPath,
			dataDir:  dataDir,
			log:      log,
		}
	}
	snap := paths.Snapshotter
	if snap == nil {
		if realEng, ok := eng.(*realOpEngine); ok {
			snap = &trustedBackupSnapshotter{engine: realEng}
		}
	}
	var starter childStarter
	if paths.ChildStarter != nil {
		starter = paths.ChildStarter
	} else {
		starter = &realChildStarter{
			paths:     paths,
			serveArgs: args,
			health:    hs,
			log:       log,
		}
	}
	machine := newOpMachine(paths, confPath, seedVer, dataDir, eng, snap, starter, hs, log)
	machine.acceptEnv = dec.acceptEnv
	if dec.mode == config.ReleasesPinned {
		machine.pinnedMode = true
		machine.pinnedSeed = dec.seed
	}

	sigCh := make(chan os.Signal, 16)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	refuseAndWait := func(code, reason, remedy string, sbErr *sandboxFailureError) int {
		refusal := &launcherchan.RefusalStatus{
			Code:   code,
			Reason: reason,
			Remedy: remedy,
		}
		hs.Update(func(r *HealthReport) {
			r.Healthy = false
			r.State = "refused"
			r.PID = 0
			r.Child.State = "none"
			r.Child.PID = 0
			r.Child.Healthy = false
			if sbErr != nil {
				r.Sandbox.Active = false
				r.Sandbox.Available = false
				if sbErr.abi > 0 {
					r.Sandbox.ABI = sbErr.abi
				}
				r.Sandbox.Reason = sbErr.reason
			}
			r.Refusal = refusal
		})
		log.Error(reason, "code", code, "remedy", remedy, "mode", dec.mode)
		fmt.Fprintf(stderr, "launcher: %s\n", reason)
		if remedy != "" {
			fmt.Fprintf(stderr, "launcher: to do: %s\n", remedy)
		}
		if !paths.ExitOnRefusal {
			return waitRefused(log)
		}
		return exitConfig
	}

	// N1: Before acting on any managed record at startup (including one with
	// Operation cleared), fsync record.json and the runtime directory. If that
	// fails: start no child, change no data, refuse with the reason, and retry.
	if rec != nil {
		retryInterval := paths.DurabilityRetryInterval
		if retryInterval <= 0 {
			retryInterval = 5 * time.Second
		}
		for {
			confirmedRec, durErr := machine.ConfirmStartupRecordDurability()
			if durErr == nil {
				if confirmedRec != nil {
					rec = confirmedRec
					dec.needsRecovery = rec.Operation != nil
				}
				break
			}
			hs.SetDurabilityUncertain(rec.Operation, rec, durErr)
			log.Error("cannot confirm record durability at start; starting no child and retrying", "error", durErr)
			fmt.Fprintf(stderr, "launcher: %v\n", durErr)
			if paths.ExitOnRefusal {
				return exitConfig
			}
			t := time.NewTimer(retryInterval)
			select {
			case sig := <-sigCh:
				t.Stop()
				log.Info("received signal while waiting for record durability; exiting", "signal", sig.String())
				return exitOK
			case <-t.C:
			}
		}
	}

	var (
		child               childHandle
		finalizationPending bool
	)
	runRecovery := func() (int, bool) {
		var rerr error
		child, rec, rerr = machine.RecoverAtStart(context.Background())
		var pinErr *pinnedSeedMismatchError
		if errors.As(rerr, &pinErr) {
			remedy := fmt.Sprintf("Deploy the image whose seed is %s, or set `releases = managed` in %s.", pinErr.currentVersion, confPath)
			if pinErr.restoreOpID != "" {
				remedy = fmt.Sprintf("Deploy the image whose seed is %s with matching binaries, set `releases = managed` in %s, or stop the container and re-run `launcher restore %s`.",
					pinErr.currentVersion, confPath, pinErr.restoreOpID)
			}
			return refuseAndWait(
				"pinned-seed-mismatch",
				pinErr.Error(),
				remedy,
				nil,
			), true
		}
		if errors.Is(rerr, errUndoBlocked) || errors.Is(rerr, errDurabilityUncertain) || errors.Is(rerr, errRestoreIncomplete) {
			log.Error("recovery blocked at start; staying without a child", "error", rerr)
			fmt.Fprintf(stderr, "launcher: %v\n", rerr)
			if !paths.ExitOnRefusal {
				return waitRefused(log), true
			}
			return exitConfig, true
		}
		// N5: Startup recovery that ends in errNoChild (e.g. undo completed
		// durably, then channel closed before open) exits cleanly with exitFail
		// just like the live operation path so Docker's restart policy starts
		// from the completed record instead of waiting forever in refusal.
		if errors.Is(rerr, errNoChild) {
			if child != nil {
				child.Stop(paths.StopGrace)
				child = nil
			}
			log.Error("recovery at start ended without a running child; exiting for restart", "error", rerr)
			fmt.Fprintf(stderr, "launcher: %v\n", rerr)
			return exitFail, true
		}
		if errors.Is(rerr, errFinalizationPending) && child != nil {
			finalizationPending = true
			log.Warn("recovered committed release is serving; record finalization pending retry", "error", rerr)
		} else if rerr != nil {
			if child != nil {
				child.Stop(paths.StopGrace)
				child = nil
			}
			return refuseAndWait("recovery-failed", "recovery at start failed: "+rerr.Error(),
				"Inspect /var/lib/varlatch-runtime/record.json and container logs, fix the underlying issue, and restart.", nil), true
		}
		// Decision 2: pinned mode on a managed volume recovers first (with the
		// seed already verified before any server started), then runs the seed
		// only if it matches the recovered record.current.
		if dec.mode == config.ReleasesPinned {
			if dec.seed == nil || !releaseFilesMatch(dec.seed, rec.Current) {
				if child != nil {
					child.Stop(paths.StopGrace)
					child = nil
				}
				seedV := "unknown"
				if dec.seed != nil {
					seedV = dec.seed.version
				}
				return refuseAndWait(
					"pinned-seed-mismatch",
					fmt.Sprintf("pinned mode with a managed record requires the image seed (%s) to match recorded current (%s) in version and binary hashes", seedV, rec.Current.Version),
					fmt.Sprintf("Deploy the image whose seed is %s, or set `releases = managed` in %s.", rec.Current.Version, confPath),
					nil,
				), true
			}
		}
		// Update seedNotice after recovery in managed mode.
		if dec.mode == config.ReleasesManaged && dec.seed != nil && rec != nil && rec.Current != nil {
			if cmp, ok := release.CompareVersions(dec.seed.version, rec.Current.Version); ok {
				if cmp > 0 {
					hs.Update(func(r *HealthReport) {
						r.SeedNotice = fmt.Sprintf("image seed %s is newer than recorded current %s (image operations are not yet supported by this launcher)", dec.seed.version, rec.Current.Version)
					})
				} else if cmp < 0 {
					hs.Update(func(r *HealthReport) {
						r.SeedNotice = fmt.Sprintf("image seed %s is older than recorded current %s and is ignored", dec.seed.version, rec.Current.Version)
					})
				}
			}
		}
		return exitOK, false
	}
	if dec.needsRecovery {
		if code, stop := runRecovery(); stop {
			return code
		}
	}

	// Start rec.Current if recovery did not already leave a child serving.
	// Hold the shared operation lock from the final record read until the child
	// acquires the data-directory lock (WaitReady + Open), closing any race
	// window with a concurrent `launcher restore`.
	if child == nil {
		var startLock *os.File
		var releaseStartLockOnce sync.Once
		releaseStartLock := func() {
			releaseStartLockOnce.Do(func() {
				if startLock != nil {
					_ = startLock.Close()
					startLock = nil
				}
			})
		}
		defer releaseStartLock()

		for attempt := 0; attempt < 2; attempt++ {
			lk, lerr := acquireSharedOpLock(paths.RuntimeDir)
			if lerr != nil {
				return refuseAndWait(
					"operation-lock-held",
					"cannot start varlatchd while another launcher operation holds operation.lock: "+lerr.Error(),
					"Wait for the running launcher operation (such as `launcher restore`) to finish, then restart the container.",
					nil,
				)
			}
			freshRec, rerr := readRecord(paths.RuntimeDir, paths.LauncherVersion)
			if rerr != nil || freshRec == nil || freshRec.Current == nil {
				_ = lk.Close()
				reason := "record.json is missing or unusable while starting varlatchd"
				if rerr != nil {
					reason = "re-reading record.json under operation.lock failed: " + rerr.Error()
				}
				return refuseAndWait("record-unreadable", reason,
					"Inspect /var/lib/varlatch-runtime/record.json and restart.", nil)
			}
			if freshRec.Operation != nil {
				_ = lk.Close()
				rec = freshRec
				if attempt > 0 {
					return refuseAndWait("operation-in-progress",
						fmt.Sprintf("operation %s (%s, phase %s) appeared while starting varlatchd", freshRec.Operation.ID, freshRec.Operation.Kind, freshRec.Operation.Phase),
						"Wait for the operation to finish and restart the container.", nil)
				}
				if code, stop := runRecovery(); stop {
					return code
				}
				if child != nil {
					break
				}
				continue
			}
			if dec.mode == config.ReleasesPinned && (dec.seed == nil || !releaseFilesMatch(dec.seed, freshRec.Current)) {
				_ = lk.Close()
				seedV := "unknown"
				if dec.seed != nil {
					seedV = dec.seed.version
				}
				return refuseAndWait(
					"pinned-seed-mismatch",
					fmt.Sprintf("pinned mode with a managed record requires the image seed (%s) to match recorded current (%s) in version and binary hashes", seedV, freshRec.Current.Version),
					fmt.Sprintf("Deploy the image whose seed is %s, or set `releases = managed` in %s.", freshRec.Current.Version, confPath),
					nil,
				)
			}
			rec = freshRec
			startLock = lk
			break
		}

		if child == nil {
			hs.Update(func(r *HealthReport) {
				r.Record = summarizeRecord(rec, nil)
				r.State = "starting"
				r.Child.State = "starting"
				r.Child.Version = rec.Current.Version
			})
			log.Info("starting varlatchd",
				"launcherVersion", paths.LauncherVersion,
				"version", rec.Current.Version,
				"mode", dec.mode,
				"signed", rec.Current.Verification.Signed,
				"sandboxProbeABI", dec.sandbox.ABI,
				"channelRequired", true,
			)
			var serr error
			child, serr = starter.StartHeld(rec.Current, rec.Floor, 0, false)
			if serr != nil {
				var sbErr *sandboxFailureError
				if errors.As(serr, &sbErr) {
					remedy := "Switch `releases = pinned` in " + confPath + ", or run on Linux 6.2+ with Landlock LSM enabled and a seccomp profile permitting landlock_restrict_self."
					if dec.mode == config.ReleasesPinned {
						remedy = "Restore Landlock ABI 3+ enforcement on the host, or unmount /var/lib/varlatch-runtime accepting that its floor and release history will be lost."
					}
					return refuseAndWait("sandbox-unavailable", fmt.Sprintf("cannot establish Landlock ABI %d sandbox: %s", requiredLandlockABI, sbErr.reason), remedy, sbErr)
				}
				return refuseAndWait("child-start-failed", "failed to start varlatchd: "+serr.Error(),
					"Inspect /var/lib/varlatch-runtime and container logs.", nil)
			}

			hs.Update(func(r *HealthReport) {
				r.PID = child.PID()
				r.Child.PID = child.PID()
				r.State = "held"
				r.Child.State = "held"
				r.Healthy = false
			})

			startCtx, cancel := context.WithTimeout(context.Background(), paths.ChannelStartTimeout)
			rep, werr := child.WaitReady(startCtx)
			cancel()
			if werr != nil {
				child.Stop(paths.StopGrace)
				var chanErr *channelFailureError
				if errors.As(werr, &chanErr) {
					return refuseAndWait("channel-protocol-failed", chanErr.reason,
						"Ensure the release supports the launcher v1 private channel protocol, or switch `releases = pinned` in "+confPath+".", nil)
				}
				return refuseAndWait("channel-protocol-failed", werr.Error(),
					"Ensure the release supports the launcher v1 private channel protocol.", nil)
			}
			if oerr := child.Open(upgradeAuditFromRecord(rec)); oerr != nil {
				child.Stop(paths.StopGrace)
				return refuseAndWait("channel-protocol-failed", oerr.Error(),
					"Ensure the release supports the launcher v1 private channel protocol.", nil)
			}
			// varlatchd now holds varlatchd.lock and is serving; release the
			// shared startup operation lock so live upgrades can take it exclusively.
			releaseStartLock()
			log.Info("child ready over private channel; sent open",
				"version", rep.Version,
				"schemaVersion", rep.SchemaVersion,
				"healthy", rep.Healthy,
			)
			machine.updateServingHealth(rec, child, rep)
		}
	}

	// Start the UNSIGNED-only runtime-volume dev-op watcher and the production
	// inotify + 30s staged-request watcher in managed mode (ADR-0076 Decision 6 step 4).
	var (
		devOpCh    <-chan devOpCall
		reqWatchCh <-chan struct{}
	)
	if dec.mode == config.ReleasesManaged {
		ch, closeDevOp, derr := startDevOpWatcher(paths, log)
		if derr != nil {
			log.Warn("could not start dev-op watcher", "error", derr)
		} else {
			devOpCh = ch
			defer closeDevOp()
		}
		if dataDir != nil {
			rch, closeReqWatch, rerr := startRequestWatcher(paths.DataDir, paths.RequestRescanInterval, log)
			if rerr != nil {
				log.Warn("could not start upgrade-request watcher", "error", rerr)
			} else {
				reqWatchCh = rch
				defer closeReqWatch()
			}
		}
	}
	var (
		lastUnhashedRefusal string
		lockBusyLogged      bool
	)

	const finalizationRetryInterval = 5 * time.Second
	var (
		finTicker *time.Ticker
		finCh     <-chan time.Time
	)
	updateFinTicker := func() {
		if finalizationPending {
			if finTicker == nil {
				finTicker = time.NewTicker(finalizationRetryInterval)
				finCh = finTicker.C
			}
		} else if finTicker != nil {
			finTicker.Stop()
			finTicker = nil
			finCh = nil
		}
	}
	defer func() {
		if finTicker != nil {
			finTicker.Stop()
		}
	}()
	updateFinTicker()

	for {
		if child == nil {
			// Defensive S3 guard: never enter the serving select loop with a nil child.
			log.Error("serving loop entered without a running child; exiting")
			return exitFail
		}
		var (
			eofTimer   *time.Timer
			eofCh      <-chan time.Time
			pendingEOF error
		)
		stopEOFTimer := func() {
			if eofTimer != nil {
				eofTimer.Stop()
				eofTimer = nil
			}
			eofCh = nil
			pendingEOF = nil
		}

		for {
			select {
			case sig := <-sigCh:
				stopEOFTimer()
				log.Info("stopping child on signal", "signal", sig.String(), "pid", child.PID())
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "stopping"
					r.Child.State = "stopping"
					r.Child.Healthy = false
				})
				ex := child.Stop(paths.StopGrace)
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "exited"
					r.PID = 0
					r.Child.State = "exited"
					r.Child.PID = 0
					r.Child.Healthy = false
				})
				return ex.Code

			case ex := <-child.ExitCh():
				stopEOFTimer()
				child.Stop(paths.StopGrace)
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "exited"
					r.PID = 0
					r.Child.State = "exited"
					r.Child.PID = 0
					r.Child.Healthy = false
				})
				return ex.Code

			case berr := <-child.BrokenCh():
				var broken *channelBrokenError
				if errors.As(berr, &broken) && broken.eof {
					// Give SIGCHLD / Wait4 a brief window in case the child
					// exited cleanly and closed its socketpair end.
					pendingEOF = berr
					eofTimer = time.NewTimer(100 * time.Millisecond)
					eofCh = eofTimer.C
					continue
				}
				stopEOFTimer()
				log.Error("private channel broken; stopping child", "error", berr)
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "stopping"
					r.Child.State = "stopping"
					r.Child.Healthy = false
				})
				child.Stop(paths.StopGrace)
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "exited"
					r.PID = 0
					r.Child.State = "exited"
					r.Child.PID = 0
					r.Child.Healthy = false
				})
				return exitFail

			case <-eofCh:
				errMsg := pendingEOF
				stopEOFTimer()
				log.Error("private channel closed while child still running; stopping child", "error", errMsg)
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "stopping"
					r.Child.State = "stopping"
					r.Child.Healthy = false
				})
				child.Stop(paths.StopGrace)
				hs.Update(func(r *HealthReport) {
					r.Healthy = false
					r.State = "exited"
					r.PID = 0
					r.Child.State = "exited"
					r.Child.PID = 0
					r.Child.Healthy = false
				})
				return exitFail

			case <-finCh:
				if finalizationPending {
					updatedRec, done, ferr := machine.RetryFinalization(context.Background(), child, nil)
					if ferr != nil {
						log.Warn("retrying pending operation finalization failed", "error", ferr)
					}
					if updatedRec != nil {
						rec = updatedRec
					}
					if done {
						finalizationPending = false
						updateFinTicker()
					}
				}

			case call := <-devOpCh:
				stopEOFTimer()
				nextChild, nextRec, finPending, exitNow, code := handleDevOpCall(paths, machine, child, rec, call, sigCh, log, stderr)
				if exitNow {
					return code
				}
				if nextChild == nil {
					log.Error("dev-op returned without a running child; exiting")
					return exitFail
				}
				child = nextChild
				if nextRec != nil {
					rec = nextRec
				}
				// N4: never clear finalizationPending on a refused dev-op call;
				// only RetryFinalization completing durably clears it.
				finalizationPending = finalizationPending || finPending
				updateFinTicker()
				// Re-enter inner loop watching the (possibly replaced) child.
				goto nextChildLoop

			case <-reqWatchCh:
				if finalizationPending {
					continue
				}
				if err := machine.checkPendingRequest(); errors.Is(err, errNoPendingRequest) || errors.Is(err, errRequestAlreadySeen) {
					lastUnhashedRefusal = ""
					lockBusyLogged = false
					continue
				}
				stopEOFTimer()
				nextChild, nextRec, finPending, exitNow, code := handleStagedRequest(paths, machine, child, rec, sigCh, &lastUnhashedRefusal, &lockBusyLogged, log, stderr)
				if exitNow {
					return code
				}
				if nextChild == nil {
					log.Error("staged request returned without a running child; exiting")
					return exitFail
				}
				replaced := nextChild != child
				child = nextChild
				if nextRec != nil {
					rec = nextRec
				}
				finalizationPending = finalizationPending || finPending
				updateFinTicker()
				if replaced {
					goto nextChildLoop
				}
			}
		}
	nextChildLoop:
	}
}

func isFinalizationStillPending(machine *opMachine, rec *Record) bool {
	if machine != nil && machine.finalizationPending {
		return true
	}
	return rec != nil && rec.Operation != nil && rec.Operation.Phase == PhaseCommitted
}

func handleDevOpCall(paths Paths, machine *opMachine, child childHandle, rec *Record, call devOpCall, sigCh <-chan os.Signal, log *slog.Logger, stderr io.Writer) (childHandle, *Record, bool, bool, int) {
	replySent := false
	sendReply := func(resp devOpResponse) {
		if replySent {
			return
		}
		replySent = true
		call.reply <- resp
	}

	// Defense in depth: re-verify UNSIGNED marker before accepting any dev-op.
	unsigned, err := hasUnsignedMarker(paths.SeedDir)
	if err != nil || !unsigned {
		sendReply(devOpResponse{OK: false, Error: "dev-op refused on signed image"})
		return child, rec, isFinalizationStillPending(machine, rec), false, 0
	}

	opID, err := generateOpID()
	if err != nil {
		sendReply(devOpResponse{OK: false, Error: "generating op id: " + err.Error()})
		return child, rec, isFinalizationStillPending(machine, rec), false, 0
	}
	reqID, reqSHA := devOpRequestIDAndHash(call.req, paths.now())

	if call.req.Kind == OpKindUpgrade {
		rel, err := normalizeRuntimeRelPath(paths.RuntimeDir, call.req.ReleaseDir)
		if err != nil {
			sendReply(devOpResponse{OK: false, Error: err.Error()})
			return child, rec, isFinalizationStillPending(machine, rec), false, 0
		}
		call.req.ReleaseDir = rel
	}

	machine.crashAfter = call.req.CrashAfter
	machine.dataCrash = call.req.DataCrash
	if len(call.req.Delays) > 0 {
		machine.phaseDelays = make(map[OperationPhase]time.Duration, len(call.req.Delays))
		for k, ms := range call.req.Delays {
			if ms > 0 {
				machine.phaseDelays[OperationPhase(k)] = time.Duration(ms) * time.Millisecond
			}
		}
	} else {
		machine.phaseDelays = nil
	}
	defer func() {
		machine.crashAfter = ""
		machine.dataCrash = ""
		machine.phaseDelays = nil
	}()

	if !call.req.Wait {
		sendReply(devOpResponse{
			OK:          true,
			OperationID: opID,
			Outcome:     "started",
		})
	}

	opCtx, cancelOp := context.WithCancel(context.Background())
	defer cancelOp()

	type opOutcome struct {
		child childHandle
		rec   *Record
		err   error
	}
	doneCh := make(chan opOutcome, 1)
	go func() {
		var (
			c   childHandle
			r   *Record
			err error
		)
		switch call.req.Kind {
		case OpKindUpgrade:
			c, r, err = machine.RunUpgrade(opCtx, child, StartUpgradeRequest{
				OperationID:   opID,
				RequestID:     reqID,
				RequestSHA256: reqSHA,
				ReleaseDir:    call.req.ReleaseDir,
			})
		case OpKindRollback:
			c, r, err = machine.RunRollback(opCtx, child, StartRollbackRequest{
				OperationID:   opID,
				RequestID:     reqID,
				RequestSHA256: reqSHA,
			})
		default:
			c, r, err = child, rec, fmt.Errorf("unsupported dev-op kind %q", call.req.Kind)
		}
		doneCh <- opOutcome{child: c, rec: r, err: err}
	}()

	var (
		res    opOutcome
		gotSig os.Signal
	)
	select {
	case res = <-doneCh:
	case sig := <-sigCh:
		gotSig = sig
		log.Info("signal received during operation; interrupting for shutdown", "signal", sig.String(), "opId", opID)
		cancelOp()
		res = <-doneCh
	}

	curVer := ""
	if res.rec != nil && res.rec.Current != nil {
		curVer = res.rec.Current.Version
	}

	// S9: if a shutdown signal arrived during the operation (including during
	// preflight or racing with completion), ALWAYS stop any child within
	// StopGrace and exit cleanly instead of returning to the serving loop.
	if gotSig != nil || errors.Is(res.err, errOpInterrupted) {
		if res.child != nil {
			res.child.Stop(paths.StopGrace)
			res.child = nil
		}
		errText := "operation interrupted by signal"
		if res.err != nil {
			errText = res.err.Error()
		}
		sendReply(devOpResponse{OK: false, OperationID: opID, Outcome: "interrupted", Current: curVer, Error: errText})
		return nil, res.rec, false, true, exitOK
	}
	if errors.Is(res.err, errSimulatedCrash) {
		sendReply(devOpResponse{OK: false, OperationID: opID, Outcome: "crashed", Current: curVer, Error: res.err.Error()})
		return nil, res.rec, false, true, exitFail
	}
	if errors.Is(res.err, errUndoBlocked) || errors.Is(res.err, errDurabilityUncertain) {
		if res.child != nil {
			res.child.Stop(paths.StopGrace)
			res.child = nil
		}
		sendReply(devOpResponse{OK: false, OperationID: opID, Outcome: "blocked", Current: curVer, Error: res.err.Error()})
		fmt.Fprintf(stderr, "launcher: %v\n", res.err)
		if !paths.ExitOnRefusal {
			return nil, res.rec, false, true, waitRefused(log)
		}
		return nil, res.rec, false, true, exitConfig
	}
	// S11: committed release is open and serving, but clearing record.Operation
	// failed (e.g. ENOSPC). Keep supervising the serving child while retrying
	// finalization in the serving loop.
	if errors.Is(res.err, errFinalizationPending) && res.child != nil {
		sendReply(devOpResponse{OK: false, OperationID: opID, Outcome: "finalization-pending", Current: curVer, Error: res.err.Error()})
		return res.child, res.rec, true, false, 0
	}
	// S3: route EVERY no-child outcome (including undo open failure, where the
	// completed undo record is preserved on disk) to a controlled exit/refusal,
	// never returning a nil child to the serving loop.
	if errors.Is(res.err, errNoChild) || res.child == nil {
		outcome := "failed"
		if res.rec != nil && res.rec.LastOperation != nil && res.rec.LastOperation.ID == opID {
			outcome = res.rec.LastOperation.Outcome
		}
		errMsg := "operation completed without a running child"
		if res.err != nil {
			errMsg = res.err.Error()
		}
		sendReply(devOpResponse{OK: false, OperationID: opID, Outcome: outcome, Current: curVer, Error: errMsg})
		log.Error("operation ended without a running child; exiting for restart", "opId", opID, "outcome", outcome, "error", errMsg)
		fmt.Fprintf(stderr, "launcher: %s\n", errMsg)
		return nil, res.rec, false, true, exitFail
	}
	if res.err != nil {
		outcome := "failed"
		if res.rec != nil && res.rec.LastOperation != nil && res.rec.LastOperation.ID == opID {
			outcome = res.rec.LastOperation.Outcome
		}
		sendReply(devOpResponse{OK: false, OperationID: opID, Outcome: outcome, Current: curVer, Error: res.err.Error()})
		return res.child, res.rec, isFinalizationStillPending(machine, res.rec), false, 0
	}

	sendReply(devOpResponse{
		OK:          true,
		OperationID: opID,
		Outcome:     "committed",
		Current:     curVer,
	})
	return res.child, res.rec, isFinalizationStillPending(machine, res.rec), false, 0
}

func handleStagedRequest(paths Paths, machine *opMachine, child childHandle, rec *Record, sigCh <-chan os.Signal, lastUnhashedRefusal *string, lockBusyLogged *bool, log *slog.Logger, stderr io.Writer) (childHandle, *Record, bool, bool, int) {
	opCtx, cancelOp := context.WithCancel(context.Background())
	defer cancelOp()

	type opOutcome struct {
		child childHandle
		rec   *Record
		err   error
	}
	doneCh := make(chan opOutcome, 1)
	go func() {
		c, r, err := machine.RunClaimedRequest(opCtx, child)
		doneCh <- opOutcome{child: c, rec: r, err: err}
	}()

	var (
		res    opOutcome
		gotSig os.Signal
	)
	select {
	case res = <-doneCh:
	case sig := <-sigCh:
		gotSig = sig
		log.Info("signal received during staged request; interrupting for shutdown", "signal", sig.String())
		cancelOp()
		res = <-doneCh
	}

	if errors.Is(res.err, errNoPendingRequest) || errors.Is(res.err, errRequestAlreadySeen) {
		*lastUnhashedRefusal = ""
		*lockBusyLogged = false
		return child, rec, isFinalizationStillPending(machine, rec), false, 0
	}
	if errors.Is(res.err, errOpLockBusy) {
		if !*lockBusyLogged {
			*lockBusyLogged = true
			log.Info("deferring staged upgrade request while operation lock is held; will retry", "error", res.err)
		}
		return child, rec, isFinalizationStillPending(machine, rec), false, 0
	}
	*lockBusyLogged = false

	if gotSig != nil || errors.Is(res.err, errOpInterrupted) {
		if res.child != nil {
			res.child.Stop(paths.StopGrace)
			res.child = nil
		}
		return nil, res.rec, false, true, exitOK
	}
	if errors.Is(res.err, errSimulatedCrash) {
		return nil, res.rec, false, true, exitFail
	}
	if errors.Is(res.err, errUndoBlocked) || errors.Is(res.err, errDurabilityUncertain) {
		if res.child != nil {
			res.child.Stop(paths.StopGrace)
			res.child = nil
		}
		fmt.Fprintf(stderr, "launcher: %v\n", res.err)
		if !paths.ExitOnRefusal {
			return nil, res.rec, false, true, waitRefused(log)
		}
		return nil, res.rec, false, true, exitConfig
	}
	if errors.Is(res.err, errFinalizationPending) && res.child != nil {
		return res.child, res.rec, true, false, 0
	}
	if errors.Is(res.err, errNoChild) || res.child == nil {
		errMsg := "staged operation ended without a running child"
		if res.err != nil {
			errMsg = res.err.Error()
		}
		log.Error("staged operation ended without a running child; exiting for restart", "error", errMsg)
		fmt.Fprintf(stderr, "launcher: %s\n", errMsg)
		return nil, res.rec, false, true, exitFail
	}
	if res.err != nil {
		var ref *claimRefusal
		if errors.As(res.err, &ref) && ref.RequestID == "" && ref.RequestSHA256 == "" {
			if *lastUnhashedRefusal != ref.Reason {
				*lastUnhashedRefusal = ref.Reason
				log.Warn("refused staged upgrade request", "reason", ref.Reason)
			}
		} else {
			*lastUnhashedRefusal = ""
			log.Warn("staged upgrade request ended without commit", "error", res.err)
		}
		return res.child, res.rec, isFinalizationStillPending(machine, res.rec), false, 0
	}
	*lastUnhashedRefusal = ""
	return res.child, res.rec, isFinalizationStillPending(machine, res.rec), false, 0
}
