// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

// remotePlanWaitTimeout outlasts a plan: its approval, and its last step.
const remotePlanWaitTimeout = upgraderequest.PlanLifetime + 30*time.Minute

// releaseList is v[key] as strings, nil for anything else.
func releaseList(v any, key string) []string {
	got, _ := jsval.Get(v, key)
	list, _ := got.([]any)
	var out []string
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// numField is v[key] as a whole number, 0 for anything else.
func numField(v any, key string) int {
	got, _ := jsval.Get(v, key)
	f, _ := got.(float64)
	return int(f)
}

// upgradeRemotePlan upgrades through versions, what the server says one
// approval can cover, and follows it to its end. The server goes from one to
// the next itself.
func (r *Run) upgradeRemotePlan(server string, api *apiclient.Client, rel any, versions []string, opts remoteUpgradeOptions) error {
	if slices.ContainsFunc(versions, func(v string) bool { return !release.ValidVersion(v) }) {
		return Fail("varlatch upgrade --remote --all: the server's list of releases is not one. Nothing was changed.", ExitFailure)
	}
	n := len(versions)
	last := versions[n-1]
	lines := []string{
		fmt.Sprintf("Upgrading in %d steps: %s", n, strings.Join(append([]string{strField(rel, "running")}, versions...), " -> ")),
		fmt.Sprintf("One approval covers them all. Each step has its own backup and short stop, and no step follows one that does not succeed. Afterwards you can go back to %s without losing changes.", versions[n-2]),
	}
	if stop := r.afterPlan(rel, n, opts); stop != "" {
		lines = append(lines, "It ends at "+last+". "+stop)
	}
	for _, line := range lines {
		if err := r.println(Printable(line)); err != nil {
			return err
		}
	}
	if opts.WithoutOffsiteBackup {
		if err := r.confirmWithoutOffsite(rel, last, opts); err != nil {
			return err
		}
	}
	id, err := remoteUpgradeNewRequestID()
	if err != nil {
		return err
	}
	id = "upl_" + strings.TrimPrefix(id, "upr_")
	list := make([]any, n)
	for i, v := range versions {
		list[i] = v
	}
	body := jsjson.Object{{Key: "planId", Value: id}, {Key: "versions", Value: list}}
	if opts.WithoutOffsiteBackup {
		body = append(body, jsjson.Member{Key: "withoutOffsiteBackup", Value: true})
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteUpgradeTimeout)
	defer cancel()
	if _, err := api.RequestInstallationUpgradePlan(ctx, body); err != nil {
		return err
	}
	poller, _, err := r.upgradePoller(server)
	if err != nil {
		return err
	}
	return r.waitRemotePlan(poller, id, versions)
}

// afterPlan says what comes after the first n releases of the server's path,
// "" for nothing.
func (r *Run) afterPlan(rel any, n int, opts remoteUpgradeOptions) string {
	got, _ := jsval.Get(rel, "path")
	path, _ := got.([]any)
	if len(path) <= n {
		return ""
	}
	next := path[n]
	version := strField(next, "version")
	if !boolField(next, "rollbackSafe") {
		return version + " needs its own decision: after it, going back means restoring a backup. Read its release notes, set VARLATCH_RELEASES_ACCEPT=" + version + " on the container, then run " + remoteCommand(opts, version) + "."
	}
	if m := strField(next, "minimumLauncher"); m != "" {
		launcher := nestedStrField(rel, "launcher", "version")
		if order, ok := release.CompareVersions(launcher, m); !ok || order < 0 {
			return version + " needs launcher " + m + " or newer, and this container has " + launcher + ": update the container image for it."
		}
	}
	launcher, _ := jsval.Get(rel, "launcher")
	if slices.Contains(releaseList(launcher, "undone"), version) {
		return "An upgrade to " + version + " was undone here before: read why, then wait for a newer release or run launcher clear-undone " + version + " in the container."
	}
	return "To go on to " + version + ", run this again after it."
}

// waitRemotePlan follows the plan id to its end, through the restarts.
func (r *Run) waitRemotePlan(poller *apiclient.Client, id string, versions []string) error {
	const cmd = "varlatch upgrade --remote --all"
	ctx, cancel := context.WithTimeout(context.Background(), remotePlanWaitTimeout)
	defer cancel()
	waitCtx, wasInterrupted, stop := interruptible(ctx)
	defer stop()
	printed := ""
	say := func(line string) {
		if line != "" && line != printed {
			printed = line
			_ = r.println(line)
		}
	}
	step := -1
	for {
		st, err := poller.GetInstallationUpgradeRequest(waitCtx)
		switch {
		case waitCtx.Err() != nil:
		case err != nil && isTransientUpgradePollError(err):
			say("Server is restarting; waiting for it to come back...")
		case err != nil:
			return err
		default:
			plan, _ := jsval.Get(st, "plan")
			if strField(plan, "id") != id {
				return Fail(cmd+": the server no longer has this upgrade (another one, or a restore, replaced it). See the Release tab.", ExitFailure)
			}
			reached := numField(plan, "reached")
			ended := strField(plan, "ended")
			if ended != "" && !planStepRunning(plan, st) {
				return r.finishRemotePlan(plan, st, ended, reached, versions)
			}
			if reached > step && reached < len(versions) {
				step = reached
				say(fmt.Sprintf("Step %d of %d: %s", step+1, len(versions), versions[step]))
			}
			if step >= 0 && nestedStrField(st, "request", "version") == versions[step] {
				say(describeRemoteProgress(st))
			}
		}
		select {
		case <-waitCtx.Done():
			if wasInterrupted() {
				_ = r.warn("Stopped waiting. The upgrade goes on without you: cancel it in the Release tab.")
				return ExitWith(ExitInterrupted)
			}
			return Fail(cmd+": stopped waiting after "+remotePlanWaitTimeout.String()+". See the Release tab for how far it got.", ExitTempfail)
		case <-time.After(remoteUpgradePollInterval):
		}
	}
}

// planStepRunning is whether a step of plan is under way: it can go on after
// the plan ended, when it was too late to cancel it. One whose record cannot
// be read (no request) counts: nothing else runs during a plan.
func planStepRunning(plan, st any) bool {
	state := strField(st, "state")
	if state == "none" || isTerminalUpgradeState(state) {
		return false
	}
	id := nestedStrField(st, "request", "id")
	got, _ := jsval.Get(plan, "steps")
	steps, _ := got.([]any)
	return id == "" || slices.ContainsFunc(steps, func(s any) bool { return strField(s, "requestId") == id })
}

func (r *Run) finishRemotePlan(plan, st any, ended string, reached int, versions []string) error {
	n := len(versions)
	if ended == upgraderequest.PlanDone || reached == n {
		return r.println(fmt.Sprintf("Upgrade to %s complete, in %d steps.", versions[n-1], n))
	}
	why := strField(plan, "detail")
	if why == "" {
		why = strField(plan, "reason")
	}
	switch ended {
	case upgraderequest.PlanCancelled:
		why = "it was cancelled"
		if state := strField(st, "state"); state == "undone" || state == "failed" || state == "interrupted" {
			why += ", too late for the step to " + nestedStrField(st, "request", "version") + ", which ended " + state
			if detail := strField(st, "reasonDetail"); detail != "" {
				why += " (" + detail + ")"
			}
		}
	case upgraderequest.PlanExpired:
		why = "the approval expired before the last step"
	}
	at := "Nothing was upgraded"
	if reached > 0 && reached <= n {
		at = fmt.Sprintf("Varlatch got to %s: %d of %d steps are done", versions[reached-1], reached, n)
	}
	return Fail("varlatch upgrade --remote --all: the upgrade ended early: "+Printable(strings.TrimSuffix(why, "."))+". "+at+".", ExitFailure)
}
