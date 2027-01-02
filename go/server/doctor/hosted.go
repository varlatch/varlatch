// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/clouddir"
)

// A hosted backup destination's checks (ADR-0040, "doctor"), in place of the
// bucket key's for a hosted named destination and beside them for an
// additional one:
//
//   - hosted.credential: the entry's Delivery Credential file is where the
//     entry says, a vlbd_ credential bound to the entry, with the mode
//     rules of an S3 key file. Never its value, its length or a hash of it;
//   - hosted.selection: an interrupted pairing or unpair, a leftover
//     credential file, no archive store pinned, a running selection that
//     differs from varlatchd.conf;
//   - hosted.service: GET /v1/meta answers protocol 1 (no credential is
//     sent); unreachable is advisory, since deliveries defer;
//   - hosted.deliveries: "pair again", NOT_ENTITLED, the age of the newest
//     confirmed delivery (by the host's clock) against 26 hours, when the
//     credential was last accepted and the last remote check;
//   - hosted.pending: archives queued or under way, held on this host, and
//     what a rollback would do to them;
//   - hosted.read: the Delivery Credential cannot read, by design.
//
// No check prints a credential: doctor reads the credential file to check
// its form and binding, and shows only its path, mode and generation.

// HostedMeta asks GET /v1/meta of endpoint; Inputs.HostedMeta replaces it
// (tests).
func hostedMeta(ctx context.Context, endpoint string) error {
	c, err := hosted.NewControl(endpoint, hosted.Options{})
	if err != nil {
		return err
	}
	defer c.CloseIdle()
	_, err = c.Meta(ctx)
	return err
}

// hostedMetaWait bounds doctor's GET /v1/meta.
const hostedMetaWait = 15 * time.Second

// selection is the configured selection, read as root reads it, beside
// varlatchd.conf's detach record; ok false when there is no destinations
// file to read.
func selection(in Inputs) (backup.Selection, error) {
	stateDir := ""
	if in.ConfigPath != "" {
		stateDir = clouddir.Dir(filepath.Dir(in.ConfigPath))
	}
	return backup.ReadSelection(in.Config.BackupDestinationsFile, in.Config.BackupDestination, stateDir)
}

// hostedChecks are the checks of every selected hosted destination.
func hostedChecks(ctx context.Context, in Inputs, sel backup.Selection) []Check {
	var entries []backup.HostedDestination
	if sel.Hosted != nil {
		entries = append(entries, *sel.Hosted)
	}
	if sel.Additional != nil {
		entries = append(entries, *sel.Additional)
	}
	if len(entries) == 0 {
		// A bucket alone; or a hosted destination being unpaired, which
		// the selection check reports.
		if sel.Detached != "" {
			return []Check{hostedSelection(in, sel, nil)}
		}
		return nil
	}
	var out []Check
	for _, e := range entries {
		named := sel.Hosted != nil && e.Name == sel.Hosted.Name
		out = append(out, hostedCredential(in, e, named))
	}
	out = append(out, hostedSelection(in, sel, entries))
	for _, e := range entries {
		named := sel.Hosted != nil && e.Name == sel.Hosted.Name
		out = append(out, hostedService(ctx, in, e), hostedDeliveries(in, e, named))
	}
	out = append(out, hostedPending(in, entries), hostedRead())
	return out
}

func classOf(named bool) string {
	if named {
		return Mandatory
	}
	return Advisory
}

// hostedCredential checks the Delivery Credential's file.
func hostedCredential(in Inputs, e backup.HostedDestination, named bool) Check {
	c := Check{ID: "hosted.credential", Title: "Hosted backup " + e.Name + ": Delivery Credential file", Class: classOf(named)}
	path := e.CredentialPath(in.Config.BackupDestinationsFile)
	pairAgain := "Pair again: sudo varlatch admin backup pair --name " + e.Name + " (a new Pairing Code from the portal)"
	info, err := in.Stat(path)
	if err != nil {
		c = statFailure(c, "the Delivery Credential file", path, err)
		if c.Status == Fail {
			c.Remedy = pairAgain
		}
		return c
	}
	cf, err := hosted.ReadCredentialFile(path)
	switch {
	case errors.Is(err, fs.ErrPermission):
		c.Status, c.Detail, c.Remedy = Unknown, "the Delivery Credential file "+path+" cannot be read by this user", "Run doctor as root: sudo varlatch doctor"
		return c
	case err != nil:
		// ReadCredentialFile's errors name no value of the file.
		c.Status, c.Detail, c.Remedy = Fail, path+": "+oneLine(err.Error()), pairAgain
		return c
	}
	if err := cf.BoundTo(e); err != nil {
		c.Status, c.Detail, c.Remedy = Fail, path+" is for another destination than the entry "+e.Name+" (its endpoint or installationRef differ): nothing is delivered with it", pairAgain
		return c
	}
	gid := -1
	if dir, err := in.Stat(in.Config.DataDir); err == nil {
		if g, ok := backup.FileGID(dir); ok {
			gid = g
		}
	}
	if why := hosted.CredentialModeProblem(path, info, gid); why != "" {
		c.Status, c.Detail = Fail, why
		c.Remedy = "chown root:<the service's group> " + path + " && chmod 0640 " + path + " (on a systemd host the group is varlatch; in the container image, mode 0400 owned by uid 65532)"
		return c
	}
	c.Status, c.Detail = Pass, fmt.Sprintf("%s (mode %04o), generation %d, bound to %s %s", path, info.Mode().Perm(), cf.Generation, e.Origin(), e.InstallationRef)
	return c
}

// credentialFileName is a pairing's credential file name.
var credentialFileName = regexp.MustCompile(`^hosted-[a-z0-9-]{1,32}\.g[0-9]+\.[0-9a-f]{8}\.json$`)

// hostedSelection reports what pairing and unpairing leave behind, and a
// running selection that differs from varlatchd.conf.
func hostedSelection(in Inputs, sel backup.Selection, entries []backup.HostedDestination) Check {
	c := Check{ID: "hosted.selection", Title: "Hosted backup: pairing state and selection", Class: Advisory}
	var problems []string
	confDir := filepath.Dir(in.Config.BackupDestinationsFile)
	if in.ConfigPath != "" {
		confDir = clouddir.Dir(filepath.Dir(in.ConfigPath))
	}
	if _, err := in.Stat(filepath.Join(confDir, backup.PairingFile)); err == nil {
		problems = append(problems, "a pairing was interrupted ("+filepath.Join(confDir, backup.PairingFile)+"): run sudo varlatch admin backup pair again with the same code")
	}
	if _, err := in.Stat(filepath.Join(confDir, backup.DetachFile)); err == nil {
		problems = append(problems, "an unpair was interrupted ("+filepath.Join(confDir, backup.DetachFile)+"): run sudo varlatch admin backup unpair again")
	}
	if sel.Detached != "" {
		problems = append(problems, "the destination "+sel.Detached+" is being unpaired: nothing is delivered to it")
	}
	named := map[string]bool{}
	for _, e := range entries {
		named[filepath.Clean(e.CredentialPath(in.Config.BackupDestinationsFile))] = true
		if e.ArchiveStore == nil {
			problems = append(problems, "no archive store is pinned for "+e.Name+": an Archive Read Key cannot be used with it (pair again with --archive-store); a Download Token can")
		}
	}
	dir := clouddir.Dir(filepath.Dir(in.Config.BackupDestinationsFile))
	if list, err := os.ReadDir(dir); err == nil {
		for _, f := range list {
			if credentialFileName.MatchString(f.Name()) && !named[filepath.Join(dir, f.Name())] {
				problems = append(problems, "a credential file no entry names: "+filepath.Join(dir, f.Name())+" (left by an interrupted pairing or unpair; run pair or unpair again, or remove it once no pairing is under way)")
			}
		}
	}
	if l := in.Live; l != nil && l.BackupSelectionKnown && (l.BackupDestinationsFile != in.Config.BackupDestinationsFile || l.BackupDestination != in.Config.BackupDestination) {
		problems = append(problems, fmt.Sprintf("the running varlatchd selects %q in %q, and varlatchd.conf names %q in %q: sudo systemctl restart varlatchd (or pair again) to apply it",
			l.BackupDestination, l.BackupDestinationsFile, in.Config.BackupDestination, in.Config.BackupDestinationsFile))
	}
	if len(problems) > 0 {
		c.Status, c.Detail = Fail, strings.Join(problems, "; ")
		c.Remedy = "See docs/operations/hosted-backup.md, Pairing and doctor"
		return c
	}
	layout := "hosted only"
	if sel.S3 != nil && len(entries) > 0 {
		layout = "a bucket and the hosted destination " + entries[0].Name
	}
	c.Status, c.Detail = Pass, "layout: "+layout+"; no interrupted pairing or unpair"
	return c
}

// hostedService asks GET /v1/meta.
func hostedService(ctx context.Context, in Inputs, e backup.HostedDestination) Check {
	c := Check{ID: "hosted.service", Title: "Hosted backup " + e.Name + ": the service answers", Class: Advisory}
	meta := in.HostedMeta
	if meta == nil {
		meta = hostedMeta
	}
	ctx, cancel := context.WithTimeout(ctx, hostedMetaWait)
	defer cancel()
	err := meta(ctx, e.Endpoint)
	var f *hosted.Failure
	switch {
	case err == nil:
		c.Status, c.Detail = Pass, e.Origin()+" answers protocol 1"
	case errors.As(err, &f) && f.Kind == hosted.KindUnsupported:
		c.Status, c.Detail, c.Remedy = Fail, e.Origin()+" speaks a protocol this release does not", "Upgrade varlatchd"
	default:
		c.Status, c.Detail = Fail, e.Origin()+": "+oneLine(err.Error())+"; deliveries wait and are retried"
	}
	return c
}

// summaryOf is the running varlatchd's summary of e.
func summaryOf(in Inputs, e backup.HostedDestination) (hosted.Summary, bool) {
	if in.Live == nil {
		return hosted.Summary{}, false
	}
	for _, s := range in.Live.Hosted {
		if s.Name == e.Name && s.InstallationRef == e.InstallationRef {
			return s, true
		}
	}
	return hosted.Summary{}, false
}

// hostedDeliveries judges the last answers.
func hostedDeliveries(in Inputs, e backup.HostedDestination, named bool) Check {
	c := Check{ID: "hosted.deliveries", Title: "Hosted backup " + e.Name + ": deliveries", Class: classOf(named)}
	s, ok := summaryOf(in, e)
	if !ok {
		if in.Live == nil {
			c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
			return c
		}
		c.Status, c.Detail = Unknown, "the running varlatchd does not select this destination"
		if in.Live.HostedError != "" {
			c.Detail += ": " + oneLine(in.Live.HostedError)
		}
		return c
	}
	now := in.Now()
	detail := s.Describe()
	switch {
	case s.PairAgain != "":
		c.Status, c.Detail = Fail, "the service refused the Delivery Credential ("+s.PairAgain+"); "+detail
		c.Remedy = "Pair again: sudo varlatch admin backup pair --name " + e.Name + " (a new Pairing Code from the portal)"
		return c
	case s.NotEntitled != "":
		cut := ""
		if s.NotEntitled != "-" {
			cut = " (cutoff " + s.NotEntitled + ")"
		}
		c.Status, c.Detail, c.Remedy = Fail, "the service answered NOT_ENTITLED"+cut+": nothing is delivered; "+detail, "See the account's plan in the portal ("+hosted.PortalURL(e.Origin(), e.InstallationRef)+")"
		return c
	}
	if t, ok := hosted.ParseTimestamp(s.LastConfirmedAt); ok {
		if age := now.Sub(t); age > hosted.DeliveryMaxAge {
			c.Status, c.Detail = Fail, fmt.Sprintf("no delivery confirmed for %s, over 26 hours; %s", age.Round(time.Minute), detail)
			c.Remedy = "See sudo varlatch admin backup status (each archive's hosted state and last error)"
			return c
		}
		c.Status, c.Detail = Pass, detail
		return c
	}
	if t, ok := hosted.ParseTimestamp(s.OldestCreatedAt); ok && now.Sub(t) > hosted.DeliveryMaxAge {
		c.Status, c.Detail = Fail, "no delivery was ever confirmed, and the oldest archive to deliver is over 26 hours old; "+detail
		c.Remedy = "See sudo varlatch admin backup status (each archive's hosted state and last error)"
		return c
	}
	c.Status, c.Detail = Pass, detail
	return c
}

// hostedPending reports the work left, and what a rollback would do to it.
func hostedPending(in Inputs, entries []backup.HostedDestination) Check {
	c := Check{ID: "hosted.pending", Title: "Hosted backup: deliveries under way and archives held", Class: Advisory}
	if in.Live == nil {
		c.Status, c.Detail, c.Remedy = Unknown, notRunning, startIt
		return c
	}
	var problems, facts []string
	for _, e := range entries {
		s, ok := summaryOf(in, e)
		if !ok {
			continue
		}
		facts = append(facts, fmt.Sprintf("%s: %d under way (%d queued, %d pending), %d unreconciled, %d archives held (%s)", e.Name, s.Underway(),
			s.States[hosted.StateQueued], s.States[hosted.StatePending], s.Unreconciled, s.Held, size(uint64(max(s.HeldBytes, 0)))))
		for _, w := range s.Warnings(in.Now()) {
			if !strings.Contains(w, "pair again") && !strings.Contains(w, "no active plan") {
				problems = append(problems, w)
			}
		}
		if n := s.Underway(); n > 0 {
			problems = append(problems, fmt.Sprintf("%d archives await hosted delivery to %s; an older release does not know them and may remove them from this host (varlatch upgrade --rollback)", n, e.Name))
		}
	}
	detail := strings.Join(facts, "; ")
	if len(problems) > 0 {
		c.Status, c.Detail = Fail, strings.Join(problems, "; ")+"; "+detail
		c.Remedy = "See sudo varlatch admin backup status; varlatchd follows every delivery up on its own"
		return c
	}
	if detail == "" {
		detail = "nothing under way"
	}
	c.Status, c.Detail = Pass, detail
	return c
}

// hostedRead states that the Delivery Credential cannot read, with no
// network call, in place of the bucket key's read check.
func hostedRead() Check {
	return Check{ID: "hosted.read", Title: "Hosted backup: the Delivery Credential may only deliver", Class: Advisory, Status: Pass,
		Detail: "the Delivery Credential cannot read archives, by design (ADR-0040 Decision 6); check a hosted copy from this host with a Download Token or the Archive Read Key: " +
			"sudo varlatch admin backup verify-remote --archive <id> --download-token-file <file>"}
}
