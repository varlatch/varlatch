// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Setup's hosted backups (ADR-0040, "Setup"): --backups hosted (the
// hosted-only layout) or bucket,hosted (the hosted destination additional to
// the bucket). Once varlatchd runs, setup pairs as `pair` does (`varlatchd
// admin backup pair`, which writes the entry, the Delivery Credential file
// and, hosted-only, varlatchd.conf's selection, then activates it in the
// running daemon). With the code of the portal's Add a server, it runs
// `varlatchd admin cloud connect` instead. The code is asked without echo on a terminal, or
// read from --pairing-code-file, never an argument, and never kept: the
// journal keeps the file's path only. The first backup counts as delivered on
// a confirmed delivery; one still pending or queued when setup's wait ends is
// reported, not a failure: the daemon finishes it.

// hostAdminIO is a host whose `varlatchd admin` takes standard input and
// gives its answer even when it fails (SystemHost; tests' hosts).
type hostAdminIO interface {
	AdminIO(ctx context.Context, stdin []byte, args ...string) (out []byte, err error)
}

// maxPairingCodeFile bounds --pairing-code-file's read.
const maxPairingCodeFile = 4 << 10

// validHosted checks the hosted answers.
func (a *Answers) validHosted() error {
	bad := func(flag, why string) error { return &UsageError{"setup: --" + flag + " " + why} }
	if !a.HasHosted() {
		if a.HostedEndpoint != "" || a.ArchiveStore != "" || a.PairingCodeFile != "" {
			return errors.New("setup: --hosted-endpoint, --archive-store and --pairing-code-file go with --backups hosted or bucket,hosted")
		}
		return nil
	}
	if a.HostedEndpoint != "" {
		if _, err := backup.HTTPSOrigin(a.HostedEndpoint); err != nil {
			return bad("hosted-endpoint", "is "+err.Error())
		}
	}
	if a.ArchiveStore != "" {
		parts := strings.Split(a.ArchiveStore, ",")
		if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
			return bad("archive-store", "is <https origin>,<region>,<bucket>")
		}
		if _, err := backup.HTTPSOrigin(parts[0]); err != nil {
			return bad("archive-store", "'s origin is "+err.Error())
		}
	}
	if a.PairingCodeFile != "" && !strings.HasPrefix(a.PairingCodeFile, "/") {
		return bad("pairing-code-file", "must be an absolute path")
	}
	return nil
}

// pairIntent refuses, before anything is changed, a run without a
// terminal that would need the Pairing Code and has no file for it.
func (r *run) pairIntent() error {
	// The journal's answers, else the ones given (merged by the answers
	// step, which comes after this check).
	a := r.j.Answers
	if a.Backups == "" {
		a.Backups = backupsValue(r.o.Given.Backups)
	}
	if a.PairingCodeFile == "" {
		a.PairingCodeFile = r.o.Given.PairingCodeFile
	}
	if r.o.Ask == nil && a.HasHosted() && r.j.Done["pair"] == "" && a.PairingCodeFile == "" {
		return fmt.Errorf("%w: without a terminal the hosted backup service's Pairing Code is read from a file you name: give --pairing-code-file <file>", ErrNotAnswered)
	}
	return nil
}

// pairingCode is the Pairing Code: the file's, else asked without echo.
func (r *run) pairingCode() ([]byte, error) {
	if path := r.j.Answers.PairingCodeFile; path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("setup: cannot read the Pairing Code file: %w", err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxPairingCodeFile+1))
		if err != nil || len(raw) > maxPairingCodeFile {
			clear(raw)
			return nil, errors.New("setup: the Pairing Code file cannot be read, or is larger than a Pairing Code")
		}
		return raw, nil
	}
	if r.o.Ask == nil {
		return nil, fmt.Errorf("%w: give --pairing-code-file <file>", ErrNotAnswered)
	}
	return r.o.Ask.Secret("The code from the portal: the one from Add a server, or a Pairing Code (not shown)")
}

// exitBackupsOnly is varlatchd admin cloud connect's status when backups are
// connected and something else is not.
const exitBackupsOnly = 3

// pair: the hosted destination paired, once varlatchd runs.
func (r *run) pair(ctx context.Context) error {
	a := r.j.Answers
	if !a.HasHosted() || r.j.Done["pair"] != "" {
		return nil
	}
	h, ok := r.h.(hostAdminIO)
	if !ok {
		return errors.New("setup: this host cannot run varlatchd admin backup pair")
	}
	code, err := r.pairingCode()
	if err != nil {
		return err
	}
	defer clear(code)
	trimmed := bytes.TrimSpace(code)
	endpoint := a.HostedEndpoint
	if endpoint == "" {
		endpoint = backup.DefaultHostedEndpoint
	}
	// validHosted has checked it: here it gets its one spelling.
	if origin, err := backup.HTTPSOrigin(endpoint); err == nil {
		endpoint = origin
	}
	args := []string{"backup", "pair", "--endpoint", endpoint}
	if bytes.HasPrefix(trimmed, []byte("vlcc_")) {
		// Add a server's code: replication and offline monitoring too. The
		// first backup is setup's next step. Setup knows the default
		// service's watcher only.
		if endpoint != backup.DefaultHostedEndpoint {
			return errors.New("setup: with --hosted-endpoint, setup takes a Pairing Code (vlbp_...), not a code from Add a server; that one goes to sudo varlatch admin cloud connect --endpoint <origin> --watcher-endpoint <origin> after setup; nothing was sent")
		}
		args = []string{"cloud", "connect", "--no-backup", "--endpoint", endpoint}
	}
	if a.ArchiveStore != "" {
		args = append(args, "--archive-store", a.ArchiveStore)
	}
	if err := r.o.Say("Pairing with the hosted backup service at " + endpoint + "."); err != nil {
		return err
	}
	stdin := append(append([]byte{}, trimmed...), '\n')
	defer clear(stdin)
	out, err := h.AdminIO(ctx, stdin, args...)
	var exit interface{ ExitCode() int }
	if args[0] == "cloud" && errors.As(err, &exit) && exit.ExitCode() == exitBackupsOnly {
		// The rest is not worth stopping setup before the first backup.
		return r.o.Say(strings.TrimPrefix(err.Error(), "setup: ") + "\nSetup goes on. To connect the rest: sudo varlatch admin cloud connect with the same code within its hour, or later from the server's page in the portal.")
	}
	if err != nil {
		return fmt.Errorf("%w; run setup again: a pairing that was interrupted resumes with the same code", err)
	}
	return r.o.Say(strings.TrimSpace(string(out)))
}

// withoutSelection is varlatchd.conf without the settings pair and cloud
// connect write.
func withoutSelection(raw []byte) []byte {
	var out [][]byte
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		name, _, ok := bytes.Cut(line, []byte("="))
		n := string(bytes.TrimSpace(name))
		if ok && (n == "backup_destinations_file" || n == "backup_destination" || n == "watcher" || n == "watcher_endpoint" || n == "watcher_credential_file") {
			continue
		}
		out = append(out, line)
	}
	return bytes.Join(out, nil)
}

// hostedRun is the first backup's hosted delivery in its run's answer.
type hostedRun struct {
	Destination string `json:"destination"`
	Named       bool   `json:"named"`
	State       string `json:"state"`
	Error       string `json:"error"`
	Recorded    bool   `json:"recorded"`
	// PairAgain: the destination needs pairing again (its Delivery
	// Credential was refused), so varlatchd does not follow it up.
	PairAgain bool `json:"pairAgain"`
}

// pairAgain is the first hosted destination of a run that needs pairing
// again: its delivery stays queued, and varlatchd's follow-up does not carry
// it on until it is paired again, so setup never counts it as under way.
func pairAgain(results []hostedRun) (hostedRun, bool) {
	for _, h := range results {
		if h.PairAgain {
			return h, true
		}
	}
	return hostedRun{}, false
}

// followedUp is whether a run that exited with an error left only what
// varlatchd's follow-up finishes: its named destination is hosted, and that
// delivery's progress record is written and delivered or still under way, on
// a destination that does not need pairing again. Any other error (a status
// record that could not be written, a refused or abandoned delivery, a
// bucket's failure) is setup's: the step is not done, and a rerun runs it
// again.
func followedUp(results []hostedRun) bool {
	named := false
	for _, h := range results {
		if !h.Named {
			continue
		}
		named = true
		switch h.State {
		case "delivered", "queued", "accepted", "uploaded", "pending":
		default:
			return false
		}
		if !h.Recorded || h.PairAgain {
			return false
		}
	}
	return named
}

// hostedOutcome says what the first backup's hosted deliveries are: a
// confirmed delivery counts as delivered; one pending or queued is
// reported, not a failure (the daemon finishes it).
func hostedOutcome(results []hostedRun) string {
	var parts []string
	for _, h := range results {
		switch h.State {
		case "delivered":
			parts = append(parts, ", and delivered to the hosted backup service ("+h.Destination+")")
		default:
			why := ""
			if h.Error != "" {
				why = ": " + h.Error
			}
			parts = append(parts, "; its hosted delivery ("+h.Destination+") is "+h.State+why+", and varlatchd follows it up (varlatch admin backup status shows it)")
		}
	}
	return strings.Join(parts, "")
}
