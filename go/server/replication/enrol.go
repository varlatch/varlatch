// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/outbound"
)

const (
	ReasonCredentialMissing  = "credential_missing"
	ReasonCredentialInvalid  = "credential_invalid"
	ReasonCredentialMismatch = "credential_mismatch"
	ReasonCredentialMode     = "credential_mode"
	ReasonCredentialRevoked  = "credential_revoked"
	inMemoryAdvisory         = "using in-memory Replication Credential after backup re-pair; run sudo varlatch admin replication enable to persist it"
)

var (
	ErrNoHostedDestination  = errors.New("no paired hosted backup destination found: run sudo varlatch admin backup pair first")
	ErrAmbiguousDestination = errors.New("multiple hosted backup destinations exist: pass --destination <name>")
)

func SelectHostedDestination(destinationsFile, wantedName string) (h backup.HostedDestination, err error) {
	if destinationsFile == "" {
		return h, ErrNoHostedDestination
	}
	f, err := backup.ReadDestinations(destinationsFile)
	if err != nil {
		return h, fmt.Errorf("replication: cannot read destinations file: %w", err)
	}
	if wantedName != "" {
		if f.Has(wantedName) && f.IsHosted(wantedName) {
			return f.Hosted(wantedName)
		}
		return h, fmt.Errorf("replication: hosted destination %q not found", wantedName)
	}
	var names []string
	for _, n := range f.Names() {
		if f.IsHosted(n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	switch len(names) {
	case 0:
		return h, ErrNoHostedDestination
	case 1:
		return f.Hosted(names[0])
	}
	return h, fmt.Errorf("%w (%s)", ErrAmbiguousDestination, strings.Join(names, ", "))
}

func loadPairedDelivery(destinationsFile, wantedName string) (dest backup.HostedDestination, dc hosted.CredentialFile, err error) {
	if dest, err = SelectHostedDestination(destinationsFile, wantedName); err == nil {
		if dc, err = hosted.ReadCredentialFile(dest.CredentialPath(destinationsFile)); err != nil {
			err = fmt.Errorf("replication: cannot read Delivery Credential: %w", err)
		} else {
			err = dc.BoundTo(dest)
		}
	}
	return
}

type EnrolOptions struct {
	ConfigDir, DataDir, DestinationsFile, Destination, InstallationID, UserAgent string
	Control                                                                      replica.HTTPDoer
	Now                                                                          func() time.Time
	Mode                                                                         fs.FileMode
	UID, GID                                                                     int
	Persist                                                                      bool
}
type EnrolResult struct {
	Destination, CredentialPath string
	BackupGeneration            int64
	Credential                  ReplicaCredentialFile
}

func enrolWithDelivery(ctx context.Context, dest backup.HostedDestination, dc hosted.CredentialFile, opts EnrolOptions) (res EnrolResult, err error) {
	instID, ctrl, nowFn := cmp.Or(opts.InstallationID, dest.InstallationID), opts.Control, opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if ctrl == nil {
		ctrl = outbound.ReplicaControlClient(outbound.ReplicaOptions{Timeout: 30 * time.Second})
	}
	if instID == "" {
		return res, errors.New("replication: installationId is missing")
	}
	client, err := replica.NewClient(replica.Client{Endpoint: dest.Origin(), Control: ctrl, UserAgent: opts.UserAgent, Now: nowFn})
	if err != nil {
		return res, err
	}
	resp, err := client.Enrol(ctx, dc.DeliveryCredential, instID)
	if err != nil {
		if we := (*replica.WireError)(nil); errors.As(err, &we) {
			return res, we
		}
		return res, errors.New("replication: enrolment request failed")
	}
	if resp.InstallationRef != dest.InstallationRef || resp.Generation != dc.Generation {
		return res, errors.New("replication: cloud enrolment binding does not match paired destination")
	}
	cf := ReplicaCredentialFile{resp.ReplicationCredential, dest.Origin(), resp.InstallationRef, resp.Generation, nowFn().UTC().Format(time.RFC3339)}
	res = EnrolResult{Destination: dest.Name, BackupGeneration: resp.Generation, Credential: cf}
	if opts.Persist {
		res.CredentialPath, err = InstallCredentialFile(opts.ConfigDir, opts.DataDir, cf, opts.Mode, opts.UID, opts.GID)
	}
	return res, err
}

func Enrol(ctx context.Context, opts EnrolOptions) (EnrolResult, error) {
	dest, dc, err := loadPairedDelivery(opts.DestinationsFile, opts.Destination)
	if err != nil {
		return EnrolResult{}, err
	}
	return enrolWithDelivery(ctx, dest, dc, opts)
}

type credState struct {
	loaded, inMemory, revoked        bool
	active                           ReplicaCredentialFile
	lastAttemptedGen                 int64
	pauseReason, pauseText, advisory string
}

func (s *Service) syncCredSnapLocked() {
	s.snapMu.Lock()
	s.snapCred, s.snapCredOK = s.cred.active, s.cred.loaded && !s.cred.revoked
	s.snapMu.Unlock()
}

func (s *Service) pauseCredLocked(reason, text string) {
	s.cred.loaded, s.cred.pauseReason, s.cred.pauseText = false, reason, text
	s.syncCredSnapLocked()
	if s.opts.Logger != nil {
		s.opts.Logger.Warn("replication credential paused shipping", slog.String("reason", reason))
	}
}

func (s *Service) setActiveCredLocked(c ReplicaCredentialFile, inMem bool, advisory string) {
	if (inMem || (s.cred.loaded && c.BackupGeneration > s.cred.active.BackupGeneration)) && s.st.ConfirmedPred != nil {
		s.st.ConfirmedPred = nil
		_ = s.store.SaveState(s.st)
	}
	s.cred = credState{loaded: true, inMemory: inMem, active: c, lastAttemptedGen: s.cred.lastAttemptedGen, advisory: advisory}
	s.syncCredSnapLocked()
}

func (s *Service) inspectCredentialLocked() {
	if s.opts.ConfigDir == "" || (s.opts.Shipper != nil && s.opts.ControlClient == nil && s.opts.DestinationsFile == "") {
		return
	}
	c, modeProb, err := ReadCredentialFile(filepath.Join(s.opts.ConfigDir, CredentialFileName), s.opts.DataDir, s.serviceGID)
	switch {
	case err != nil && !s.cred.inMemory:
		r := ReasonCredentialInvalid
		if errors.Is(err, ErrCredentialMissing) {
			r = ReasonCredentialMissing
		} else if errors.Is(err, ErrCredentialMode) {
			r = ReasonCredentialMode
		}
		s.pauseCredLocked(r, err.Error())
	case err != nil:
	case modeProb != "":
		if s.cred.inMemory && s.opts.DestinationsFile != "" {
			if dest, dc, derr := loadPairedDelivery(s.opts.DestinationsFile, s.destination); derr == nil && s.cred.active.BoundTo(dest.Origin(), dest.InstallationRef, dc.Generation) == nil {
				s.cred.advisory = inMemoryAdvisory + "; on-disk file mode problem: " + modeProb
				return
			}
		}
		s.cred.inMemory, s.cred.advisory = false, ""
		s.pauseCredLocked(ReasonCredentialMode, modeProb)
	case s.opts.DestinationsFile != "":
		dest, dc, derr := loadPairedDelivery(s.opts.DestinationsFile, s.destination)
		if derr == nil {
			derr = c.BoundTo(dest.Origin(), dest.InstallationRef, dc.Generation)
		}
		if derr == nil {
			s.setActiveCredLocked(c, false, "")
		} else if !(s.cred.inMemory && dest.Origin() != "" && s.cred.active.BoundTo(dest.Origin(), dest.InstallationRef, dc.Generation) == nil) {
			s.pauseCredLocked(ReasonCredentialMismatch, derr.Error())
		}
	default:
		s.setActiveCredLocked(c, false, "")
	}
}

func (s *Service) ActiveCredential() (ReplicaCredentialFile, bool) {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	return s.snapCred, s.snapCredOK
}

func (s *Service) HandleCredentialRevoked(ctx context.Context) (ReplicaCredentialFile, bool, error) {
	s.opMu.Lock()
	defer func() { s.refreshSnapshotLocked(); s.opMu.Unlock() }()
	return s.handleCredentialRevokedLocked(ctx)
}

func (s *Service) handleCredentialRevokedLocked(ctx context.Context) (ReplicaCredentialFile, bool, error) {
	latch := func(msg string, err error) (ReplicaCredentialFile, bool, error) {
		s.cred.revoked = true
		s.pauseCredLocked(ReasonCredentialRevoked, msg)
		return ReplicaCredentialFile{}, false, err
	}
	dest, dc, err := loadPairedDelivery(s.opts.DestinationsFile, s.destination)
	if err != nil {
		return latch("Replication Credential revoked; re-pair or run sudo varlatch admin replication enable", err)
	}
	curGen := s.cred.active.BackupGeneration
	if !s.cred.loaded {
		if onDisk, _, rerr := ReadCredentialFile(filepath.Join(s.opts.ConfigDir, CredentialFileName), s.opts.DataDir, s.serviceGID); rerr == nil {
			curGen = onDisk.BackupGeneration
		}
	}
	if curGen < 1 || dc.Generation <= curGen || dc.Generation <= s.cred.lastAttemptedGen {
		return latch("Replication Credential was revoked; run sudo varlatch admin replication enable", nil)
	}
	s.cred.lastAttemptedGen = dc.Generation
	var ctrl replica.HTTPDoer
	if s.opts.ControlClient != nil {
		ctrl, err = s.opts.ControlClient(dest.Origin())
	}
	var res EnrolResult
	if err == nil {
		res, err = enrolWithDelivery(ctx, dest, dc, EnrolOptions{InstallationID: s.opts.InstallationID, Control: ctrl, UserAgent: s.opts.UserAgent, Now: s.now})
	}
	if err != nil {
		return latch("in-memory re-enrolment failed after backup re-pair; run sudo varlatch admin replication enable", err)
	}
	s.setActiveCredLocked(res.Credential, true, inMemoryAdvisory)
	return res.Credential, true, nil
}
