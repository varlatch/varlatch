// SPDX-License-Identifier: AGPL-3.0-or-later

// Package backups takes the installation's backups inside varlatchd
// (ADR-0059 Decision 7, step 4.14): on a schedule, and on demand through
// the control socket (`varlatchd admin backup run`).
//
// One run:
//
//  1. checks that no maintenance gate is open, that the Backup Encryption
//     Key is configured and is not the Root KEK, and that the data
//     directory has room for the run's temporary files (RequiredSpace);
//  2. snapshots the database on the writer's connection, paced, followed by
//     a TRUNCATE checkpoint (lib/storage Snapshot);
//  3. reads the archive's metadata from the snapshot itself, so it
//     describes exactly what was copied: the installation, its Root KEK
//     version and canary, and the schema version. It refuses a snapshot
//     taken during an incomplete Root KEK rotation, and one whose canary
//     the loaded Root KEK does not open;
//  4. hashes the components for the manifest, then compresses and seals the
//     snapshot and the non-key configuration into a format-3 archive,
//     staged in the run's work directory;
//  5. opens it again (integrity, compatibility with this release, the Root
//     KEK match). Steps 4 and 5 each go at SealRate (pace), and derive the
//     archive key (scrypt) once between them (a KeyCache, zeroed when the
//     run ends). Only a check that passed, in a run not stopped, publishes:
//     the archive is renamed to backups/<archive id>.vltbak, then its
//     verification is recorded in backups/<archive id>.json, the
//     TypeScript server's status record. A run stopped or killed before
//     that leaves no archive under its final name, so retention and the
//     status list never count an unchecked one;
//  6. uploads it to the configured destination, when there is one, and
//     records the delivery;
//  7. keeps the newest backup_keep archives in the data directory and
//     removes older ones; their status records stay, as the TypeScript
//     host backup keeps them, since a delivered archive still exists in
//     the bucket and its Root KEK version must be kept.
//
// The run's temporary files are in backups/.work-<archive id>, removed
// when it ends; one left by a run that was killed is removed by the next.
package backups

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	hostedpkg "github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/preread"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/config"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/maintenance"
)

// Dir is the backups' directory in the data directory.
const Dir = "backups"

// DefaultSealRate is the backup's pace after the snapshot: 16 MiB/s, for
// the manifest's hashing, the sealing and the archive's check alike, so a
// backup never takes the disk, or a CPU, from the requests. At 32 MiB/s the
// three, beside 1.7 times W1's writes, kept varlatchd at 0.91 to 0.95 of its
// one CPU and throttled (G9's measurements on the experiments server,
// 2026-11-19).
const DefaultSealRate = 16 << 20

// APIMajor is the /v1 API's major version, recorded in an archive.
const APIMajor = 1

// Options configure a Service.
type Options struct {
	Config *config.Config
	// ConfigDir is varlatchd.conf's directory, where an unpair's detach
	// record is ("": the destinations file's).
	ConfigDir string
	Store     *storage.DB
	RootKEK   []byte
	RootKeys  *envelope.KeyRing
	Admission *maintenance.Admission
	Log       *slog.Logger
	// Now is the clock (time.Now).
	Now func() time.Time
	// SealRate is the backup's pace after the snapshot, in bytes per
	// second, before compression: the manifest's hashing, the sealing and
	// the archive's check each go at it (pace). 0 is DefaultSealRate, below 0 unpaced (an
	// offline run, tests).
	SealRate int64
	// Snapshot paces the snapshot (zero: lib/storage's defaults).
	Snapshot storage.SnapshotOptions
	// HTTPClient uploads (nil: lib/backup's default).
	HTTPClient *http.Client
	// FreeSpace reports the bytes available under a directory (nil: the
	// file system's; tests).
	FreeSpace func(dir string) (int64, error)
	// StartDelay is how long the schedule waits after varlatchd starts
	// before its first look (DefaultStartDelay).
	StartDelay time.Duration
	// After arms the schedule's timer (nil: a time.Timer; tests).
	After func(time.Duration) <-chan time.Time
	// Hosted adjusts the hosted delivery (tests).
	Hosted HostedOptions
	// TotalSpace reports the size of the file system under a directory
	// (nil: the file system's; tests).
	TotalSpace func(dir string) (int64, error)
	// EvictSpool evicts the replication spool under disk pressure before any
	// held backup archive is evicted (ADR-0040; nil: no replication spool).
	EvictSpool func() (int64, error)
}

// The schedule's waits.
const (
	// DefaultStartDelay lets varlatchd settle before a backup that is due.
	DefaultStartDelay = time.Minute
	// RetryAfter is the wait after a run that made no archive.
	RetryAfter = time.Hour
	// MaintenanceRetry is the wait while a maintenance gate is open.
	MaintenanceRetry = time.Minute
	// Recheck bounds every wait: the schedule looks at the clock again at
	// least this often, so a clock moved forward is noticed within it.
	Recheck = time.Hour
	// clockSkew is how far in the future the newest archive may be dated
	// before the schedule takes the clock to have moved back.
	clockSkew = time.Minute
)

// Service runs backups, one at a time.
type Service struct {
	o   Options
	dir string
	// running is held for a whole run; a second run is refused.
	running sync.Mutex
	// bucketTests is held (read) by every bucket test for its whole length:
	// a run removes a killed test's directory only while none runs.
	bucketTests sync.RWMutex
	// sel is the running destination selection (selection.go).
	sel selection
	// engine is the hosted delivery's memory (hosted.go).
	engine  *engine
	engOnce sync.Once
	// follow is the follow-up's hold of the run lock (hosted.go).
	follow followHold
	// ops are the operations this process's commands run now
	// (hosted_remote.go).
	ops liveOperations
}

// New makes the service for the data directory in o.Config.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.SealRate == 0 {
		o.SealRate = DefaultSealRate
	}
	if o.FreeSpace == nil {
		o.FreeSpace = freeSpace
	}
	if o.StartDelay == 0 {
		o.StartDelay = DefaultStartDelay
	}
	return &Service{o: o, dir: o.Config.DataDir}
}

func (s *Service) keys() *envelope.KeyRing {
	return envelope.EnsureKeyRing(s.o.RootKeys, s.o.RootKEK)
}

// Status is the backup status (backupStatus): the archives' records,
// newest first, and the warnings.
func (s *Service) Status() (backup.Status, error) {
	life, err := s.lifecycle(context.Background())
	if err != nil {
		return backup.Status{}, err
	}
	// A hosted delivery stands as its progress record has it (hosted.go).
	st, err := backup.ReadStatusAdjusted(s.dir, s.o.Now(), life, s.destinationName(), s.hostedDelivery())
	if err != nil {
		return backup.Status{}, err
	}
	// The status reader's warning names no command: the selected
	// destination's kind says which one checks its copy.
	for i, w := range st.Warnings {
		if w == backup.RemoteCheckPending {
			st.Warnings[i] = backup.NoRemoteCheckYet
			if s.HostedNamed() {
				st.Warnings[i] = backup.HostedNoRemoteCheckYet
			}
		}
	}
	st.Warnings = append(st.Warnings, s.lostWarnings()...)
	return st, nil
}

// destinationName is the selected destination's name, "" when none is.
func (s *Service) destinationName() string {
	if !s.HasDestination() {
		return ""
	}
	_, name := s.Selection()
	return name
}

// lifecycle is the live database's (backup.Lifecycle): its installation
// and schema_version's created_at. Without a store (or before the
// installation exists), the zero one: every record counts.
func (s *Service) lifecycle(ctx context.Context) (backup.Lifecycle, error) {
	if s.o.Store == nil {
		return backup.Lifecycle{}, nil
	}
	return ReadLifecycle(ctx, s.o.Store.Reader())
}

// ReadLifecycle reads the database's lifecycle (backup.Lifecycle): its
// installation (none yet: no installation filter) and when the database
// was made, which a migration's import is.
func ReadLifecycle(ctx context.Context, db query.DBTX) (backup.Lifecycle, error) {
	var life backup.Lifecycle
	var created int64
	if err := db.QueryRowContext(ctx, "SELECT created_at FROM schema_version").Scan(&created); err != nil {
		return life, fmt.Errorf("backup: the database's schema_version: %w", err)
	}
	life.Since = time.UnixMicro(created).UTC()
	switch err := db.QueryRowContext(ctx, "SELECT id FROM installation").Scan(&life.InstallationID); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return life, fmt.Errorf("backup: the database's installation: %w", err)
	}
	return life, nil
}

// StatusJSON is Status as JSON, for getInstallationBackups.
func (s *Service) StatusJSON() ([]byte, error) {
	// With its hosted detail (hosted_status.go): exactly the status when no
	// hosted destination is selected.
	return s.statusAnswerJSON()
}

// Result is what a run did.
type Result struct {
	ArchiveID    string               `json:"archiveId"`
	Path         string               `json:"path"`
	Bytes        int64                `json:"bytes"`
	SHA256       string               `json:"sha256,omitempty"`
	RemoteSHA256 string               `json:"remoteSha256,omitempty"`
	CreatedAt    string               `json:"createdAt"`
	Verification *backup.Verification `json:"verification"`
	Capture      backup.CaptureStats  `json:"capture"`
	// Delivery is the upload, nil when no destination is configured or
	// the upload failed (UploadError then says why).
	Delivery    *backup.Delivery `json:"delivery,omitempty"`
	UploadError string           `json:"uploadError,omitempty"`
	// Hosted are the run's hosted deliveries (the named destination's
	// when it is hosted, and the additional one's); HostedError is why
	// none could start. Only the named destination's outcome is the run's
	// (UploadError).
	Hosted      []HostedResult `json:"hosted,omitempty"`
	HostedError string         `json:"hostedError,omitempty"`
	// Removed are the archives local retention removed.
	Removed []string `json:"removed"`
	// Snapshot is the snapshot's own account (the g9a build reports it).
	Snapshot storage.SnapshotStats `json:"-"`
	// Archived is when the archive was put in place: a verify-remote's
	// confirmation budget starts there. Deadline is that budget's end
	// (RunOptions.Budget), zero without one.
	Archived time.Time `json:"-"`
	Deadline time.Time `json:"-"`
}

// Errors a run refuses with before it writes anything.
var (
	ErrRunning            = errors.New("Another backup is running")
	ErrMaintenance        = errors.New("Installation maintenance is active; no backup was taken")
	ErrMaintenanceRemote  = errors.New("Installation maintenance is active; remote verification was not run")
	ErrNoDeliveredArchive = errors.New("No delivered archive exists for this installation: run `varlatchd admin backup run` with a destination first")
	ErrNoKey              = errors.New("No Backup Encryption Key is configured (backup_key_file); no backup was taken")
	ErrRotation           = errors.New("Root KEK rotation is incomplete")
	ErrRewraps            = errors.New("Key rotation has unverified rewraps outstanding")
	ErrCanary             = errors.New("The loaded Root KEK does not open the snapshot's canary")
)

// SpaceError is a data directory without room for a run.
type SpaceError struct {
	Need, Available int64
	// Held are the archives kept for a hosted delivery, and why.
	Held []string
}

func (e *SpaceError) Error() string {
	msg := fmt.Sprintf("The data directory has %s free and a backup needs %s (the snapshot, the archive and its check); no backup was taken", size(e.Available), size(e.Need))
	if len(e.Held) > 0 {
		msg += "; held for hosted delivery: " + strings.Join(e.Held, "; ")
	}
	return msg
}

// RemoteSpaceError is a data directory without room to download and unpack
// a remote archive for verification. Stage is when it was found: before
// the download ("download"), before the archive's components were
// unpacked ("extract"), during verification ("budget"), or before
// copying the restored database into place ("install").
type RemoteSpaceError struct {
	Need, Available int64
	Stage           string
}

func (e *RemoteSpaceError) Error() string {
	switch e.Stage {
	case "install":
		return fmt.Sprintf("The data directory has %s free and installing the restored database needs %s", size(e.Available), size(e.Need))
	case "extract":
		return fmt.Sprintf("The data directory has %s free and unpacking the downloaded copy needs %s (its components, as its manifest lists them); it was not unpacked and nothing was recorded", size(e.Available), size(e.Need))
	case "budget":
		return fmt.Sprintf("Verifying the remote copy would write more than the %s the data directory had room for (%s so far); it was stopped and nothing was recorded", size(e.Available), size(e.Need))
	}
	return fmt.Sprintf("The data directory has %s free and verifying the remote copy needs %s (the download, its decrypted copy and its unpacked database); no download was started", size(e.Available), size(e.Need))
}

// RemoteRefusedError is a remote check the destination refused the key
// for. Nothing is recorded: a key that cannot read says nothing of the
// copy, and the archive stays unchecked.
type RemoteRefusedError struct {
	Err error
}

func (e *RemoteRefusedError) Error() string {
	return "the key cannot read the bucket: " + e.Err.Error() + "; nothing was recorded and the archive stays unchecked: run the check with a key that can read the bucket"
}

func (e *RemoteRefusedError) Unwrap() error { return e.Err }

// WrongDestinationError refuses a remote check of an archive delivered to
// another destination than the configured one.
type WrongDestinationError struct {
	ArchiveID, Delivered, Configured string
}

func (e *WrongDestinationError) Error() string {
	return fmt.Sprintf("the archive %s was delivered to the destination %q, but the configured destination is %q: its copy cannot be checked there; nothing was recorded", e.ArchiveID, e.Delivered, e.Configured)
}

// OlderArchive is a delivered archive whose remote copy opened, is the
// archive its status record names, and matches the Root KEK, but whose
// database schema is older than this release restores: Release (the
// release its authenticated manifest names) restores it. Schema is that
// database schema.
type OlderArchive struct {
	ArchiveID string `json:"archiveId"`
	Release   string `json:"release"`
	Schema    int64  `json:"databaseSchema"`
}

func (a OlderArchive) String() string {
	return fmt.Sprintf("%s (made by %s, database schema %d)", a.ArchiveID, a.Release, a.Schema)
}

// OlderSchemaError is a remote check that found only copies of an older
// database schema than this release restores (after an upgrade that
// changed the schema, the archives made before it). Each copy was
// downloaded, opened and matched the Root KEK, so none is a failure of the
// copy, and nothing was recorded. Default is that no archive was named:
// the check went through the newest delivered archives, Archives, and
// More is that it stopped at MaxRemoteDownloads with more left.
type OlderSchemaError struct {
	Archives []OlderArchive
	Default  bool
	More     bool
}

func (e *OlderSchemaError) Error() string {
	this := fmt.Sprintf("this release (%s) restores database schema %d", buildinfo.Version, db.SchemaVersion)
	if !e.Default && len(e.Archives) == 1 {
		a := e.Archives[0]
		return fmt.Sprintf("The archive %s's remote copy opens and matches the Root KEK, but it holds database schema %d, made by %s, and %s: this release cannot check it. Check an archive made since the schema upgrade (the next backup makes one); nothing was recorded", a.ArchiveID, a.Schema, a.Release, this)
	}
	list := make([]string, len(e.Archives))
	for i, a := range e.Archives {
		list[i] = a.String()
	}
	more := ""
	if e.More {
		more = fmt.Sprintf(" Only the newest %d were downloaded.", MaxRemoteDownloads)
	}
	return fmt.Sprintf("No delivered archive this release can check yet: %s opened and matched the Root KEK, but hold an older database schema, and %s.%s Run the check after the next backup; nothing was recorded", strings.Join(list, ", "), this, more)
}

func size(n int64) string {
	return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
}

// spaceMargin is the room a run leaves beyond its temporary files.
const spaceMargin = 64 << 20

// AvailableSpace reports bytes the backup or replica service can write on path.
func AvailableSpace(path string) (int64, error) { return freeSpace(path) }

// RequiredSpace is the free space a run needs beside a database of
// dbBytes (the file and its WAL): the snapshot, a temporary file the size
// of the database, then the archive and, while it is checked, its
// unpacked copy, plus a margin. The archive counts as the database's size:
// it is compressed, but what a database holds sealed compresses little.
// (doctor's disk.free counts the snapshot only.)
func RequiredSpace(dbBytes int64) int64 { return 3*dbBytes + spaceMargin }

// RequiredRemoteSpace is the free space a remote verification needs on the
// data volume: the downloaded archive, its decrypted pack alongside it, and
// the unpacked database, plus spaceMargin.
func RequiredRemoteSpace(downloadBytes, unpackedBytes int64) int64 {
	return 2*downloadBytes + unpackedBytes + spaceMargin
}

// Run takes one scheduled backup now (a routine run).
func (s *Service) Run(ctx context.Context) (Result, error) { return s.RunWith(ctx, RunOptions{}) }

// RunLocal takes and verifies a local backup without delivering it
// anywhere.
func (s *Service) RunLocal(ctx context.Context) (Result, error) {
	return s.RunWith(ctx, RunOptions{Operator: true, LocalOnly: true})
}

// RunWith takes one backup now, an operator's when o says so.
func (s *Service) RunWith(ctx context.Context, o RunOptions) (Result, error) {
	// A follow-up step holding the lock is cancelled for the run; an upload
	// of the follow-up's (which runs without the lock) is not, for a
	// scheduled run, which queues its own delivery behind it. An operator's
	// run keeps its priority: that upload stops (it is retried later) and the
	// run delivers its own archive within its reserve.
	if err := s.lockRun(ctx, false); err != nil {
		return Result{}, err
	}
	defer s.running.Unlock()
	if o.Operator {
		yctx, cancel := context.WithTimeout(ctx, followYield)
		// One still running then is not waited for further: the run
		// queues its own delivery behind it (deliverRun).
		_ = s.stopUpload(yctx, "")
		cancel()
	}
	// Admitted for the whole run, as a request is: a gate that opens
	// meanwhile sees it in Busy until it ends.
	if s.o.Admission != nil {
		leave, ok := s.o.Admission.Enter()
		if !ok {
			return Result{}, ErrMaintenance
		}
		defer leave()
	}
	bek, err := s.bek()
	if err != nil {
		return Result{}, err
	}
	defer bek.Clear()

	backups := filepath.Join(s.dir, Dir)
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return Result{}, err
	}
	s.clean(backups)
	// Retention first, then the eviction of held archives under disk
	// pressure, then the space check: what retention would free never counts
	// against the run. Held after a restore, nothing is removed.
	var held []string
	removedFirst := []string{}
	if s.o.Admission == nil || !s.o.Admission.Held() {
		removedFirst = s.retain(backups)
		held = s.reclaim(backups, s.need())
	}
	if err := s.checkSpace(backups); err != nil {
		var space *SpaceError
		if errors.As(err, &space) {
			space.Held = held
		}
		return Result{}, err
	}

	id := ids.UUID()
	work := filepath.Join(backups, ".work-"+id)
	if err := os.Mkdir(work, 0o700); err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(work)

	// The snapshot, then its metadata, read from the copy itself.
	snapshot := filepath.Join(work, backup.ComponentDatabase)
	st, err := s.o.Store.Snapshot(ctx, snapshot, s.o.Snapshot)
	if err != nil {
		return Result{}, fmt.Errorf("the snapshot failed: %w", err)
	}
	createdAt := iso(s.o.Now())
	meta, err := readMetadata(ctx, snapshot)
	if err != nil {
		return Result{}, err
	}
	keyForVer, ok := s.keys().Key(int64(meta.keyVersion))
	if !ok || !envelope.VerifyCanary(keyForVer, meta.canary, meta.installationID) {
		return Result{}, ErrCanary
	}
	configuration := filepath.Join(work, backup.ComponentConfiguration)
	if err := writeConfiguration(configuration, s.runningConfig()); err != nil {
		return Result{}, err
	}
	manifest, err := s.manifest(ctx, id, createdAt, meta, snapshot, configuration)
	if err != nil {
		return Result{}, err
	}

	// Paced sealing. The archive key is derived once for the run: the
	// sealing derives it, the check below reuses it (keys), and it is
	// zeroed when the run ends.
	keys := &backup.KeyCache{}
	defer keys.Clear()
	// Staged in the work directory until the check passes: the final name
	// is only ever a checked archive.
	staged := filepath.Join(work, id+".vltbak")
	archive := filepath.Join(backups, id+".vltbak")
	sealStart := time.Now()
	if err := backup.Seal(staged, manifest, []string{snapshot, configuration}, bek, backup.SealOptions{Pace: s.pace(ctx, sealStart), Keys: keys}); err != nil {
		var linked *backup.LinkedError
		if !errors.As(err, &linked) {
			return Result{}, fmt.Errorf("sealing the archive failed: %w", err)
		}
		s.o.Log.Warn("backup: the archive was written but its directory could not be synced", "archiveId", id, "error", err)
	}
	snapInfo, err := os.Stat(snapshot)
	if err != nil {
		return Result{}, err
	}
	stats := backup.CaptureStats{
		Mode:           "online",
		SnapshotHeldMs: st.Duration.Milliseconds(),
		DumpMs:         time.Since(sealStart).Milliseconds(),
		DumpBytes:      snapInfo.Size(),
	}
	// The snapshot is not needed any more: free its room before the check.
	_ = os.Remove(snapshot)

	verification, err := s.verify(ctx, id, staged, bek, work, keys, false)
	if testHooks.verified != nil {
		testHooks.verified()
	}
	// The publication boundary: a stop during the paced check, or after its
	// last pacing step, leaves no archive (the work directory, which holds
	// the staged one, is removed when the run returns).
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return Result{}, fmt.Errorf("the archive's check was stopped: %w", err)
	}
	info, err := os.Stat(staged)
	if err != nil {
		return Result{}, err
	}
	archiveSHA, err := sha256File(staged)
	if err != nil {
		return Result{}, err
	}
	res := Result{ArchiveID: id, Path: archive, Bytes: info.Size(), SHA256: archiveSHA, CreatedAt: createdAt, Verification: &verification, Capture: stats, Removed: []string{}, Snapshot: st}
	if !verification.Integrity || !verification.Compatibility || !verification.KeyMatch {
		// Not published: the staged archive goes with the work directory.
		res.Path = ""
		return res, fmt.Errorf("the archive %s failed its check (integrity %t, compatibility %t, Root KEK match %t)", id, verification.Integrity, verification.Compatibility, verification.KeyMatch)
	}
	if err := os.Rename(staged, archive); err != nil {
		return Result{}, fmt.Errorf("the archive %s was checked, but could not be moved into place: %w", id, err)
	}
	res.Archived = time.Now()
	// A budgeted run's hosted work ends with its budget, counted from
	// here (RunOptions.Budget): the S3 upload's time counts too.
	hctx := ctx
	if o.Budget > 0 {
		res.Deadline = res.Archived.Add(o.Budget)
		var cancel context.CancelFunc
		hctx, cancel = context.WithDeadline(ctx, res.Deadline)
		defer cancel()
	}
	if err := backup.SyncDir(backups); err != nil {
		s.o.Log.Warn("backup: the archive was moved into place but its directory could not be synced", "archiveId", id, "error", err)
	}
	record := backup.StatusRecord{
		ArchiveID: id, InstallationID: meta.installationID, CreatedAt: createdAt, Release: buildinfo.Version,
		RequiredKeyVersions: []int{meta.keyVersion}, Verification: &verification, Capture: &stats,
	}
	if err := backup.SaveStatus(s.dir, record); err != nil {
		return res, fmt.Errorf("the archive %s was written, but its status could not be recorded: %w", id, err)
	}

	if file, name := s.Selection(); file != "" && !o.LocalOnly {
		var delivery *backup.Delivery
		var uerr error
		hosted, detached, herr := s.namedHosted(file, name)
		if !hosted {
			delivery, uerr = s.upload(ctx, id, archive)
		}
		switch {
		case hosted && herr != nil:
			res.UploadError = fmt.Sprintf("Destination upload failed: %v; local archive remains available", herr)
		case hosted && detached:
			// An unpair's detach record names it: nothing is delivered to it,
			// whatever the entry still says.
			res.UploadError = fmt.Sprintf("the hosted destination %s is being unpaired; nothing was delivered; local archive remains available", name)
		case hosted:
			// Delivered below, with the additional one.
		case uerr != nil:
			res.UploadError = uerr.Error()
		default:
			record.Delivery = delivery
			if err := backup.SaveStatus(s.dir, record); err != nil {
				return res, fmt.Errorf("the archive %s was uploaded, but its delivery could not be recorded: %w", id, err)
			}
			res.Delivery = delivery
		}
		// The hosted deliveries ("Delivery in a run"): the named
		// destination's when it is hosted, then the additional one's. A
		// failure of one never stops the other, and only the named one's is
		// the run's.
		results, err := s.deliverRun(hctx, id, createdAt, archive, o)
		switch {
		case err != nil && hosted && res.UploadError == "":
			res.UploadError = fmt.Sprintf("Destination upload failed: %v; local archive remains available", err)
		case err != nil:
			res.HostedError = err.Error()
		}
		res.Hosted = results
		for _, r := range results {
			if !r.Named {
				continue
			}
			if r.State == hostedpkg.StateDelivered {
				if rec, err := backup.ReadStatusRecord(s.dir, id); err == nil {
					res.Delivery = rec.Delivery
				}
				continue
			}
			res.UploadError = fmt.Sprintf("the hosted destination %s has not confirmed the delivery (%s)", r.Destination, r.State)
			if r.Error != "" {
				res.UploadError += ": " + r.Error
			}
			res.UploadError += "; local archive remains available, and varlatchd follows the delivery up"
		}
	}
	if file, _ := s.Selection(); file == "" && !o.LocalOnly {
		// Never a quiet local-only backup where a hosted one was set up.
		if err := s.cloudProblem(); err != nil {
			res.UploadError = fmt.Sprintf("%v, so nothing was sent to a hosted destination; local archive remains available", err)
		}
	}
	// Held after a restore, nothing is removed from this host: the archive
	// it came from, and those after it, may still be needed.
	res.Removed = removedFirst
	if s.o.Admission == nil || !s.o.Admission.Held() {
		res.Removed = append(res.Removed, s.retain(backups)...)
	}
	if res.UploadError != "" {
		return res, errors.New(res.UploadError)
	}
	return res, nil
}

// testHooks are set by tests only: verified runs when the archive's check
// has returned, before the publication boundary.
var testHooks struct {
	verified func()
}

// bek reads the Backup Encryption Key, which must not be the Root KEK.
func (s *Service) bek() (backup.BEK, error) {
	if s.o.Config.BackupKeyFile == "" {
		return backup.BEK{}, ErrNoKey
	}
	raw, err := preread.ReadFile(s.o.Config.BackupKeyFile)
	if err != nil {
		return backup.BEK{}, fmt.Errorf("cannot read the Backup Encryption Key file: %w", err)
	}
	material, err := backup.ParseKey(string(raw))
	clear(raw)
	if err != nil {
		return backup.BEK{}, err
	}
	bek, err := backup.KeyBEK(material)
	clear(material)
	if err != nil {
		return backup.BEK{}, err
	}
	ring := s.keys()
	for _, v := range ring.LoadedVersions() {
		if k, ok := ring.Key(v); ok {
			if err := backup.DistinctKeys(bek, k); err != nil {
				bek.Clear()
				return backup.BEK{}, err
			}
		}
	}
	return bek, nil
}

// clean removes what a killed run left: its work directory (with an archive
// staged there, sealed or being checked, never published) and a partial
// archive, and a killed bucket test's directory when no bucket test runs.
// Nothing else in the directory is touched.
func (s *Service) clean(backups string) {
	tests := s.bucketTests.TryLock()
	if tests {
		defer s.bucketTests.Unlock()
	}
	entries, _ := os.ReadDir(backups)
	for _, e := range entries {
		name := e.Name()
		// A killed run's work directory, a killed remote verification's
		// download (.remote-<id>), a partial archive.
		if strings.HasPrefix(name, ".work-") || strings.HasPrefix(name, ".remote-") || strings.HasSuffix(name, ".partial") && strings.Contains(name, ".vltbak.") ||
			tests && strings.HasPrefix(name, bucketTestPrefix) {
			if err := os.RemoveAll(filepath.Join(backups, name)); err != nil {
				s.o.Log.Warn("backup: cannot remove a killed run's file", "file", name, "error", err)
			}
		}
	}
}

// need is the free space a run needs now.
func (s *Service) need() int64 {
	var dbBytes int64
	for _, suffix := range []string{"", "-wal"} {
		if st, err := os.Stat(s.o.Config.DatabasePath() + suffix); err == nil {
			dbBytes += st.Size()
		}
	}
	return RequiredSpace(dbBytes)
}

func (s *Service) checkSpace(backups string) error {
	avail, err := s.o.FreeSpace(backups)
	if err != nil {
		return fmt.Errorf("cannot read the data directory's free space: %w", err)
	}
	if need := s.need(); avail < need {
		return &SpaceError{Need: need, Available: avail}
	}
	return nil
}

// pace keeps sealing at SealRate, and ends it when ctx ends.
func (s *Service) pace(ctx context.Context, start time.Time) func(int64) error {
	return func(sealed int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.o.SealRate < 0 {
			return nil
		}
		due := start.Add(time.Duration(float64(sealed) / float64(s.o.SealRate) * float64(time.Second)))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
		return nil
	}
}

// metadata is what the snapshot says about itself.
type metadata struct {
	installationID string
	canary         envelope.Envelope
	keyVersion     int
	schemaVersion  int
}

const outstandingOrganizationsQuery = `SELECT EXISTS(SELECT 1 FROM organizations WHERE root_kek_version < ?)
	OR EXISTS(SELECT 1 FROM organizations WHERE root_kek_version > ?)
	OR EXISTS(SELECT 1 FROM organizations WHERE key_rotation_state <> 'idle')`

// readMetadata reads the snapshot (read-only): the installation, its Root
// KEK version and canary, refusing an incomplete rotation as
// archiveMetadata does, and the schema version.
func readMetadata(ctx context.Context, path string) (metadata, error) {
	var m metadata
	conn, err := sql.Open("sqlite", fileURI(path)+"?mode=ro&immutable=1")
	if err != nil {
		return m, err
	}
	defer conn.Close()
	var canary, state string
	if err := conn.QueryRowContext(ctx, "SELECT id, kek_canary, root_kek_version, key_rotation_state FROM installation").Scan(&m.installationID, &canary, &m.keyVersion, &state); err != nil {
		return m, fmt.Errorf("the snapshot has no installation: %w", err)
	}
	if state != "idle" {
		return m, ErrRotation
	}
	var outstanding int
	if err := conn.QueryRowContext(ctx, outstandingOrganizationsQuery, m.keyVersion, m.keyVersion).Scan(&outstanding); err != nil {
		return m, err
	}
	if outstanding > 0 {
		return m, ErrRewraps
	}
	// When root_kek_versions exists (schema 10+), read the active version's
	// canary straight from it and refuse if an aborting row exists (ADR-0066
	// Decisions 1a and 1d). Only a missing table (pre-schema-10 snapshot) falls
	// back to installation.kek_canary; any other SQL error fails closed.
	var aborting int
	err = conn.QueryRowContext(ctx, "SELECT count(*) FROM root_kek_versions WHERE state = 'aborting'").Scan(&aborting)
	switch {
	case err == nil:
		if aborting > 0 {
			return m, ErrRotation
		}
		var verCanary string
		err = conn.QueryRowContext(ctx, "SELECT canary FROM root_kek_versions WHERE version = ?", m.keyVersion).Scan(&verCanary)
		if err == nil && verCanary != "" {
			canary = verCanary
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return m, fmt.Errorf("read root_kek_versions canary for version %d: %w", m.keyVersion, err)
		}
	case isNoSuchTableErr(err):
		// Pre-schema-10 snapshot: use installation.kek_canary read above.
	default:
		return m, fmt.Errorf("read root_kek_versions: %w", err)
	}
	if err := json.Unmarshal([]byte(canary), &m.canary); err != nil {
		return m, fmt.Errorf("the snapshot's canary is not an envelope: %w", err)
	}
	if err := conn.QueryRowContext(ctx, "SELECT version FROM schema_version").Scan(&m.schemaVersion); err != nil {
		return m, fmt.Errorf("the snapshot has no schema version: %w", err)
	}
	return m, nil
}

func isNoSuchTableErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// Configuration is an archive's configuration.json: the installation's
// non-key settings, as varlatchd.conf names them. Paths on this host (the
// data directory, the key files, the destinations file) are left out: a
// restore names its own.
type Configuration struct {
	FormatVersion int               `json:"formatVersion"`
	Settings      map[string]string `json:"settings"`
}

func writeConfiguration(path string, cfg *config.Config) error {
	b, err := ConfigurationJSON(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// ConfigurationJSON encodes the non-key settings shared by archives and replicas.
func ConfigurationJSON(cfg *config.Config) ([]byte, error) {
	settings := map[string]string{
		"listen":       cfg.Listen,
		"access_log":   cfg.AccessLog,
		"sync":         map[bool]string{true: "on", false: "off"}[cfg.Sync],
		"audit_export": map[bool]string{true: "on", false: "off"}[cfg.AuditExport],
		"backup_interval": func() string {
			if cfg.BackupInterval == 0 {
				return "off"
			}
			return cfg.BackupInterval.String()
		}(),
		"backup_keep":        fmt.Sprint(cfg.BackupKeep),
		"backup_destination": cfg.BackupDestination,
	}
	if cfg.PublicURL != nil {
		settings["public_url"] = cfg.PublicURL.String()
	}
	if cfg.TrustedProxies != "" {
		settings["trusted_proxies"] = cfg.TrustedProxies
	}
	if cfg.OutboundAllow != "" {
		settings["outbound_allow"] = cfg.OutboundAllow
	}
	if cfg.SyncAdapters != nil {
		settings["sync_adapters"] = strings.Join(cfg.SyncAdapters, ",")
	}
	// The tailnet listener's settings, never its node: the node's keys and
	// its pin stay on this host, and a restored installation's node enrols
	// again (and pins its tailnet then).
	if t := cfg.Tailnet; t != nil {
		settings["tailnet"] = "on"
		settings["tailnet_hostname"] = t.Hostname
		settings["tailnet_tags"] = strings.Join(t.Tags, ",")
		settings["tailnet_port"] = fmt.Sprint(t.Port)
		if t.HTTPSPort != 0 {
			settings["tailnet_https_port"] = fmt.Sprint(t.HTTPSPort)
			settings["tailnet_browser_origins"] = strings.Join(t.BrowserOrigins, ",")
		}
	}
	// Public HTTPS's settings, never its certificate or ACME account: both
	// stay in this host's data directory (acme/), outside every archive,
	// and a restored installation obtains its certificate again. The CA's
	// root file is a path on this host, left out as the key files are.
	if p := cfg.PublicHTTPS; p != nil {
		settings["listen_https"] = p.Listen
		settings["listen_http_redirect"] = "off"
		if p.RedirectListen != "" {
			settings["listen_http_redirect"] = p.RedirectListen
		}
		settings["acme_ca"] = p.CA
		if p.Email != "" {
			settings["acme_email"] = p.Email
		}
	}
	return json.Marshal(Configuration{FormatVersion: 1, Settings: settings})
}

func (s *Service) manifest(ctx context.Context, id, createdAt string, meta metadata, snapshot, configuration string) ([]byte, error) {
	release, err := json.Marshal(backup.GoRelease{Version: buildinfo.Version, APIMajor: APIMajor, DatabaseSchema: meta.schemaVersion})
	if err != nil {
		return nil, err
	}
	var components []backup.Component
	for _, c := range []struct{ name, path string }{{backup.ComponentDatabase, snapshot}, {backup.ComponentConfiguration, configuration}} {
		d, err := backup.DescribeWith(c.name, c.path, s.pace(ctx, time.Now()))
		if err != nil {
			return nil, err
		}
		components = append(components, d)
	}
	return json.Marshal(backup.Manifest{
		FormatVersion: backup.FormatGo, ArchiveID: id, InstallationID: meta.installationID, CreatedAt: createdAt,
		Release: release, RequiredKeyVersions: []int{meta.keyVersion},
		Canaries: []backup.Canary{backup.CanaryOf(meta.keyVersion, meta.canary)}, Components: components,
	})
}

// Compatible is whether this release restores an archive: a Go archive
// of this API major, whose database is of the schema its manifest names, one
// this release opens as it does at startup (daemon's readiness): its own, or
// a newer one whose compatible_from lets it (a rollback-safe release wrote
// it, and this one serves it after the rollback). database is the archive's
// database, as opened. The TypeScript server's archives are converted by
// step 7, not restored.
func Compatible(ctx context.Context, m backup.Manifest, database string) bool {
	ok, _ := compatibility(ctx, m, database)
	return ok
}

// compatibility is Compatible, and, when it is false only because the
// archive's schema is older than this release's (the archive is of this
// API major, and its database of the schema its manifest names), that
// schema: the release that made it restores it. A newer schema this
// release does not open is no such case: no rollback-safe release made it.
func compatibility(ctx context.Context, m backup.Manifest, database string) (bool, int64) {
	r, err := m.GoRelease()
	if err != nil || r.APIMajor != APIMajor {
		return false, 0
	}
	version, compatibleFrom, err := schemaOf(ctx, database)
	if err != nil || version != int64(r.DatabaseSchema) {
		return false, 0
	}
	if opens(version, compatibleFrom) {
		return true, 0
	}
	if version < db.SchemaVersion {
		return false, version
	}
	return false, 0
}

// opens is whether this release opens a database of the schema version
// (compatible from compatibleFrom), as startup does.
func opens(version, compatibleFrom int64) bool {
	return version == db.SchemaVersion || version > db.SchemaVersion && compatibleFrom <= db.SchemaVersion
}

// schemaOf reads a database file's schema_version, the record startup reads
// (its table, its one row), and that it is one varlatchd writes.
func schemaOf(ctx context.Context, path string) (version, compatibleFrom int64, err error) {
	conn, err := sql.Open("sqlite", fileURI(path)+"?mode=ro&immutable=1")
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	var tables int
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'schema_version'").Scan(&tables); err != nil {
		return 0, 0, err
	}
	if tables != 1 {
		return 0, 0, db.ErrNotVarlatch
	}
	if err := conn.QueryRowContext(ctx, "SELECT version, compatible_from FROM schema_version WHERE singleton = 1").Scan(&version, &compatibleFrom); err != nil {
		return 0, 0, err
	}
	if version < 1 || compatibleFrom < 1 || compatibleFrom > version {
		return 0, 0, fmt.Errorf("the recorded version %d (compatible from %d) is not a varlatch schema version", version, compatibleFrom)
	}
	return version, compatibleFrom, nil
}

// verify opens the archive again (its integrity: it opens, and is the
// archive id and not another one sealed under the same key, such as an
// older copy at its key in the bucket, and holds what a restore reads of
// it: contents), and checks this release restores it and the Root KEK opens
// its canaries. With writes it makes a restore's writes too (reconcile), in
// the copy it unpacks. Not for a run's own check: the snapshot is of the
// database this server writes audit events to all the time, and the copy,
// the database's size, would go to the disk at once, the one the server's
// commits wait for. VerifyRemote's is asked for, and is the copy
// `varlatch migrate --finish` trusts when it discards the database.
func (s *Service) verify(ctx context.Context, id, archive string, bek backup.BEK, scratch string, keys *backup.KeyCache, writes bool) (backup.Verification, error) {
	v, _, err := s.verifyIn(ctx, id, archive, bek, scratch, keys, writes, nil, nil)
	return v, err
}

// verifyIn is verify within budget, when it is not nil: the opening stops
// before it unpacks what the data directory has no room for, and once
// what it wrote passes the budget; either is returned as an error, never
// judged as the archive's. With want (a remote check's), the archive's
// manifest must also say what its status record says (recordMismatch), or
// the copy is another archive. older is the archive when its copy is whole,
// matches want and the Root KEK, and fails only on an older database
// schema than this release restores (compatibility), else nil.
func (s *Service) verifyIn(ctx context.Context, id, archive string, bek backup.BEK, scratch string, keys *backup.KeyCache, writes bool, budget *remoteBudget, want *backup.StatusRecord) (v backup.Verification, older *OlderArchive, err error) {
	v = backup.Verification{TargetRelease: buildinfo.Version}
	var olderSchema int64
	// Every check of an unpaced Open, paced like the sealing, with the key
	// the sealing derived.
	opts := backup.OpenOptions{Keys: keys, Pace: s.pace(ctx, time.Now())}
	if budget != nil {
		paced := opts.Pace
		var written int64
		opts.Pace = func(done int64) error {
			written = done
			if need := budget.used + done; need > budget.limit {
				return &RemoteSpaceError{Need: need, Available: budget.limit, Stage: "budget"}
			}
			return paced(done)
		}
		opts.BeforeExtract = budget.beforeExtract(func() int64 { return written })
	}
	o, err := backup.OpenWith(archive, bek, scratch, opts)
	if err != nil && (ctx.Err() != nil || localFailure(err)) {
		if ctx.Err() != nil {
			return v, nil, ctx.Err()
		}
		return v, nil, err
	}
	if err != nil {
		s.o.Log.Warn("backup: the archive does not open", "archive", archive, "error", err)
	} else if o.Manifest.ArchiveID != id {
		s.o.Log.Warn("backup: the archive is another one", "archive", archive, "archiveId", id, "found", o.Manifest.ArchiveID)
		_ = o.Close()
	} else if field := recordMismatch(o.Manifest, want); field != "" {
		s.o.Log.Warn("backup: the archive's manifest does not match its status record", "archive", archive, "archiveId", id, "field", field)
		_ = o.Close()
	} else {
		ring := s.keys()
		candidates := map[int][]byte{}
		for _, ver := range ring.LoadedVersions() {
			if k, ok := ring.Key(ver); ok {
				candidates[int(ver)] = k
			}
		}
		_, verifyKey := ring.Active()
		for _, version := range o.Manifest.RequiredKeyVersions {
			if k, ok := candidates[version]; ok {
				verifyKey = k
				break
			}
		}
		if budget != nil {
			verifyStage(ctx, "check")
		}
		// The archive, and what a restore of it reads: the settings, and
		// the database's installation.
		if _, err := contents(ctx, o, verifyKey); err != nil {
			s.o.Log.Warn("backup: the archive opens, but a restore would refuse it", "archive", archive, "error", err)
		} else {
			v.Integrity = true
		}
		// This release restores it: its schema, then, asked to, a restore's
		// own writes, made in the copy unpacked here, which is thrown away.
		v.Compatibility, olderSchema = compatibility(ctx, o.Manifest, o.Path(backup.ComponentDatabase))
		if writes && v.Compatibility && v.Integrity {
			var err error
			if budget != nil {
				err = budget.reconcile(ctx, scratch, func(rctx context.Context, growth int64) error {
					return reconcileIn(rctx, o, verifyKey, s.o.Now(), &privateCopy{interrupt: rctx, maxGrowth: growth})
				})
				if localFailure(err) || ctx.Err() != nil {
					_ = o.Close()
					if ctx.Err() != nil {
						return v, nil, ctx.Err()
					}
					return v, nil, err
				}
			} else {
				err = reconcile(ctx, o, verifyKey, s.o.Now())
			}
			if err != nil {
				s.o.Log.Warn("backup: the archive opens, but a restore would fail on it", "archive", archive, "error", err)
				v.Compatibility = false
			}
		}
		v.KeyMatch = backup.CheckKeys(o.Manifest, candidates)
		if olderSchema != 0 && v.Integrity && v.KeyMatch {
			older = &OlderArchive{ArchiveID: id, Release: manifestVersion(o.Manifest), Schema: olderSchema}
		}
		_ = o.Close()
	}
	// A remote check stopped meanwhile says nothing of the copy: a check
	// that failed because it was stopped is not a failed check.
	if budget != nil && ctx.Err() != nil {
		return v, nil, ctx.Err()
	}
	v.CheckedAt = iso(s.o.Now())
	return v, older, nil
}

// recordMismatch is the first member of the archive's status record want
// that its authenticated manifest m disagrees on ("" when they agree, or
// without want): a copy that says otherwise is another archive under the
// record's name, whatever else it holds.
func recordMismatch(m backup.Manifest, want *backup.StatusRecord) string {
	switch {
	case want == nil:
		return ""
	case m.ArchiveID != want.ArchiveID:
		return "archiveId"
	case m.InstallationID != want.InstallationID:
		return "installationId"
	case m.CreatedAt != want.CreatedAt:
		return "createdAt"
	case manifestVersion(m) != want.Release:
		return "release"
	case !slices.Equal(m.RequiredKeyVersions, want.RequiredKeyVersions):
		return "requiredKeyVersions"
	}
	return ""
}

// manifestVersion is the release a manifest names: its release record's
// version, in either format's record ("" when it has none).
func manifestVersion(m backup.Manifest) string {
	var r struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(m.Release, &r) != nil {
		return ""
	}
	return r.Version
}

// reconcile runs a restore's writes (do) in the unpacked copy within the
// budget. do gets a context that ends once the budget is spent and the most
// the database file may grow by, and must make its writes interruptible by
// that context and capped by that growth (privateCopy). While they run,
// what the check has written under scratch (the download, the unpacked copy,
// its write-ahead log) is measured, and so is the data directory's free
// space: past the budget, or with less than half the margin free (temporary
// files never show under scratch), the context ends and SQLite is
// interrupted. It is measured again after them. Stopped there, or ended by
// a full disk, they fail as this host's failure (localFailure), never the
// copy's.
func (b *remoteBudget) reconcile(ctx context.Context, scratch string, do func(ctx context.Context, maxGrowth int64) error) error {
	rctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	over := func() error {
		if used := treeSize(scratch); used > b.limit {
			return &RemoteSpaceError{Need: used, Available: b.limit, Stage: "budget"}
		}
		if free, err := b.s.o.FreeSpace(b.dir); err == nil && free < spaceMargin/2 {
			return &LocalError{Err: fmt.Errorf("the data directory has %s free, less than the %s kept free", size(free), size(spaceMargin/2))}
		}
		return nil
	}
	if err := over(); err != nil {
		return err
	}
	growth := b.limit - treeSize(scratch)
	if growth <= 0 {
		return &RemoteSpaceError{Need: treeSize(scratch), Available: b.limit, Stage: "budget"}
	}
	done := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		t := time.NewTicker(reconcileWatch)
		defer t.Stop()
		for {
			if err := over(); err != nil {
				stop(err)
				return
			}
			select {
			case <-done:
				return
			case <-t.C:
			}
		}
	}()
	verifyStage(rctx, "reconcile")
	err := do(rctx, growth)
	close(done)
	<-watched
	var space *RemoteSpaceError
	var local *LocalError
	if cause := context.Cause(rctx); errors.As(cause, &space) || errors.As(cause, &local) {
		return cause
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := over(); err != nil {
		return err
	}
	if err != nil && diskFull(err) {
		return &LocalError{Err: err}
	}
	return err
}

// reconcileWatch is how often reconcile measures what the check wrote.
const reconcileWatch = 20 * time.Millisecond

// treeSize is the bytes of the files under dir.
func treeSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// diskFull is whether err is a full disk or quota, or SQLite's SQLITE_FULL.
func diskFull(err error) bool {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || storage.IsDiskFull(err) {
		return true
	}
	var coded interface{ Code() int }
	return errors.As(err, &coded) && coded.Code()&0xff == sqliteFull
}

// sqliteFull is SQLITE_FULL, the primary result code of a full database or
// disk.
const sqliteFull = 13

// client is the configured destination's client, with its write key.
func (s *Service) client() (*backup.Client, backup.Destination, error) {
	file, name := s.Selection()
	d, err := backup.ReadDestination(file, name)
	if err != nil {
		return nil, d, err
	}
	credentials := d.WriteCredentialsFile
	if !filepath.IsAbs(credentials) {
		credentials = filepath.Join(filepath.Dir(file), credentials)
	}
	c, err := backup.ReadCredentials(credentials)
	if err != nil {
		return nil, d, err
	}
	if why := credentialsWarning(credentials); why != "" {
		s.o.Log.Warn("backup: " + why)
	}
	return backup.NewClient(d, c, s.o.HTTPClient), d, nil
}

func (s *Service) upload(ctx context.Context, id, archive string) (*backup.Delivery, error) {
	_, name := s.Selection()
	client, d, err := s.client()
	if hostedNamed(err) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("Destination upload failed: %w; local archive remains available", err)
	}
	key, err := backup.ObjectKey(d, id)
	if err != nil {
		return nil, err
	}
	if err := client.Upload(ctx, key, archive); err != nil {
		return nil, err
	}
	return &backup.Delivery{Destination: name, UploadedAt: iso(s.o.Now())}, nil
}

// ErrNoDestination refuses a remote verification with no destination.
var ErrNoDestination = errors.New("No backup destination is configured (backup_destinations_file, backup_destination): there is no remote copy to verify")

// HasDestination is whether a backup destination is configured.
func (s *Service) HasDestination() bool {
	file, name := s.Selection()
	return file != "" && name != ""
}

// RemoteVerifyTimeout bounds one remote verification: the download, the
// check and the record. It holds the backup lock and an admission slot
// meanwhile, which a migration barrier waits for. (A variable for the
// tests.)
var RemoteVerifyTimeout = 6 * time.Hour

// RemoteResult is what a remote verification checked and recorded.
type RemoteResult struct {
	ArchiveID    string              `json:"archiveId"`
	Destination  string              `json:"destination"`
	SHA256       string              `json:"sha256,omitempty"`
	Verification backup.Verification `json:"verification"`
	// Recorded: the outcome was saved as the archive's remote
	// verification.
	Recorded bool   `json:"recorded"`
	Error    string `json:"error,omitempty"`
	// Skipped are the newer archives a default check went past: their
	// copies hold an older database schema, and nothing was recorded for
	// them (OlderSchemaError).
	Skipped []OlderArchive `json:"skipped,omitempty"`
}

// Passed is whether the copy passed every check.
func (r RemoteResult) Passed() bool {
	v := r.Verification
	return v.Integrity && v.Compatibility && v.KeyMatch
}

// clientWith makes a client for the configured destination using readKey
// when non-nil, else the destination's write key (s.client).
func (s *Service) clientWith(readKey *backup.ReadKey) (*backup.Client, backup.Destination, error) {
	if readKey == nil {
		return s.client()
	}
	d, err := backup.ReadDestination(s.Selection())
	if err != nil {
		return nil, d, err
	}
	return backup.NewReadClient(d, readKey, s.o.HTTPClient), d, nil
}

// remoteBudget is the scratch a remote verification may write in the data
// directory: what was free when it began, less spaceMargin. used is the
// download's size, once it is known.
type remoteBudget struct {
	s     *Service
	dir   string
	limit int64
	used  int64
}

// beforeExtract refuses to unpack components whose total size, with
// spaceMargin, the data directory has no room for now, or that would
// take the verification past its budget.
func (b *remoteBudget) beforeExtract(written func() int64) func(total int64) error {
	return func(total int64) error {
		avail, err := b.s.o.FreeSpace(b.dir)
		if err != nil {
			return &LocalError{Err: fmt.Errorf("cannot read the data directory's free space: %w", err)}
		}
		if need := total + spaceMargin; need > avail {
			return &RemoteSpaceError{Need: need, Available: avail, Stage: "extract"}
		}
		if need := b.used + written() + total; need > b.limit {
			return &RemoteSpaceError{Need: need, Available: b.limit, Stage: "budget"}
		}
		return nil
	}
}

// checkRemoteSpace checks that the data volume has room for the downloaded
// archive, its decrypted pack and its unpacked database (as far as the
// record and the files here tell), and returns the verification's budget.
// An old record without capture statistics and with its local archive gone
// is estimated from today's database: the budget and the check before
// unpacking (remoteBudget) catch a copy larger than that.
func (s *Service) checkRemoteSpace(backupsDir, id string, record *backup.StatusRecord) (*remoteBudget, error) {
	return s.checkRemoteSpaceFor(backupsDir, id, record, 0)
}

// checkRemoteSpaceFor is checkRemoteSpace with the download's size when it
// is known (a hosted copy's confirmed size; 0 when it is not).
func (s *Service) checkRemoteSpaceFor(backupsDir, id string, record *backup.StatusRecord, download int64) (*remoteBudget, error) {
	var dbBytes int64
	for _, suffix := range []string{"", "-wal"} {
		if st, err := os.Stat(s.o.Config.DatabasePath() + suffix); err == nil {
			dbBytes += st.Size()
		}
	}
	var downloadEst, unpackedEst int64
	if download > 0 {
		downloadEst = download
	} else if st, err := os.Stat(filepath.Join(backupsDir, id+".vltbak")); err == nil && st.Size() > 0 {
		downloadEst = st.Size()
	}
	if record.Capture != nil && record.Capture.DumpBytes > 0 {
		unpackedEst = record.Capture.DumpBytes
	}
	if downloadEst == 0 {
		if unpackedEst > 0 {
			downloadEst = unpackedEst
		} else {
			downloadEst = dbBytes
		}
	}
	if unpackedEst == 0 {
		unpackedEst = max(downloadEst, dbBytes)
	}
	avail, err := s.o.FreeSpace(backupsDir)
	if err != nil {
		return nil, fmt.Errorf("cannot read the data directory's free space: %w", err)
	}
	need := RequiredRemoteSpace(downloadEst, unpackedEst)
	if avail < need {
		return nil, &RemoteSpaceError{Need: need, Available: avail, Stage: "download"}
	}
	return &remoteBudget{s: s, dir: backupsDir, limit: avail - spaceMargin}, nil
}

// localFailure is whether err is this host's (no room, or a budget
// reached) rather than anything the remote copy is: such a failure is
// never recorded as the copy's.
func localFailure(err error) bool {
	var space *RemoteSpaceError
	var local *LocalError
	return errors.As(err, &space) || errors.As(err, &local) || diskFull(err)
}

// LocalError is a remote check this host could not finish (its disk full,
// its free space unreadable): nothing about the copy, so nothing is
// recorded.
type LocalError struct {
	Err error
}

func (e *LocalError) Error() string {
	return "this host could not finish the check (" + e.Err.Error() + "); nothing was recorded"
}

func (e *LocalError) Unwrap() error { return e.Err }

// VerifyRemote downloads the archive id's uploaded copy from the
// configured destination using the destination's own key, opens it and
// checks it as the run checked the local one, and records the result as
// its delivery's remote verification.
func (s *Service) VerifyRemote(ctx context.Context, id string) (backup.Verification, error) {
	res, err := s.VerifyRemoteWith(ctx, id, nil)
	return res.Verification, err
}

// VerifyRemoteBy is VerifyRemote waiting until lockBy for a run (or another
// check) that holds the run lock, rather than refusing at once with
// ErrRunning (a run --verify-remote's S3 check comes after its hosted wait,
// when the follow-up or a scheduled run may hold it). The check itself is
// bounded by ctx only. Its result says whether anything was recorded
// (Recorded): a key the bucket refuses, or no room on this host, records
// nothing.
func (s *Service) VerifyRemoteBy(ctx context.Context, id string, lockBy time.Time) (RemoteResult, error) {
	return s.verifyRemote(ctx, id, nil, lockBy, "")
}

// MaxRemoteDownloads is how many copies one remote check downloads at most
// when the ones it found were of an older database schema
// (OlderSchemaError).
const MaxRemoteDownloads = 3

// VerifyRemoteWith downloads the archive id's uploaded copy (or, when id is
// empty, the newest archive of the live database's lifecycle delivered to
// the configured destination) using readKey (or the destination's write
// key when readKey is nil), checks it as VerifyRemote does, and records
// what the copy turned out to be: checked, wrong, or not there. What says
// nothing of the copy is not recorded, and the archive keeps its earlier
// remote verification: a key the destination refuses, a network or
// destination failure, no room on this host, a stop. An archive delivered
// to another destination is refused before anything is fetched.
//
// A copy that opens, is the archive its record names (recordMismatch) and
// matches the Root KEK, but holds an older database schema than this
// release restores, says nothing against the copy either: the release
// that made it restores it. Nothing is recorded for it. Named, the check
// ends there (OlderSchemaError); by default it goes on to the next
// delivered archive, newest first, until one is checked or fails, or
// MaxRemoteDownloads copies were downloaded (OlderSchemaError, nothing
// recorded). The result names the copies it went past (Skipped).
//
// It runs as its own admitted work under maintenance admission, holds the
// backup lock, and ends within RemoteVerifyTimeout or when ctx ends.
func (s *Service) VerifyRemoteWith(ctx context.Context, id string, readKey *backup.ReadKey) (RemoteResult, error) {
	return s.verifyRemote(ctx, id, readKey, time.Time{}, "")
}

// VerifyRemoteExact is VerifyRemoteWith with an additional byte-equal SHA-256
// check: when expectedSHA256 is non-empty, the downloaded remote archive bytes
// must hash to expectedSHA256 (ADR-0076 Decision 6 step 8).
func (s *Service) VerifyRemoteExact(ctx context.Context, id string, readKey *backup.ReadKey, expectedSHA256 string) (RemoteResult, error) {
	return s.verifyRemote(ctx, id, readKey, time.Time{}, expectedSHA256)
}

func (s *Service) verifyRemote(ctx context.Context, id string, readKey *backup.ReadKey, lockBy time.Time, expectedSHA256 string) (RemoteResult, error) {
	if !s.HasDestination() {
		return RemoteResult{}, ErrNoDestination
	}
	// Never beside a run, whose clean removes a .remote-<id> left by a
	// killed verification.
	if lockBy.IsZero() {
		if err := s.lockRun(ctx, false); err != nil {
			return RemoteResult{}, err
		}
	} else {
		lctx, cancel := context.WithDeadline(ctx, lockBy)
		err := s.lockRun(lctx, true)
		cancel()
		if err != nil {
			return RemoteResult{}, fmt.Errorf("%w: %w", ErrRunning, err)
		}
	}
	defer s.running.Unlock()
	// Admitted on its own under maintenance admission so a migration drain
	// or upgrade gate sees it while it downloads, checks and writes status.
	if s.o.Admission != nil {
		leave, ok := s.o.Admission.Enter()
		if !ok {
			return RemoteResult{}, ErrMaintenanceRemote
		}
		defer leave()
	}
	ctx, cancel := context.WithTimeout(ctx, RemoteVerifyTimeout)
	defer cancel()
	_, configured := s.Selection()
	life, err := s.lifecycle(ctx)
	if err != nil {
		return RemoteResult{}, err
	}
	st, err := backup.ReadStatusFor(s.dir, s.o.Now(), life)
	if err != nil {
		return RemoteResult{}, err
	}
	var candidates []*backup.StatusRecord
	if id == "" {
		live := life.At(s.o.Now())
		for i := range st.Archives { // newest first
			a := &st.Archives[i]
			if live.Holds(*a) && a.Delivery != nil && a.Delivery.Destination == configured {
				candidates = append(candidates, a)
			}
		}
		if len(candidates) == 0 {
			return RemoteResult{}, ErrNoDeliveredArchive
		}
	} else {
		var record *backup.StatusRecord
		for i := range st.Archives {
			if st.Archives[i].ArchiveID == id {
				record = &st.Archives[i]
				break
			}
		}
		if record == nil || record.Delivery == nil {
			return RemoteResult{}, fmt.Errorf("the archive %s has no recorded upload: there is no remote copy to verify", id)
		}
		if record.Delivery.Destination != configured {
			return RemoteResult{}, &WrongDestinationError{ArchiveID: id, Delivered: record.Delivery.Destination, Configured: configured}
		}
		candidates = []*backup.StatusRecord{record}
	}
	bek, err := s.bek()
	if err != nil {
		return RemoteResult{}, err
	}
	defer bek.Clear()
	client, d, err := s.clientWith(readKey)
	if err != nil {
		return RemoteResult{}, err
	}
	backupsDir := filepath.Join(s.dir, Dir)
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		return RemoteResult{}, err
	}
	var skipped []OlderArchive
	for _, record := range candidates {
		if len(skipped) == MaxRemoteDownloads {
			return RemoteResult{}, &OlderSchemaError{Archives: skipped, Default: true, More: true}
		}
		res, older, err := s.checkRemoteCopy(ctx, client, d, bek, backupsDir, record, expectedSHA256)
		if older == nil {
			if res.ArchiveID != "" {
				res.Skipped = skipped
			}
			return res, err
		}
		skipped = append(skipped, *older)
	}
	return RemoteResult{}, &OlderSchemaError{Archives: skipped, Default: id == ""}
}

// checkRemoteCopy is VerifyRemoteWith's check of one archive's copy, in
// its own scratch directory, removed before it returns, within its own
// free-space budget. older is the archive when its copy holds only an older
// database schema: nothing was recorded for it.
func (s *Service) checkRemoteCopy(ctx context.Context, client *backup.Client, d backup.Destination, bek backup.BEK, backupsDir string, record *backup.StatusRecord, expectedSHA256 string) (RemoteResult, *OlderArchive, error) {
	id := record.ArchiveID
	key, err := backup.ObjectKey(d, id)
	if err != nil {
		return RemoteResult{}, nil, err
	}
	budget, err := s.checkRemoteSpace(backupsDir, id, record)
	if err != nil {
		return RemoteResult{}, nil, err
	}
	work := filepath.Join(backupsDir, ".remote-"+id)
	_ = os.RemoveAll(work) // a killed verification's
	if err := os.Mkdir(work, 0o700); err != nil {
		return RemoteResult{}, nil, err
	}
	defer os.RemoveAll(work)
	res := RemoteResult{ArchiveID: id, Destination: record.Delivery.Destination}
	// save records v as the copy's remote verification.
	save := func(v backup.Verification, cause error) (RemoteResult, *OlderArchive, error) {
		// Nothing is published once the check was stopped: what it found
		// by then may be the stop's doing.
		if err := ctx.Err(); err != nil {
			return RemoteResult{}, nil, err
		}
		record.Delivery.RemoteVerification = &v
		res.Verification = v
		if cause != nil {
			res.Error = cause.Error()
		}
		if err := backup.SaveStatus(s.dir, *record); err != nil {
			if cause != nil {
				return res, nil, fmt.Errorf("%w (and the result could not be recorded: %v)", cause, err)
			}
			return res, nil, fmt.Errorf("the archive %s's remote copy was checked, but the result could not be recorded: %w", id, err)
		}
		res.Recorded = true
		return res, nil, cause
	}
	// No copy is larger than the format allows; none may take more than the
	// budget either, whose half the download and its decrypted pack share.
	maxDownload := min(int64(backup.MaxArchiveBytes), budget.limit/2)
	downloaded := filepath.Join(work, id+".vltbak")
	if _, err := client.DownloadMax(ctx, key, downloaded, maxDownload); err != nil {
		if ctx.Err() != nil {
			return RemoteResult{}, nil, ctx.Err()
		}
		var rerr *backup.RetrievalError
		if !errors.As(err, &rerr) {
			return RemoteResult{}, nil, err
		}
		switch {
		case rerr.Refused:
			return RemoteResult{}, nil, &RemoteRefusedError{Err: rerr}
		case rerr.Missing:
			return save(backup.Verification{TargetRelease: buildinfo.Version, CheckedAt: iso(s.o.Now())}, err)
		case rerr.OverLimit && (rerr.Size > backup.MaxArchiveBytes || rerr.Size < 0 && maxDownload == backup.MaxArchiveBytes):
			// Larger than any archive can be: no archive at all.
			return save(backup.Verification{TargetRelease: buildinfo.Version, CheckedAt: iso(s.o.Now())}, err)
		case rerr.OverLimit:
			need := rerr.Size
			if need < 0 {
				need = maxDownload + 1
			}
			return RemoteResult{}, nil, &RemoteSpaceError{Need: 2*need + spaceMargin, Available: budget.limit + spaceMargin, Stage: "download"}
		}
		return RemoteResult{}, nil, err
	}
	if fi, err := os.Stat(downloaded); err == nil {
		budget.used = fi.Size()
	}
	gotSHA, err := sha256File(downloaded)
	if err != nil {
		return RemoteResult{}, nil, &LocalError{Err: fmt.Errorf("hashing downloaded archive: %w", err)}
	}
	res.SHA256 = gotSHA
	if expectedSHA256 != "" && gotSHA != expectedSHA256 {
		return save(backup.Verification{TargetRelease: buildinfo.Version, CheckedAt: iso(s.o.Now())},
			fmt.Errorf("the archive %s's remote copy SHA-256 (%s) does not match the local copy (%s)", id, gotSHA, expectedSHA256))
	}
	v, older, err := s.verifyIn(ctx, id, downloaded, bek, work, &backup.KeyCache{}, true, budget, record)
	if err != nil {
		return RemoteResult{}, nil, err
	}
	if older != nil {
		return RemoteResult{}, older, nil
	}
	// A failed check is an answer, as VerifyRemote's: res.Passed says it.
	return save(v, nil)
}

// retain keeps the newest backup_keep of Go's own archives (by their status
// record's creation time) and removes the others' files. It counts and
// removes only an archive whose status record names a Go release: never a
// TypeScript-format archive (go-step7 decision 18: restorable through the
// converter, its retention the bucket's lifecycle rule or the operator's),
// and never an archive without a readable record: one Go did not make, or
// did not finish publishing (a run renames its archive into place before it
// writes the record, and a failed write leaves none), is kept.
func (s *Service) retain(backups string) []string {
	type local struct {
		id string
		at time.Time
	}
	var archives []local
	entries, _ := os.ReadDir(backups)
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".vltbak")
		if !ok || !e.Type().IsRegular() || len(id) != 36 {
			continue
		}
		// Bounded, never through a link or waiting on a pipe; a record
		// that cannot be read keeps its archive (a hold, never a removal
		// on a guess).
		r, err := backup.ReadStatusRecord(s.dir, id)
		if err != nil || !r.Go() {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, r.CreatedAt)
		if err != nil {
			continue
		}
		archives = append(archives, local{id, at})
	}
	slices.SortStableFunc(archives, func(a, b local) int { return b.at.Compare(a.at) })
	removed := []string{}
	// An archive whose hosted delivery is still to be settled, or that an
	// operation depends on, is held beyond backup_keep. A hold whose
	// operation no command runs any more ends first.
	s.sweepOperationsLocked("")
	holds := s.holdsByArchive()
	if holds == nil {
		return removed
	}
	s.queuedBeyondKeep(backups, holds)
	for _, a := range archives[min(len(archives), s.o.Config.BackupKeep):] {
		if anyHeld(holds[a.id]) {
			continue
		}
		if err := os.Remove(filepath.Join(backups, a.id+".vltbak")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.o.Log.Warn("backup: cannot remove an archive beyond backup_keep", "archiveId", a.id, "error", err)
			continue
		}
		removed = append(removed, a.id)
	}
	return removed
}

// fileURI is path as an SQLite file: URI.
func fileURI(path string) string {
	var b strings.Builder
	b.WriteString("file:")
	for i := 0; i < len(path); i++ {
		switch c := path[i]; c {
		case '%', '?', '#':
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Loop runs the scheduled backups until ctx ends: one when the newest
// archive is backup_interval old (at once when there is none), an hour
// after a run that made no archive, and a minute after a maintenance gate
// held one back. It goes by the archives' age, not a calendar time (the
// TypeScript host backup's systemd timer runs at 03:30 UTC), and looks at
// the wall clock again at least every Recheck: a clock moved forward is
// noticed within an hour, and after a clock moved back the newest archive
// not dated in the future decides (with none recent, a backup at once). With backup_interval off or no
// backup_key_file, it does nothing.
func (s *Service) Loop(ctx context.Context) {
	cfg := s.o.Config
	if cfg.BackupInterval == 0 {
		s.o.Log.Info("scheduled backups are off (backup_interval)")
		return
	}
	if cfg.BackupKeyFile == "" {
		s.o.Log.Info("scheduled backups are off: no backup_key_file is configured")
		return
	}
	wait := s.o.StartDelay
	for {
		if s.o.After != nil {
			select {
			case <-ctx.Done():
				return
			case <-s.o.After(wait):
			}
		} else {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		wait = min(s.tick(ctx), Recheck)
	}
}

// tick takes a backup if one is due, and says how long to wait for the
// next look.
func (s *Service) tick(ctx context.Context) time.Duration {
	interval := s.o.Config.BackupInterval
	now := s.o.Now()
	// Only this database's archives count (backup.Lifecycle): an earlier
	// one's, kept through a migration rolled back and made again, says
	// nothing of whether this one's backups are recent.
	life, err := s.lifecycle(ctx)
	if err != nil {
		s.o.Log.Warn("backup: the database's lifecycle cannot be read; taking a backup", "error", err)
	} else if st, err := backup.ReadStatusFor(s.dir, now, life); err != nil {
		s.o.Log.Warn("backup: the status records cannot be read; taking a backup", "error", err)
	} else {
		// The newest archive not dated in the future decides. One from the
		// future means the clock moved back: its age says nothing, so with
		// no other recent archive a backup is taken now, not once the clock
		// has caught up with it.
		life = life.At(now)
		for _, a := range st.Archives {
			if !life.Holds(a) {
				continue
			}
			created, err := time.Parse(time.RFC3339Nano, a.CreatedAt)
			if err != nil {
				continue
			}
			if created.After(now.Add(clockSkew)) {
				continue
			}
			if due := created.Add(interval); now.Before(due) {
				return due.Sub(now)
			}
			break
		}
	}
	res, err := s.Run(ctx)
	switch {
	case err == nil:
		s.o.Log.Info("backup created", "archiveId", res.ArchiveID, "bytes", res.Bytes, "delivered", res.Delivery != nil, "removed", len(res.Removed))
		return interval
	case ctx.Err() != nil:
		return 0
	case errors.Is(err, ErrMaintenance) || errors.Is(err, ErrRunning):
		return MaintenanceRetry
	case res.ArchiveID != "":
		// The archive exists; its check or upload failed. The status
		// warnings say so; the next run is at the interval.
		s.o.Log.Error("backup: the archive was made, but a later step failed", "archiveId", res.ArchiveID, "error", err)
		return interval
	default:
		s.o.Log.Error("backup failed; retrying in an hour", "error", err)
		return min(RetryAfter, interval)
	}
}

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
