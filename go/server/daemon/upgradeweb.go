// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/keyenv"
	"github.com/varlatch/varlatch/go/lib/launcherchan"
	"github.com/varlatch/varlatch/go/lib/pathguard"
	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/upgradejournal"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/custody"
	"github.com/varlatch/varlatch/go/server/db"
	"github.com/varlatch/varlatch/go/server/doctor"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/kek"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/upgradecheck"
	"github.com/varlatch/varlatch/go/server/upgraderequests"
	"github.com/varlatch/varlatch/go/server/write"
)

// Upgrading from the web app, phase 1 (ADR-0065): the Release tab's
// pre-flight reads what this varlatchd knows of its host (upgradeHost), and
// an upgrade the host made is recorded as installation.upgraded, from root's
// journal, in the database that serves after it (recordUpgraded). Neither
// gives varlatchd any new power: it reads, and writes an audit event.

// upgradeHost is the pre-flight's view of the host, read at each request:
// how varlatchd runs, the backups and their delivery, the Custody
// Attestations, the data directory's free space, root's upgrade journal in
// configDir, a restore's hold, a maintenance gate and a migration's
// rollback window.
func upgradeHost(env *hostEnv, configDir string) func(ctx context.Context) upgradecheck.Host {
	return func(ctx context.Context) upgradecheck.Host {
		h := upgradecheck.Host{Deployment: upgradecheck.Systemd, Schema: db.SchemaVersion}
		if keyenv.InImage() {
			h.Deployment = upgradecheck.Image
			h.Launcher = launcherPreflightOf(env.launcher)
			h.OutboundGitHubRefused = env.outboundGitHubDenied.Load()
		}
		installation, _ := (&backend{store: env.store, rootKEK: env.rootKEK, rootKeys: env.rootKeys}).InstallationID(ctx)
		if env.backups.HasDestination() {
			h.Backups.Destination = env.cfg.BackupDestination
			if h.IsManagedContainer() {
				hostedOnly, destErr := checkManagedDestinationForPreflight(env.cfg.DataDir, configDir, env.cfg.RootKEKFile, env.cfg.BackupDestinationsFile, env.cfg.BackupDestination)
				h.Backups.HostedOnly = hostedOnly
				h.Backups.ManagedDestinationErr = destErr
			}
		}
		if st, err := env.backups.Status(); err != nil {
			h.Backups.Err = err
		} else {
			// The newest archive of this installation (an earlier
			// database's are listed too) and its delivery.
			for _, a := range st.Archives {
				at, err := time.Parse(time.RFC3339Nano, a.CreatedAt)
				if err != nil || installation != "" && a.InstallationID != installation || !at.After(h.Backups.Last) {
					continue
				}
				h.Backups.Last, h.Backups.Delivered = at, time.Time{}
				if d := a.Delivery; d != nil {
					if up, err := time.Parse(time.RFC3339Nano, d.UploadedAt); err == nil {
						h.Backups.Delivered = up
					}
				}
			}
		}
		if cs, err := custody.StatusOf(ctx, env.store.Reader()); err != nil {
			h.Custody.Err = err
		} else {
			h.Custody.RootKEKVersion = cs.RootKEKVersion
			h.Custody.RootKEK, h.Custody.BackupKey = cs.Attestations["root-kek"] != nil, cs.Attestations["backup-key"] != nil
		}
		h.Disk.Free, h.Disk.Err = doctor.FreeSpace(env.cfg.DataDir)
		for _, suffix := range []string{"", "-wal"} {
			if info, err := os.Stat(env.cfg.DatabasePath() + suffix); err == nil {
				h.Disk.Database += info.Size()
			}
		}
		h.Upgrade, h.UpgradeErr = readUpgrade(configDir)
		h.RestoreHeld = env.admission.Held()
		if g, err := env.admission.Gate(); err != nil || g != nil {
			h.Maintenance = true
		}
		if kst, err := kek.ReadStatus(ctx, env.store.Reader(), env.cfg.RootKEKFile, env.cfg.NextRootKEKFile(), kekRotateHost().dropInPresent()); err != nil {
			h.KeyRotationErr = err
		} else if kst.Open {
			h.KeyRotationOpen = true
			h.KeyRotationSummary = kst.NextAction
		}
		h.WindowOpen, h.WindowErr = readMigrationWindowOpen(env.cfg.DataDir, time.Now())
		// The host helper's record of itself (phase 2): display state.
		if rec, err := upgraderequest.ReadHelper(env.cfg.DataDir); err != nil {
			h.Helper.Err = err
		} else if rec != nil {
			h.Helper = upgradecheck.Helper{Present: true, Enabled: rec.Enabled, Version: rec.Version, At: rec.Heartbeat(), Problem: rec.Problem}
		}
		return h
	}
}

// preflightOf is the Release tab's judgement now, as GET
// /v1/installation/release makes it: the upgrade request's route offers
// only what it offers.
func preflightOf(env *hostEnv, configDir string, version string) func(ctx context.Context) upgradecheck.Report {
	host := upgradeHost(env, configDir)
	return func(ctx context.Context) upgradecheck.Report {
		in := upgradecheck.Input{Now: time.Now(), Running: version, Host: host(ctx)}
		if check, err := release.ReadReleaseCheck(env.cfg.DataDir); err == nil {
			in.Check = check
		}
		in.Target, in.TargetErr = release.ReadReleaseTarget(env.cfg.DataDir)
		return upgradecheck.Judge(in)
	}
}

// containerPreflightOf evaluates the host/container pre-flight lines for an
// explicit target version (used by `varlatch upgrade --remote <version>` and
// `--rollback` in container managed mode).
func containerPreflightOf(env *hostEnv, configDir string, version string) func(ctx context.Context, targetVersion string) []upgradecheck.Line {
	host := upgradeHost(env, configDir)
	return func(ctx context.Context, targetVersion string) []upgradecheck.Line {
		in := upgradecheck.Input{Now: time.Now(), Running: version, Host: host(ctx)}
		if check, err := release.ReadReleaseCheck(env.cfg.DataDir); err == nil {
			in.Check = check
		}
		in.Target, in.TargetErr = release.ReadReleaseTarget(env.cfg.DataDir)
		return upgradecheck.JudgeTarget(in, targetVersion)
	}
}

// launcherPreflightOf converts the private-channel launcher Status into the
// pre-flight Launcher view. Never reads env vars or the data volume.
func launcherPreflightOf(ls *launcherState) *upgradecheck.Launcher {
	st := ls.Status()
	if st == nil {
		return &upgradecheck.Launcher{Mode: "pinned"}
	}
	mode := "pinned"
	if isLauncherManaged(st) {
		mode = "managed"
	}
	trust := "built-in root"
	trustSource := "built-in-root"
	trustVer := 0
	trustExp := ""
	if st.Trust != nil {
		if st.Trust.Source != "" {
			trustSource = st.Trust.Source
		}
		trustVer = st.Trust.Version
		trustExp = st.Trust.ExpiresAt
		switch {
		case st.Trust.Source == "tuf" && st.Trust.Version > 0:
			trust = fmt.Sprintf("TUF root v%d", st.Trust.Version)
			if st.Trust.ExpiresAt != "" {
				trust += ", expires " + st.Trust.ExpiresAt
			}
		case st.Trust.Detail != "":
			trust = st.Trust.Detail
		}
	} else if !st.Signed {
		trust = "built-in root (unsigned development image)"
	}
	out := &upgradecheck.Launcher{
		Mode:           mode,
		Version:        st.LauncherVersion,
		Arch:           st.Arch,
		Signed:         st.Signed,
		SandboxOK:      st.Sandbox.Active && st.Sandbox.ABI >= 3,
		SandboxABI:     st.Sandbox.ABI,
		SandboxWhy:     st.Sandbox.Reason,
		RuntimeOK:      st.Runtime.Mounted && st.Runtime.Separate && st.Runtime.Writable && st.Runtime.Executable,
		RuntimeFree:    st.Runtime.FreeBytes,
		RuntimeWhy:     st.Runtime.Reason,
		Trust:          trust,
		TrustSource:    trustSource,
		TrustVersion:   trustVer,
		TrustExpiresAt: trustExp,
		Warnings:       append([]string(nil), st.Warnings...),
	}
	if st.Record != nil {
		out.RecordOK = st.Record.Present && st.Record.Usable
		out.RecordWhy = st.Record.Reason
		out.Current = st.Record.Current
		out.Previous = st.Record.Previous
		out.Floor = st.Record.Floor
		out.Undone = append([]string(nil), st.Record.Undone...)
		if ps := st.Record.PreviousSnapshot; ps != nil {
			out.PreviousSnapshot = &upgradecheck.PreviousSnapshot{
				OperationID: ps.OperationID,
				ArchiveID:   ps.ArchiveID,
				SHA256:      ps.SHA256,
				Path:        ps.Path,
				Class:       ps.Class,
			}
		}
	}
	if st.Accept != nil {
		out.AcceptVersion = st.Accept.Version
		out.AcceptValid = st.Accept.Valid
		out.AcceptUsed = st.Accept.Used
		out.AcceptOpID = st.Accept.OperationID
		out.AcceptUsedAt = st.Accept.UsedAt
	}
	if st.Operation != nil {
		out.OpActive = true
		out.OpKind = st.Operation.Kind
		out.OpFrom = st.Operation.From
		out.OpTo = st.Operation.To
		out.OpPhase = st.Operation.Phase
		out.OpBlocked = st.Operation.Blocked
		out.OpBlockedWhy = st.Operation.BlockedReason
	}
	return out
}

const defaultContainerRuntimeDir = "/var/lib/varlatch-runtime"

// checkManagedDestinationForPreflight mirrors the container launcher's L3a
// destinations-file and hosted-only checks (ADR-0076 Decision 6 step 8, owner
// decision 11) so the Release tab pre-flight refuses early before approval.
func checkManagedDestinationForPreflight(dataDir, confDir, rootKEKFile, destinationsFile, destination string) (hostedOnly bool, errMsg string) {
	if destinationsFile == "" {
		return false, ""
	}
	if ok, err := pathguard.DisjointFromDir(dataDir, destinationsFile); err != nil || !ok {
		return false, fmt.Sprintf("backup_destinations_file (%s) is inside the data volume %s; in managed mode it must live on the read-only configuration mount (%s).", destinationsFile, dataDir, confDir)
	}
	if ok, err := pathguard.DisjointFromDir(defaultContainerRuntimeDir, destinationsFile); err != nil || !ok {
		return false, fmt.Sprintf("backup_destinations_file (%s) must not be inside the runtime volume.", destinationsFile)
	}
	if confDir != "" {
		if ok, err := pathguard.WithinDir(confDir, destinationsFile); err != nil || !ok {
			return false, fmt.Sprintf("backup_destinations_file (%s) must be on the read-only configuration mount (%s).", destinationsFile, confDir)
		}
	}
	resolvedDest, err := pathguard.Resolve(destinationsFile)
	if err != nil {
		return false, fmt.Sprintf("backup_destinations_file (%s) cannot be resolved: %v.", destinationsFile, err)
	}
	f, err := os.Open(resolvedDest)
	if err != nil {
		return false, fmt.Sprintf("backup_destinations_file (%s) cannot be read: %v.", destinationsFile, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 256<<10))
	_ = f.Close()
	if err != nil {
		return false, fmt.Sprintf("backup_destinations_file (%s) cannot be read: %v.", destinationsFile, err)
	}
	if isHostedDestinationForPreflight(raw, destination) {
		return true, ""
	}
	dest, err := backup.ReadDestination(resolvedDest, destination)
	if err != nil {
		return false, fmt.Sprintf("backup destination %q cannot be read: %v.", destination, err)
	}
	credPath := dest.WriteCredentialsFile
	if !filepath.IsAbs(credPath) {
		credPath = filepath.Join(filepath.Dir(destinationsFile), credPath)
	}
	if ok, err := pathguard.DisjointFromDir(dataDir, credPath); err != nil || !ok {
		return false, fmt.Sprintf("backup destination %q credentials file (%s) is inside the data volume %s; in managed mode it must live on the read-only configuration or keys mount.", destination, credPath, dataDir)
	}
	if ok, err := pathguard.DisjointFromDir(defaultContainerRuntimeDir, credPath); err != nil || !ok {
		return false, fmt.Sprintf("backup destination %q credentials file (%s) must not be inside the runtime volume.", destination, credPath)
	}
	inConf := confDir != "" && func() bool { ok, err := pathguard.WithinDir(confDir, credPath); return err == nil && ok }()
	keysDir := ""
	if rootKEKFile != "" {
		keysDir = filepath.Dir(rootKEKFile)
	}
	inKeys := keysDir != "" && func() bool {
		disj, derr := pathguard.DisjointDirs(dataDir, keysDir)
		ok, kerr := pathguard.WithinDir(keysDir, credPath)
		return derr == nil && disj && kerr == nil && ok
	}()
	if !inConf && !inKeys {
		return false, fmt.Sprintf("backup destination %q credentials file (%s) must live on the read-only configuration or keys mount.", destination, credPath)
	}
	return false, ""
}

func isHostedDestinationForPreflight(raw []byte, name string) bool {
	var all map[string]map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		return false
	}
	entry, ok := all[name]
	if !ok {
		return false
	}
	if t, ok := entry["type"].(string); ok && strings.EqualFold(strings.TrimSpace(t), "hosted") {
		return true
	}
	if h, ok := entry["hosted"].(bool); ok && h {
		return true
	}
	if u, ok := entry["uploadOnly"].(bool); ok && u {
		return true
	}
	if _, hasDelivery := entry["deliveryCredentialFile"]; hasDelivery {
		return true
	}
	return false
}

// managedReleaseSource routes release downloads through varlatchd's outbound
// policy (ADR-0057). On signed images it ALWAYS uses release.GitHubHosts;
// on unsigned development images (confirmed over the private launcher channel),
// VARLATCH_DEV_RELEASE_BASE_URL may point at a local test server (still under
// the outbound policy).
type managedReleaseSource struct {
	state          *launcherState
	policy         *outbound.Policy
	userAgent      string
	onOutboundDeny func()
}

func (m managedReleaseSource) Get(ctx context.Context, version, name string, limit int64) ([]byte, error) {
	var (
		b   []byte
		err error
	)
	if st := m.state.Status(); st != nil && st.Unsigned && !st.Signed {
		if base := strings.TrimSpace(os.Getenv("VARLATCH_DEV_RELEASE_BASE_URL")); base != "" {
			b, err = upgraderequests.DevBaseURLSource{
				BaseURL:   base,
				Transport: m.policy.Transport(outbound.GitHub),
				UserAgent: m.userAgent,
			}.Get(ctx, version, name, limit)
			if err != nil && outbound.RefusalOf(err) != nil && m.onOutboundDeny != nil {
				m.onOutboundDeny()
			}
			return b, err
		}
	}
	b, err = upgraderequests.GitHubSource{
		Downloader: release.Downloader{
			Hosts:     release.GitHubHosts,
			Transport: m.policy.Transport(outbound.GitHub),
			UserAgent: m.userAgent,
		},
	}.Get(ctx, version, name, limit)
	if err != nil && outbound.RefusalOf(err) != nil && m.onOutboundDeny != nil {
		m.onOutboundDeny()
	}
	return b, err
}

// managedTUFSource fetches Sigstore TUF metadata and trusted_root.json under
// varlatchd's outbound policy (policy.Client(outbound.GitHub), never
// http.DefaultClient) to stage into upgrade-staging/<id>/tuf/ for offline
// verification by the container launcher (ADR-0076 Decisions 6 & 10).
type managedTUFSource struct {
	state          *launcherState
	policy         *outbound.Policy
	onOutboundDeny func()
}

func (m managedTUFSource) Fetch(ctx context.Context) (map[string][]byte, error) {
	opts := release.StagedTUFFetchOptions{
		MaxFiles:      upgraderequest.MaxTUFFiles,
		MaxFileBytes:  upgraderequest.MaxTUFFileBytes,
		MaxTotalBytes: upgraderequest.MaxTUFTotalBytes,
	}
	if st := m.state.Status(); st != nil && st.Unsigned && !st.Signed {
		base := strings.TrimSpace(os.Getenv("VARLATCH_DEV_TUF_BASE_URL"))
		if base == "" {
			// Unsigned development images without a dev TUF server skip TUF staging.
			return nil, nil
		}
		opts.RepositoryURL = base
		if rootPath := strings.TrimSpace(os.Getenv("VARLATCH_DEV_TUF_ROOT_FILE")); rootPath != "" {
			b, err := os.ReadFile(rootPath)
			if err != nil {
				return nil, fmt.Errorf("reading VARLATCH_DEV_TUF_ROOT_FILE: %w", err)
			}
			opts.AnchorRoot = b
		}
	}
	files, err := release.FetchTUFBundle(ctx, m.policy.Client(outbound.GitHub), opts)
	if err != nil && outbound.RefusalOf(err) != nil && m.onOutboundDeny != nil {
		m.onOutboundDeny()
	}
	return files, err
}

// UpgradedEvent is the audit event of an upgrade the host made (ADR-0065
// Decision 7), recorded by the release it upgraded to.
const UpgradedEvent = "installation.upgraded"

// recordUpgraded records installation.upgraded for root's journal j, once
// per journal id: when it is an upgrade's (not a rollback's), done, to this
// release (version), of this installation. The journal is root's
// (/etc/varlatch/upgrade.json, which varlatchd cannot write), so what it
// says (the releases, the binaries' SHA-256 as the signed SHA256SUMS gave
// them, the snapshot's archive, the times) is root's; there is no actor: an
// upgrade from the terminal is the host's (source host). Whether this
// journal id was recorded is read in the same write job, from the events
// themselves, so a restored database that lacks the event gets it again.
// requestID is the web request whose helper ran this journal (its status
// record names the journal id), "" for an upgrade from the terminal: then
// source is host, else web (phase 2).
func recordUpgraded(ctx context.Context, w *write.Writer, j *upgradejournal.Journal, version, installation, requestID string) (bool, error) {
	if j == nil || j.Kind != upgradejournal.Upgrade || j.State != upgradejournal.Done || j.To != version ||
		installation == "" || j.Installation != "" && j.Installation != installation {
		return false, nil
	}
	recorded := false
	err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.journalId') = ?`, UpgradedEvent, j.ID).Scan(&n); err != nil || n > 0 {
			return err
		}
		var cli, server any
		if b := j.Binaries; b != nil {
			cli, server = b.To.Varlatch, b.To.Varlatchd
		}
		orNil := func(s string) any {
			if s == "" {
				return nil
			}
			return s
		}
		meta := jsvalue.Object{
			{Key: "from", Value: j.From}, {Key: "to", Value: j.To}, {Key: "journalId", Value: j.ID},
			{Key: "varlatchSha256", Value: cli}, {Key: "varlatchdSha256", Value: server}, {Key: "snapshotArchiveId", Value: orNil(j.SnapshotArchive)},
			{Key: "startedAt", Value: orNil(j.StartedAt)}, {Key: "finishedAt", Value: orNil(j.UpdatedAt)},
		}
		meta = append(meta, sourceOf(requestID)...)
		if _, err := audit.Record(ctx, tx, audit.Event{Type: UpgradedEvent, Decision: audit.Info, Metadata: meta}); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	return recorded, err
}

// sourceOf is an event's source and request: web and its id, or host.
func sourceOf(requestID string) jsvalue.Object {
	if requestID == "" {
		return jsvalue.Object{{Key: "source", Value: "host"}, {Key: "requestId", Value: nil}}
	}
	return jsvalue.Object{{Key: "source", Value: "web"}, {Key: "requestId", Value: requestID}}
}

// recordUndone records installation.upgrade_undone for root's journal j,
// once per journal id (ADR-0065 Decision 7): an upgrade's, undone after
// it stopped varlatchd (a check failed, or a step after the stop), from
// this release (version), which serves again, of this installation. The
// reason is the journal's (the failing check), root's. An upgrade undone
// before the stop (its snapshot or upload failed) never restarted
// anything and records none.
func recordUndone(ctx context.Context, w *write.Writer, j *upgradejournal.Journal, version, installation, requestID string) (bool, error) {
	if j == nil || j.Kind != upgradejournal.Upgrade || j.State != upgradejournal.Undone || j.From != version || !j.Reached(upgradejournal.Stopping) ||
		installation == "" || j.Installation != "" && j.Installation != installation {
		return false, nil
	}
	recorded := false
	err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.journalId') = ?`, upgraderequests.UndoneEvent, j.ID).Scan(&n); err != nil || n > 0 {
			return err
		}
		meta := jsvalue.Object{{Key: "from", Value: j.From}, {Key: "to", Value: j.To}, {Key: "journalId", Value: j.ID}, {Key: "reason", Value: j.Reason}}
		meta = append(meta, sourceOf(requestID)...)
		if _, err := audit.Record(ctx, tx, audit.Event{Type: upgraderequests.UndoneEvent, Decision: audit.Info, Metadata: meta}); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	return recorded, err
}

// noteJournal records what root's journal j says ended (installation.
// upgraded on the release upgraded to, installation.upgrade_undone on the
// one it went back to), with the web request whose helper ran it, logged: a
// failure to record leaves the event to the next start.
func noteJournal(ctx context.Context, w *write.Writer, j *upgradejournal.Journal, dataDir, version, installation string, log *slog.Logger) {
	if j == nil {
		return
	}
	request := upgraderequests.RequestOf(dataDir, j.ID)
	for _, e := range []struct {
		event  string
		record func(context.Context, *write.Writer, *upgradejournal.Journal, string, string, string) (bool, error)
	}{{UpgradedEvent, recordUpgraded}, {upgraderequests.UndoneEvent, recordUndone}} {
		recorded, err := e.record(ctx, w, j, version, installation, request)
		switch {
		case err != nil:
			log.Warn("the upgrade could not be recorded in the audit log; the next start records it", "event", e.event, "journal", j.ID, "error", err)
		case recorded:
			log.Info("recorded the upgrade in the audit log", "event", e.event, "from", j.From, "to", j.To, "journal", j.ID)
		}
	}
}

// noteUpgraded is noteJournal for the journal in configDir as it is now.
func noteUpgraded(ctx context.Context, w *write.Writer, configDir, dataDir, version, installation string, log *slog.Logger) {
	j, err := readUpgrade(configDir)
	if err != nil {
		return
	}
	noteJournal(ctx, w, j, dataDir, version, installation, log)
}

// recordLauncherUpgraded records `installation.upgraded` with source "launcher"
// from the launcher-authoritative UpgradeAudit facts received over the private
// channel on TypeOpen (ADR-0076 Decision 6 step 10). Nothing is read from the
// data volume. Idempotent per operationId in the same write job.
func recordLauncherUpgraded(ctx context.Context, w *write.Writer, a *launcherchan.UpgradeAudit, version, installation string) (bool, error) {
	if a == nil || a.OperationID == "" || a.To != version || installation == "" {
		return false, nil
	}
	recorded := false
	err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.operationId') = ?`, UpgradedEvent, a.OperationID).Scan(&n); err != nil || n > 0 {
			return err
		}
		orNil := func(s string) any {
			if s == "" {
				return nil
			}
			return s
		}
		meta := jsvalue.Object{
			{Key: "source", Value: "launcher"},
			{Key: "operationId", Value: a.OperationID},
			{Key: "requestId", Value: orNil(a.RequestID)},
			{Key: "from", Value: a.From},
			{Key: "to", Value: a.To},
			{Key: "varlatchSha256", Value: orNil(a.VarlatchSHA256)},
			{Key: "varlatchdSha256", Value: orNil(a.VarlatchdSHA256)},
			{Key: "releaseJsonSha256", Value: orNil(a.ReleaseJSONSHA256)},
			{Key: "sumsSha256", Value: orNil(a.SumsSHA256)},
			{Key: "snapshotArchiveId", Value: orNil(a.SnapshotArchiveID)},
			{Key: "snapshotSha256", Value: orNil(a.SnapshotSHA256)},
			{Key: "startedAt", Value: orNil(a.StartedAt)},
			{Key: "finishedAt", Value: orNil(a.FinishedAt)},
		}
		if a.Class != "" {
			meta = append(meta, jsvalue.Member{Key: "class", Value: a.Class})
		}
		if a.AcceptVersion != "" {
			meta = append(meta, jsvalue.Member{Key: "acceptVersion", Value: a.AcceptVersion})
		}
		if a.AcceptUsedAt != "" {
			meta = append(meta, jsvalue.Member{Key: "acceptUsedAt", Value: a.AcceptUsedAt})
		}
		if a.FloorBefore != "" {
			meta = append(meta, jsvalue.Member{Key: "floorBefore", Value: a.FloorBefore})
		}
		if a.FloorAfter != "" {
			meta = append(meta, jsvalue.Member{Key: "floorAfter", Value: a.FloorAfter})
		}
		if _, err := audit.Record(ctx, tx, audit.Event{Type: UpgradedEvent, Decision: audit.Info, Metadata: meta}); err != nil {
			return err
		}
		if a.FloorAfter != "" && a.FloorBefore != "" {
			if cmp, ok := release.CompareVersions(a.FloorAfter, a.FloorBefore); ok && cmp > 0 {
				var fn int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event_type = ? AND json_extract(metadata, '$.operationId') = ?`, upgraderequests.SecurityFloorRaisedEvent, a.OperationID).Scan(&fn); err != nil {
					return err
				}
				if fn == 0 {
					floorMeta := jsvalue.Object{
						{Key: "source", Value: "launcher"},
						{Key: "operationId", Value: a.OperationID},
						{Key: "requestId", Value: orNil(a.RequestID)},
						{Key: "from", Value: a.FloorBefore},
						{Key: "to", Value: a.FloorAfter},
						{Key: "release", Value: a.To},
					}
					if _, err := audit.Record(ctx, tx, audit.Event{Type: upgraderequests.SecurityFloorRaisedEvent, Decision: audit.Info, Metadata: floorMeta}); err != nil {
						return err
					}
				}
			}
		}
		recorded = true
		return nil
	})
	return recorded, err
}

func noteLauncherUpgraded(ctx context.Context, w *write.Writer, a *launcherchan.UpgradeAudit, version, installation string, log *slog.Logger) {
	if a == nil || w == nil {
		return
	}
	recorded, err := recordLauncherUpgraded(ctx, w, a, version, installation)
	switch {
	case err != nil:
		log.Warn("the launcher upgrade could not be recorded in the audit log; the next start records it", "event", UpgradedEvent, "operationId", a.OperationID, "error", err)
	case recorded:
		log.Info("recorded the launcher upgrade in the audit log", "event", UpgradedEvent, "from", a.From, "to", a.To, "operationId", a.OperationID)
	}
}

const migrationRollbackWindow = 30 * 24 * time.Hour

// readMigrationWindowOpen reports whether <dataDir>/migration.json shows an
// open migration rollback window (matching the container launcher's check).
func readMigrationWindowOpen(dataDir string, now time.Time) (bool, error) {
	const maxMigrationJournalBytes = 256 << 10
	f, err := os.Open(filepath.Join(dataDir, "migration.json"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxMigrationJournalBytes+1))
	if err != nil {
		return false, err
	}
	if len(raw) > maxMigrationJournalBytes {
		return false, fmt.Errorf("migration.json exceeds %d bytes", maxMigrationJournalBytes)
	}
	var mj struct {
		Format      int    `json:"format"`
		ID          string `json:"id"`
		Phase       string `json:"phase"`
		WindowEnded *struct {
			Release string `json:"release"`
			At      string `json:"at"`
		} `json:"windowEnded,omitempty"`
		History []struct {
			Phase string `json:"phase"`
			At    string `json:"at"`
		} `json:"history,omitempty"`
	}
	if err := json.Unmarshal(raw, &mj); err != nil || mj.Format != 1 || mj.Phase == "" {
		return false, fmt.Errorf("malformed migration.json")
	}
	if mj.Phase == "finished" || mj.WindowEnded != nil {
		return false, nil
	}
	if mj.Phase != "open" {
		return false, nil
	}
	for _, s := range mj.History {
		if s.Phase == "switched" {
			t, err := time.Parse(time.RFC3339Nano, s.At)
			if err != nil {
				return false, fmt.Errorf("migration.json switched timestamp invalid: %w", err)
			}
			return now.Sub(t) <= migrationRollbackWindow, nil
		}
	}
	return false, fmt.Errorf("migration.json missing switched timestamp")
}
