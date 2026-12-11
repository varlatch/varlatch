// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// The hosted progress record ("Local state"): one per archive and hosted
// destination, backups/<archive id>.hosted-<identityKey>.json, the service
// user's, 0600, never sent. It holds no URL and no credential. Its name does
// not match the status records' pattern, so ReadStatus, retain and older
// releases ignore it.

// The states. queued (local only), accepted, uploaded and pending are v1's
// way to delivered or abandoned; the others end a record locally.
const (
	StateQueued        = "queued"
	StateAccepted      = "accepted"
	StateUploaded      = "uploaded"
	StatePending       = "pending"
	StateDelivered     = "delivered"
	StateAbandoned     = "abandoned"
	StateSkipped       = "skipped"
	StateRefused       = "refused"
	StateEvicted       = "evicted"
	StateUnpaired      = "unpaired"
	StateLostLocally   = "lost-locally"
	StateLostAtService = "lost-at-service"
)

var states = []string{StateQueued, StateAccepted, StateUploaded, StatePending, StateDelivered, StateAbandoned, StateSkipped, StateRefused, StateEvicted, StateUnpaired, StateLostLocally, StateLostAtService}

// Priorities ("Operator priority").
const (
	Operator = "operator"
	Routine  = "routine"
)

// Operation names an operation whose outcome depends on this archive's
// hosted copy: while it is set the archive is held in every state.
type Operation struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Announce is the current announcement attempt: its announceId, noted
// (Sent) before it goes out, and whether an answer was recorded. Sent and
// not Answered is an unreconciled announcement: the service may have
// accepted it, or may still. WaitedMs is varlatchd's running time since
// the send (its monotonic clock, never the wall clock).
type Announce struct {
	ID       string `json:"id"`
	Sent     bool   `json:"sent"`
	Answered bool   `json:"answered"`
	WaitedMs int64  `json:"waitedMs"`
}

// Uploaded is the host's own observation of its upload: its clock when
// the storage PUT succeeded, and the version that PUT returned.
type Uploaded struct {
	VersionID string `json:"versionId"`
	At        string `json:"at"`
}

// Confirmed is what the service confirmed, and the host's clock when the
// confirmation arrived (health and staleness go by the latter).
type Confirmed struct {
	VersionID   string `json:"versionId"`
	RetainUntil string `json:"retainUntil"`
	DeliveredAt string `json:"deliveredAt"`
	ConfirmedAt string `json:"confirmedAt"`
}

// RemoteCheck is a retrieval and restore check of this destination's copy
// ("Provenance"): the exact version and the SHA-256 it checked.
type RemoteCheck struct {
	VersionID     string `json:"versionId"`
	SHA256        string `json:"sha256"`
	Integrity     bool   `json:"integrity"`
	Compatibility bool   `json:"compatibility"`
	KeyMatch      bool   `json:"keyMatch"`
	TargetRelease string `json:"targetRelease"`
	CheckedAt     string `json:"checkedAt"`
	// Source is "credential-file" (a token or key given at invocation) or
	// "supplied-credential" (the web upgrade's).
	Source    string `json:"source"`
	RequestID string `json:"requestId,omitempty"`
}

// Passed is whether every part of the check passed.
func (r *RemoteCheck) Passed() bool { return r != nil && r.Integrity && r.Compatibility && r.KeyMatch }

// Progress is the record.
type Progress struct {
	ArchiveID       string `json:"archiveId"`
	Endpoint        string `json:"endpoint"`
	InstallationRef string `json:"installationRef"`
	// CreatedAt is the archive's, for newest-first.
	CreatedAt string `json:"createdAt"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	MD5       string `json:"md5"`
	State     string `json:"state"`
	// Prior is an unpaired record's state before, restored by a re-pair of
	// the same slot.
	Prior     string     `json:"prior,omitempty"`
	Priority  string     `json:"priority"`
	Operation *Operation `json:"operation,omitempty"`
	Announce  *Announce  `json:"announce,omitempty"`
	// AcceptedAt is the service's clock when it accepted the archive, as
	// varlatchd estimates it from the answers' Date header (the daily cap's
	// reservation counts it in the service's time).
	AcceptedAt        string `json:"acceptedAt,omitempty"`
	RetryWindowEndsAt string `json:"retryWindowEndsAt,omitempty"`
	// PutStarted is the announceId of the accepted attempt whose storage PUT
	// may have started: noted before the PUT goes out, cleared by its version
	// or by the service's answer (a failed PUT's only by an answer that
	// settles it: pending keeps it, with LastError, so upload-again still
	// takes the failed upload's backoff). While it is set the storage may
	// hold the bytes (a crash, or a lost or proxied answer, after the storage
	// stored them), so the next step is a complete without a version (v1's
	// crash-recovery order); only upload-again leads to another PUT.
	PutStarted string     `json:"putStarted,omitempty"`
	Uploaded   *Uploaded  `json:"uploaded,omitempty"`
	Attempts   int        `json:"attempts"`
	LastError  string     `json:"lastError,omitempty"`
	Confirmed  *Confirmed `json:"confirmed,omitempty"`
	// RowAnnounceID is the announceId of the announcement that created the
	// service's row, as the service answered it (diagnosis only).
	RowAnnounceID string `json:"rowAnnounceId,omitempty"`
	Reported      bool   `json:"reported,omitempty"`
	// Recheck asks the follow-up to ask the service again about a
	// delivered archive (after a re-pair).
	Recheck bool `json:"recheck,omitempty"`
	// RetryAt is the host's clock when the record is next due (a service's
	// hint or a backoff), so a restart keeps it.
	RetryAt string       `json:"retryAt,omitempty"`
	Remote  *RemoteCheck `json:"remote,omitempty"`
	// Warning says why a record ended locally (refused, evicted, lost).
	Warning string `json:"warning,omitempty"`
}

// Unreconciled is whether an announcement went out with no answer
// recorded.
func (p *Progress) Unreconciled() bool {
	return p.Announce != nil && p.Announce.Sent && !p.Announce.Answered
}

// Held is whether the archive is held on the host beyond backup_keep ("Local
// retention"): its delivery is under way, an operation depends on it, or a
// re-pair asked the service again about its delivery and the answer is not in
// (the service may no longer have it, and this host's copy is then the only
// one). varlatchd counts a recheck only while its destination is selected
// (server/backups, holdsByArchive).
func (p *Progress) Held() bool {
	return p.Operation != nil || p.Recheck || slices.Contains([]string{StateQueued, StateAccepted, StateUploaded, StatePending}, p.State)
}

// Protected is whether the archive may never be evicted: accepted,
// uploaded or pending, unreconciled, an operation depends on it, its
// delivery awaits a recheck, or its delivery is under way with its size
// and SHA-256 not yet recorded (a run stopped between the record and the
// hash; the follow-up hashes it).
func (p *Progress) Protected() bool {
	return p.Operation != nil || p.Recheck || p.Unreconciled() || slices.Contains([]string{StateAccepted, StateUploaded, StatePending}, p.State) ||
		p.Underway() && !p.Hashed()
}

// Hashed is whether the archive's size, SHA-256 and MD5 are recorded.
func (p *Progress) Hashed() bool {
	return p.Size > 0 && len(p.SHA256) == 64 && p.MD5 != ""
}

// Underway is whether the delivery is still to be settled.
func (p *Progress) Underway() bool {
	return slices.Contains([]string{StateQueued, StateAccepted, StateUploaded, StatePending}, p.State)
}

// Identity is the record's destination identity key.
func (p *Progress) Identity() string { return backup.IdentityKey(p.Endpoint, p.InstallationRef) }

var progressName = regexp.MustCompile(`^([a-f0-9-]{36})\.hosted-([a-f0-9]{16})\.json$`)

// ProgressPath is the record's file in the backups directory.
func ProgressPath(backups, archiveID, identityKey string) string {
	return filepath.Join(backups, archiveID+".hosted-"+identityKey+".json")
}

// maxProgressBytes bounds a record's read.
const maxProgressBytes = 16 << 10

// ReadProgress reads the record at path; nil when there is none. It is
// read as a trusted record (backup.ReadTrustedFile): never through a link,
// never waiting on a pipe, a regular file of this user's (or root's)
// writable by no one else, and bounded before it is read.
func ReadProgress(path string) (*Progress, error) { return readProgress(path, -1) }

// readProgress is ReadProgress that also takes a record owned by service
// (-1: none): status and doctor, run as root, read the service account's
// records so (backup.ReadServiceFile).
func readProgress(path string, service int) (*Progress, error) {
	raw, err := backup.ReadServiceFile(path, maxProgressBytes, service)
	if err != nil {
		return nil, fmt.Errorf("the hosted progress record %s cannot be read: %w", filepath.Base(path), err)
	}
	if raw == nil {
		return nil, nil
	}
	var p Progress
	if err := decodeStrictFile(raw, &p); err != nil || !uuidPattern.MatchString(p.ArchiveID) || !slices.Contains(states, p.State) {
		return nil, fmt.Errorf("the hosted progress record %s is not valid", filepath.Base(path))
	}
	return &p, nil
}

// SaveProgress writes the record durably (0600).
func SaveProgress(backups string, p *Progress) error {
	if !uuidPattern.MatchString(p.ArchiveID) {
		return errors.New("hosted: an invalid archive ID")
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return writeSynced(ProgressPath(backups, p.ArchiveID, p.Identity()), b, 0o600, -1)
}

// ListProgress reads every record in the backups directory, of the
// identity key when it is not "". A record that cannot be read, and
// anything else under a record's name (a link, a pipe, a directory), is
// returned in bad, by file name: never skipped, so retention holds its
// archive.
func ListProgress(backups, identityKey string) (records []*Progress, bad []string, err error) {
	return listProgress(backups, identityKey, -1)
}

func listProgress(backups, identityKey string, service int) (records []*Progress, bad []string, err error) {
	entries, err := os.ReadDir(backups)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		m := progressName.FindStringSubmatch(e.Name())
		if m == nil || identityKey != "" && m[2] != identityKey {
			continue
		}
		if !e.Type().IsRegular() {
			bad = append(bad, e.Name())
			continue
		}
		p, err := readProgress(filepath.Join(backups, e.Name()), service)
		if err != nil || p == nil || p.ArchiveID != m[1] || p.Identity() != m[2] {
			bad = append(bad, e.Name())
			continue
		}
		records = append(records, p)
	}
	slices.SortStableFunc(records, func(a, b *Progress) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	return records, bad, nil
}

// StatusAdjust is the hosted delivery that status shows for the hosted
// destination name (identityKey), from its progress records only: an archive
// whose record is delivered and confirmed shows a delivery to it (added when
// named and the status record caches none), and any other (no record, one
// that cannot be read, one still under way or ended, lost at the service
// included) shows none. A status record's own delivery to that destination is
// ignored: it is kept for older readers only. A delivery to another
// destination is left as it is. When the records cannot be listed, no
// delivery to it shows.
func StatusAdjust(backups, name, identityKey string) func(*backup.StatusRecord) {
	v := readDeliveries(backups, -1)
	return func(r *backup.StatusRecord) {
		if r.Delivery != nil && r.Delivery.Destination != name {
			return
		}
		v.adjust(r, name, identityKey, true)
	}
}

// deliveries is what the progress records say of the hosted deliveries:
// the confirmed ones, by identity key and archive, and the archives with
// a record lost at the service.
type deliveries struct {
	listed    bool
	confirmed map[string]map[string]*Confirmed
	lost      map[string]bool
}

func readDeliveries(backups string, service int) deliveries {
	v := deliveries{confirmed: map[string]map[string]*Confirmed{}, lost: map[string]bool{}}
	records, _, err := listProgress(backups, "", service)
	if err != nil {
		return v
	}
	v.listed = true
	for _, p := range records {
		switch {
		case p.State == StateDelivered && p.Confirmed != nil:
			if v.confirmed[p.Identity()] == nil {
				v.confirmed[p.Identity()] = map[string]*Confirmed{}
			}
			v.confirmed[p.Identity()][p.ArchiveID] = p.Confirmed
		case p.State == StateLostAtService:
			v.lost[p.ArchiveID] = true
		}
	}
	return v
}

// adjust sets r's delivery to the hosted destination name (identityKey),
// whose delivery r has or none: one only when its record is delivered and
// confirmed; add is whether a confirmed one the status record does not
// cache is shown (the named destination's).
func (v deliveries) adjust(r *backup.StatusRecord, name, identityKey string, add bool) {
	c, ok := v.confirmed[identityKey][r.ArchiveID]
	switch {
	case !ok:
		r.Delivery = nil
	case r.Delivery == nil && add:
		r.Delivery = &backup.Delivery{Destination: name, UploadedAt: c.ConfirmedAt}
	}
}

// NamedStatusAdjust is the hosted deliveries status and doctor show, each
// destination's from its own progress records, whatever the status records
// cache: a cached delivery to any hosted entry of the destinations file
// stands only when that entry's record is delivered and confirmed, and the
// named entry, when hosted, shows a confirmed delivery the cache lacks. A
// hosted entry that cannot be read shows no delivery to it; another entry's
// (a bucket's) is left as it is. One entry that cannot be read never stops
// the others' from being derived. When the destinations file cannot be read,
// an archive with a record lost at the service shows no delivery at all (it
// may be the hosted one's). The records are read as the service account's too
// (DirOwner of the backups directory), so root's doctor reads them.
func NamedStatusAdjust(dataDir, destinationsFile, name string) func(*backup.StatusRecord) {
	backups := filepath.Join(dataDir, "backups")
	v := readDeliveries(backups, backup.DirOwner(backups))
	var f *backup.Destinations
	if destinationsFile != "" {
		f, _ = backup.ReadDestinations(destinationsFile)
	}
	type entry struct {
		key   string
		valid bool
	}
	entries := map[string]entry{}
	if f != nil {
		for _, n := range f.Names() {
			if !f.IsHosted(n) {
				continue
			}
			h, err := f.Hosted(n)
			entries[n] = entry{key: h.IdentityKey(), valid: err == nil}
		}
	}
	return func(r *backup.StatusRecord) {
		if r.Delivery == nil {
			if e, ok := entries[name]; ok && e.valid {
				v.adjust(r, name, e.key, true)
			}
			return
		}
		e, hostedEntry := entries[r.Delivery.Destination]
		switch {
		case hostedEntry && e.valid:
			v.adjust(r, r.Delivery.Destination, e.key, false)
		case hostedEntry:
			// An entry that cannot be read: no delivery to it on a guess.
			r.Delivery = nil
		case f == nil && v.lost[r.ArchiveID]:
			// No destinations file to tell whether this names a hosted
			// destination: one lost at the service shows none.
			r.Delivery = nil
		}
	}
}

// LostWarnings are status's warnings of every hosted delivery lost at the
// service: the archive has no hosted copy, and none on this host. Each record
// is named by its destination in the destinations file, or by its identity
// key when no entry there has it. Records that cannot be read are warned of
// too: whether they say a delivery was lost is unknown. As NamedStatusAdjust,
// the records are read as the service account's too.
func LostWarnings(dataDir, destinationsFile string) []string {
	backups := filepath.Join(dataDir, "backups")
	records, bad, err := listProgress(backups, "", backup.DirOwner(backups))
	if err != nil {
		return []string{"the hosted progress records cannot be read: whether a hosted delivery was lost is unknown"}
	}
	names := hostedNames(destinationsFile)
	var out []string
	for _, p := range records {
		if p.State != StateLostAtService {
			continue
		}
		out = append(out, fmt.Sprintf("Archive %s has no hosted copy at %s: the service no longer has it, and it is not on this host", p.ArchiveID, names.of(p)))
	}
	if w := unreadable(bad); w != "" {
		out = append(out, w)
	}
	return out
}

// unreadable is the warning of the progress records that cannot be read
// (their archives are held), "" when there is none.
func unreadable(bad []string) string {
	switch len(bad) {
	case 0:
		return ""
	case 1:
		return "1 hosted progress record cannot be read (" + bad[0] + "): its archive is held, and whether its delivery was lost is unknown"
	}
	return fmt.Sprintf("%d hosted progress records cannot be read (%s): their archives are held, and whether their deliveries were lost is unknown", len(bad), strings.Join(bad, ", "))
}

// names are the hosted entries of a destinations file, by identity key.
type names map[string]string

func hostedNames(destinationsFile string) names {
	out := names{}
	if destinationsFile == "" {
		return out
	}
	f, err := backup.ReadDestinations(destinationsFile)
	if err != nil {
		return out
	}
	for _, n := range f.Names() {
		if h, err := f.Hosted(n); err == nil && f.IsHosted(n) {
			out[h.IdentityKey()] = n
		}
	}
	return out
}

// of is p's destination: its entry's name, or its identity key.
func (n names) of(p *Progress) string {
	if dest := n[p.Identity()]; dest != "" {
		return dest
	}
	return "the hosted destination " + p.Identity()
}

// Findings are what doctor says of the hosted deliveries beyond each
// archive's own: Problems fail its backups check, Warnings are shown and fail
// nothing.
type Findings struct {
	Problems []string
	Warnings []string
}

// DoctorFindings are doctor's findings, from the progress
// records read as the service account's too, the destinations file and the
// selection of named in it, and the detach record in stateDir
// (varlatchd.conf's directory):
//
//   - an archive lost at the service is a problem only when the
//     destination is selected and no newer archive of it has a copy, a
//     confirmed hosted one or one on this host: the destination's newest
//     copy is gone. One a newer archive's copy stands in for is a warning,
//     and the older losses of a destination are one warning;
//   - losses at destinations not selected now (another entry named,
//     removed, or unpaired) are one warning, never a problem;
//   - records that cannot be read are a warning (their archives are
//     held);
//   - an unfinished unpair is a problem, with the command that finishes
//     it.
//
// When the selection cannot be read, every destination counts as
// selected: a loss is never played down on a guess.
func DoctorFindings(dataDir, destinationsFile, named, stateDir string) Findings {
	var out Findings
	if p := UnfinishedUnpair(stateDir); p != "" {
		out.Problems = append(out.Problems, p)
	}
	backups := filepath.Join(dataDir, "backups")
	records, bad, err := listProgress(backups, "", backup.DirOwner(backups))
	if err != nil {
		out.Problems = append(out.Problems, "the hosted progress records cannot be read: whether a hosted delivery was lost is unknown")
		return out
	}
	if w := unreadable(bad); w != "" {
		out.Warnings = append(out.Warnings, w)
	}
	selected, known := selectedKeys(destinationsFile, named, stateDir)
	names := hostedNames(destinationsFile)
	// Newest first (listProgress), per destination.
	byDest := map[string][]*Progress{}
	var order []string
	for _, p := range records {
		k := p.Identity()
		if byDest[k] == nil {
			order = append(order, k)
		}
		byDest[k] = append(byDest[k], p)
	}
	var elsewhere []*Progress
	for _, k := range order {
		var lost []*Progress
		covered := false // a newer archive of the destination has a copy
		failed := false
		for _, p := range byDest[k] {
			if p.State != StateLostAtService {
				covered = covered || p.State == StateDelivered && p.Confirmed != nil || present(filepath.Join(backups, p.ArchiveID+".vltbak"))
				continue
			}
			if known && !selected[k] {
				elsewhere = append(elsewhere, p)
				continue
			}
			if len(lost) == 0 && !covered {
				failed = true
				out.Problems = append(out.Problems, fmt.Sprintf("Archive %s has no hosted copy at %s: the service no longer has it, it is not on this host, and no newer archive of that destination is delivered or on this host",
					p.ArchiveID, names.of(p)))
			}
			lost = append(lost, p)
		}
		older := lost
		if failed {
			older = lost[1:]
		}
		switch {
		case len(older) == 0:
		case failed && len(older) == 1:
			out.Warnings = append(out.Warnings, fmt.Sprintf("1 older archive has no hosted copy at %s (%s)", names.of(older[0]), older[0].ArchiveID))
		case failed:
			out.Warnings = append(out.Warnings, fmt.Sprintf("%d older archives have no hosted copy at %s (the newest %s)", len(older), names.of(older[0]), older[0].ArchiveID))
		case len(older) == 1:
			out.Warnings = append(out.Warnings, fmt.Sprintf("Archive %s has no hosted copy at %s: the service no longer has it, and it is not on this host; a newer archive of that destination is delivered or on this host",
				older[0].ArchiveID, names.of(older[0])))
		default:
			out.Warnings = append(out.Warnings, fmt.Sprintf("%d archives have no hosted copy at %s (the newest %s): the service no longer has them, and they are not on this host; a newer archive of that destination is delivered or on this host",
				len(older), names.of(older[0]), older[0].ArchiveID))
		}
	}
	if len(elsewhere) > 0 {
		var dests []string
		for _, p := range elsewhere {
			if d := names.of(p); !slices.Contains(dests, d) {
				dests = append(dests, d)
			}
		}
		if len(elsewhere) == 1 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("1 archive has no hosted copy at a hosted destination not selected now (%s): the service no longer has it, and it is not on this host",
				strings.Join(dests, ", ")))
		} else {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%d archives have no hosted copy at hosted destinations not selected now (%s): the service no longer has them, and they are not on this host",
				len(elsewhere), strings.Join(dests, ", ")))
		}
	}
	return out
}

// selectedKeys are the identity keys of the hosted destinations a run
// delivers to now (backup.ReadSelection: the named entry when hosted, and
// the additional one, neither when an unpair detached it); known is false
// when the selection cannot be read.
func selectedKeys(destinationsFile, named, stateDir string) (map[string]bool, bool) {
	out := map[string]bool{}
	if destinationsFile == "" {
		return out, true
	}
	sel, err := backup.ReadSelection(destinationsFile, named, stateDir)
	if err != nil {
		return nil, false
	}
	for _, h := range []*backup.HostedDestination{sel.Hosted, sel.Additional} {
		if h != nil {
			out[h.IdentityKey()] = true
		}
	}
	return out, true
}

// present is whether path is a regular file (never followed through a
// link).
func present(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// UnfinishedUnpair is the warning of an unpair that stopped before its
// end: its detach record is still in stateDir (varlatchd.conf's directory), so the destination
// is deselected and nothing is delivered to it, but what the unpair
// removes may still be there. "" when there is none; a record that
// cannot be read is said so.
func UnfinishedUnpair(stateDir string) string {
	if stateDir == "" {
		return ""
	}
	r, err := backup.ReadDetach(stateDir)
	switch {
	case err != nil:
		return "whether an unpair is unfinished is unknown: " + err.Error()
	case r == nil:
		return ""
	}
	return fmt.Sprintf("the unpair of the hosted destination %s is unfinished (or still running): nothing is delivered to it, and its entry and Delivery Credential file may still be there; run sudo varlatch admin backup unpair --name %s to finish it", r.Name, r.Name)
}
