// SPDX-License-Identifier: Apache-2.0

package upgraderequest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
)

// PlanFile is the plan of several upgrades that one approval covers
// (ADR-0080 Decision 3), in the upgrade-request directory. varlatchd alone
// writes and reads it: the launcher sees one ordinary request per step. It
// is a file, not a row, so that a restore of the database brings none back;
// the restore removes it too.
const PlanFile = "plan.json"

// The bounds of one approval.
const (
	MaxPlanSteps = 10
	PlanLifetime = 2 * time.Hour
	planFormat   = 1
	maxDetail    = 500
)

// How a plan ended.
const (
	PlanDone      = "done"
	PlanCancelled = "cancelled"
	PlanExpired   = "expired"
	PlanStopped   = "stopped"
)

var (
	planIDPattern     = regexp.MustCompile(`^upl_[a-z2-7]{26}$`)
	planReasonPattern = regexp.MustCompile(`^[a-z][a-z-]{0,39}$`)
)

// ValidPlanID is whether id can be a plan's id.
func ValidPlanID(id string) bool { return planIDPattern.MatchString(id) }

// PlanStep is one upgrade of a plan: the release, the SHA-256 of its signed
// SHA256SUMS, and the id of its request, fixed when the plan is made, so
// that a step filed again after a crash is the same request.
type PlanStep struct {
	Version    string `json:"version"`
	SumsSHA256 string `json:"sumsSha256"`
	RequestID  string `json:"requestId"`
}

// Plan is the file.
type Plan struct {
	Format               int        `json:"format"`
	ID                   string     `json:"id"`
	From                 string     `json:"from"`
	Steps                []PlanStep `json:"steps"`
	RequestedBy          string     `json:"requestedBy"`
	WithoutOffsiteBackup bool       `json:"withoutOffsiteBackup"`
	RequestedAt          string     `json:"requestedAt"`
	ExpiresAt            string     `json:"expiresAt"`

	// Ended is how it ended, "" while it is active; then Reason and Detail
	// say why it stopped and Reached how many steps were done.
	Ended   string `json:"ended,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Reached int    `json:"reached,omitempty"`
	EndedAt string `json:"endedAt,omitempty"`
}

// NewPlan is a plan of steps from the release from, by the identity, now,
// with a fresh request id for each step.
func NewPlan(id, from string, steps []release.PathStep, identityID string, withoutOffsite bool, now time.Time) (Plan, error) {
	p := Plan{Format: planFormat, ID: id, From: from, RequestedBy: identityID, WithoutOffsiteBackup: withoutOffsite,
		RequestedAt: now.UTC().Format(TimeLayout), ExpiresAt: now.Add(PlanLifetime).UTC().Format(TimeLayout)}
	for _, s := range steps {
		var b [17]byte
		if _, err := rand.Read(b[:]); err != nil {
			return Plan{}, err
		}
		p.Steps = append(p.Steps, PlanStep{Version: s.Version, SumsSHA256: s.SumsSHA256,
			RequestID: "upr_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))[:26]})
	}
	return p, p.Check()
}

// Check is the plan's schema.
func (p Plan) Check() error {
	if p.Format != planFormat || !ValidPlanID(p.ID) || !identityIDPattern.MatchString(p.RequestedBy) || !release.ValidVersion(p.From) {
		return errors.New("upgrade plan: a format, an id, an identity or a version that is not one")
	}
	if len(p.Steps) < 2 || len(p.Steps) > MaxPlanSteps {
		return fmt.Errorf("upgrade plan: %d steps, not 2 to %d", len(p.Steps), MaxPlanSteps)
	}
	at, ids := p.From, map[string]bool{}
	for _, s := range p.Steps {
		if !release.ValidVersion(s.Version) || !release.ValidSumsSHA256(s.SumsSHA256) || !ValidRequestID(s.RequestID) || ids[s.RequestID] {
			return errors.New("upgrade plan: a step that is not one")
		}
		if order, ok := release.CompareVersions(at, s.Version); !ok || order >= 0 {
			return fmt.Errorf("upgrade plan: %s is not newer than %s", s.Version, at)
		}
		at, ids[s.RequestID] = s.Version, true
	}
	made, err1 := time.Parse(TimeLayout, p.RequestedAt)
	until, err2 := time.Parse(TimeLayout, p.ExpiresAt)
	if err1 != nil || err2 != nil || !until.After(made) || until.Sub(made) > PlanLifetime {
		return errors.New("upgrade plan: its times are not a plan's")
	}
	if p.Ended == "" {
		if p.Reason != "" || p.Detail != "" || p.Reached != 0 || p.EndedAt != "" {
			return errors.New("upgrade plan: active, with an end")
		}
		return nil
	}
	if !slices.Contains([]string{PlanDone, PlanCancelled, PlanExpired, PlanStopped}, p.Ended) || p.Reason != "" && !planReasonPattern.MatchString(p.Reason) || p.Reached < 0 || p.Reached > len(p.Steps) {
		return errors.New("upgrade plan: an end that is not one")
	}
	if _, err := time.Parse(TimeLayout, p.EndedAt); err != nil {
		return errors.New("upgrade plan: no time of its end")
	}
	return nil
}

// Requested is when the plan was made.
func (p Plan) Requested() time.Time {
	t, _ := time.Parse(TimeLayout, p.RequestedAt)
	return t
}

// Current is whether a step may be filed at now: not expired, and not made
// later than now and MaxSkew.
func (p Plan) Current(now time.Time) bool {
	until, err := time.Parse(TimeLayout, p.ExpiresAt)
	return err == nil && now.Before(until) && !p.Requested().After(now.Add(MaxSkew))
}

// End is p, ended.
func (p Plan) End(how, reason, detail string, reached int, now time.Time) Plan {
	if r := []rune(detail); len(r) > maxDetail {
		detail = string(r[:maxDetail]) + "…"
	}
	p.Ended, p.Reason, p.Detail, p.Reached, p.EndedAt = how, reason, detail, reached, now.UTC().Format(TimeLayout)
	return p
}

// At is how many steps lead to the release running, -1 when the plan does
// not go through it.
func (p Plan) At(running string) int {
	if running == p.From {
		return 0
	}
	if i := p.Step(func(s PlanStep) bool { return s.Version == running }); i >= 0 {
		return i + 1
	}
	return -1
}

// Step is the index of the step that is, -1 for none.
func (p Plan) Step(is func(PlanStep) bool) int { return slices.IndexFunc(p.Steps, is) }

// Digest is the SHA-256 of what was approved, the plan without its end: the
// audit event of the approval names it, and a file that says something else
// is not the approved plan.
func (p Plan) Digest() string {
	p.Ended, p.Reason, p.Detail, p.Reached, p.EndedAt = "", "", "", 0, ""
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// maxPlanBytes bounds the file.
const maxPlanBytes = 16 << 10

// WritePlan writes p in dataDir, whole and durably, over the one there.
func WritePlan(dataDir string, p Plan) error {
	if err := p.Check(); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := MakeDir(dataDir); err != nil {
		return err
	}
	if err := release.WriteDurably(filepath.Join(dataDir, Dir, PlanFile), append(b, '\n'), 0o600); err != nil && !errors.Is(err, release.ErrNotDurable) {
		return err
	}
	return nil
}

// ReadPlan reads dataDir's plan, ended or not: nil when there is none.
func ReadPlan(dataDir string) (*Plan, error) {
	if err := checkDirToRead(dataDir); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, Dir, PlanFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPlanBytes {
		return nil, fmt.Errorf("%s: not a file of at most %d bytes", PlanFile, maxPlanBytes)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := strictObject(b, &p, []string{"format", "id", "from", "steps", "requestedBy", "withoutOffsiteBackup", "requestedAt", "expiresAt"}); err != nil {
		return nil, fmt.Errorf("%s: %w", PlanFile, err)
	}
	if err := p.Check(); err != nil {
		return nil, err
	}
	return &p, nil
}

// RemovePlan removes dataDir's plan, whatever it holds, durably: once it
// returns nil, no crash brings the plan back.
func RemovePlan(dataDir string) error {
	if err := CheckDir(dataDir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	dir := filepath.Join(dataDir, Dir)
	if err := os.Remove(filepath.Join(dir, PlanFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return release.SyncDir(dir)
}
