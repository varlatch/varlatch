// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/varlatch/varlatch/go/lib/backup"
)

var (
	// ErrFailedChain reports that a restore attempted to use post-base segments
	// (seq > 0) of a chain marked failed by a newer authenticated base's
	// failedChainId (ADR-0075 Decision 8). Only seq 0 (the base) is eligible.
	ErrFailedChain = errors.New("replica: chain marked failed; only its base is eligible")

	// ErrResumeMismatch reports that a restore retry does not match the
	// RestoreID and authenticated tip WireSHA256 bound in its ResumeToken.
	ErrResumeMismatch = errors.New("replica: restore resume token mismatch")

	// ErrNoCommonHistory reports that verified copies across different chains or
	// archives mix an empty audit table ({0, ""}) with a non-empty audit table
	// without authenticated failedChainId lineage, so automatic selection cannot
	// prove common history and the operator must pick explicitly.
	ErrNoCommonHistory = errors.New("replica: copies have no common audit history")
)

// CopyKind identifies whether a restore candidate is a verified replica chain
// or a verified full backup archive.
type CopyKind uint8

const (
	CopyReplica CopyKind = 1
	CopyArchive CopyKind = 2
)

func (k CopyKind) String() string {
	if k == CopyReplica {
		return "replica"
	}
	if k == CopyArchive {
		return "archive"
	}
	return fmt.Sprintf("unknown(%d)", k)
}

// CopyCandidate is one fully verified replica chain or archive eligible for
// ADR-0075 Decision 9 restore selection. HostTime is display-only and is never
// used to order or choose copies. IsCurrent is a caller hint used only to break
// ties between different replica chains at equal AuditPosition and StateDigest.
type CopyCandidate struct {
	Kind           CopyKind
	InstallationID string
	ChainID        ChainID
	LastSeq        uint64
	ArchiveID      string
	RestoreID      string
	WireSHA256     Digest
	StateDigest    Digest
	AuditPosition  AuditPosition
	HostTime       string
	IsCurrent      bool
	FailedChainID  *ChainID
}

// CandidateFromTip converts a verified TipSummary into a CopyCandidate.
func CandidateFromTip(tip TipSummary, isCurrent bool) CopyCandidate {
	return CopyCandidate{
		Kind: CopyReplica, InstallationID: tip.InstallationID, ChainID: tip.ChainID,
		LastSeq: tip.LastSeq, RestoreID: tip.RestoreID, WireSHA256: tip.WireSHA256,
		StateDigest: tip.StateDigest, AuditPosition: tip.AuditPosition,
		HostTime: tip.HostTime, IsCurrent: isCurrent,
		FailedChainID: cloneChainIDPtr(tip.FailedChainID),
	}
}

func (c CopyCandidate) clone() CopyCandidate {
	cp := c
	cp.FailedChainID = cloneChainIDPtr(c.FailedChainID)
	return cp
}

// HistoryLookup queries a verified copy's audit log for the event ID at
// eventOrder (1-based), returning (eventID, true, nil) when found or
// ("", false, nil) when absent.
type HistoryLookup func(candidate CopyCandidate, eventOrder int64) (eventID string, found bool, err error)

// SelectionOutcome classifies the result of SelectRestoreCopy.
type SelectionOutcome uint8

const (
	OutcomeNone SelectionOutcome = iota
	OutcomeChosen
	OutcomeDiverged
	OutcomeForked
)

var outcomeNames = [...]string{OutcomeNone: "none", OutcomeChosen: "chosen", OutcomeDiverged: "diverged", OutcomeForked: "forked"}

func (o SelectionOutcome) String() string {
	if int(o) < len(outcomeNames) {
		return outcomeNames[o]
	}
	return fmt.Sprintf("unknown(%d)", o)
}

// SelectOptions configures SelectRestoreCopy.
type SelectOptions struct {
	// ForkState reflects the cloud slot's fork flag (ADR-0075 Decision 6). When
	// true and at least one candidate exists, SelectRestoreCopy refuses to pick
	// silently and returns OutcomeForked.
	ForkState bool
	// FailedChains supplies chain IDs marked failed by authenticated bases not
	// present in candidates (for example, a newer base that later failed
	// Check 7). Any FailedChainID on replica candidates is unioned with this.
	FailedChains map[ChainID]struct{}
}

// SelectionResult reports the outcome of Decision 9 copy selection.
type SelectionResult struct {
	Outcome      SelectionOutcome
	Chosen       *CopyCandidate
	Candidates   []CopyCandidate
	FailedChains []ChainID
}

type replicaPointKey struct {
	chainID ChainID
	seq     uint64
}

// SelectRestoreCopy chooses the latest verified restore copy across replica
// chains and archives per ADR-0075 Decision 9, purely in memory with no I/O:
//
//   - Ordering uses AuditPosition (never HostTime).
//   - Every candidate must carry a non-empty InstallationID, and all candidates
//     must belong to the same installation.
//   - Error and refusal precedence (evaluated over the full candidate set,
//     order-independent):
//     1. Same-point wire conflict (conflicting WireSHA256 at the same
//     (ChainID, LastSeq)) => OutcomeDiverged.
//     2. Fork state (opts.ForkState) => OutcomeForked, or pairwise divergence
//     between chains => OutcomeDiverged.
//     3. Empty audit table ({0, ""}) mixed with a non-empty audit table across
//     different chains or archives => ErrNoCommonHistory, except when the
//     non-empty candidate's own authenticated FailedChainID directly equals
//     the empty candidate's ChainID (no transitive or borrowed lineage).
//     4. Failed-chain eligibility error (LastSeq > 0 for any chain marked
//     failed via FailedChainID or opts.FailedChains) => ErrFailedChain,
//     reporting the canonically first candidate (lowest ChainID, then
//     lowest LastSeq).
//   - Ties across chains on one history break deterministically: CopyReplica
//     beats CopyArchive; between different replica chains at equal
//     AuditPosition and StateDigest, the chain marked IsCurrent wins, else the
//     lowest ChainID. Results are invariant to input order.
//
// Disclosed ADR-0075 Decision 5 withholding limit: if a dishonest cloud listing
// hides the newest replica chain (or trailing segments) and all remaining
// listed copies verify on one history, SelectRestoreCopy picks the highest
// visible copy (choosing a locked archive if it is ahead of the older visible
// chain). Mitigations are printing the chosen position and host time, locked
// archives, explicit --at/--chain validation, and Archive Read Key listings.
func SelectRestoreCopy(candidates []CopyCandidate, opts SelectOptions, lookup HistoryLookup) (SelectionResult, error) {
	if len(candidates) == 0 {
		return SelectionResult{Outcome: OutcomeNone}, nil
	}
	failed := make(map[ChainID]struct{}, len(opts.FailedChains))
	for id := range opts.FailedChains {
		if !id.IsZero() {
			failed[id] = struct{}{}
		}
	}
	chainCurrent := make(map[ChainID]bool)
	seenReplica := make(map[replicaPointKey]int)
	seenArchive := make(map[string]int)
	cands := make([]CopyCandidate, 0, len(candidates))
	conflicted := false
	var instID string

	for _, raw := range candidates {
		if err := validateCandidate(raw); err != nil {
			return SelectionResult{}, err
		}
		if instID == "" {
			instID = raw.InstallationID
		} else if raw.InstallationID != instID {
			return SelectionResult{}, fmt.Errorf("%w: candidate installationId %q != %q", ErrInstallationMismatch, raw.InstallationID, instID)
		}
		c := raw.clone()
		if c.Kind == CopyReplica {
			if c.IsCurrent {
				chainCurrent[c.ChainID] = true
			}
			if c.FailedChainID != nil && !c.FailedChainID.IsZero() {
				failed[*c.FailedChainID] = struct{}{}
			}
			key := replicaPointKey{chainID: c.ChainID, seq: c.LastSeq}
			if idx, dup := seenReplica[key]; dup {
				if sameReplicaPoint(cands[idx], c) {
					cands[idx].IsCurrent = cands[idx].IsCurrent || c.IsCurrent
					continue
				}
				conflicted = true
				if !hasExactCandidate(cands, c) {
					cands = append(cands, c)
				}
				continue
			}
			seenReplica[key] = len(cands)
			cands = append(cands, c)
		} else {
			if idx, dup := seenArchive[c.ArchiveID]; dup {
				if cands[idx].AuditPosition == c.AuditPosition && cands[idx].WireSHA256 == c.WireSHA256 {
					cands[idx].IsCurrent = cands[idx].IsCurrent || c.IsCurrent
					continue
				}
				conflicted = true
				if !hasExactCandidate(cands, c) {
					cands = append(cands, c)
				}
				continue
			}
			seenArchive[c.ArchiveID] = len(cands)
			cands = append(cands, c)
		}
	}

	sortedFailed := sortedChainIDs(failed)
	slices.SortFunc(cands, func(a, b CopyCandidate) int { return compareCandidates(a, b, chainCurrent) })

	// Fixed precedence:
	// 1. Same-point wire conflict (OutcomeDiverged).
	if conflicted {
		return SelectionResult{Outcome: OutcomeDiverged, Candidates: cands, FailedChains: sortedFailed}, nil
	}
	// 2. Fork state (OutcomeForked) or pairwise divergence (OutcomeDiverged).
	if opts.ForkState {
		return SelectionResult{Outcome: OutcomeForked, Candidates: cands, FailedChains: sortedFailed}, nil
	}
	// Every pair is checked before any error is returned: a definitive
	// divergence outranks a lookup error on another pair. Pairs run in the
	// canonical candidate order, so the first retained error is canonical.
	var noCommonErr, lookupErr error
	for i := range cands {
		for j := i + 1; j < len(cands); j++ {
			diverged, err := pairRelation(cands[i], cands[j], lookup)
			if err != nil {
				if errors.Is(err, ErrNoCommonHistory) {
					if noCommonErr == nil {
						noCommonErr = err
					}
				} else if lookupErr == nil {
					lookupErr = err
				}
				continue
			}
			if diverged {
				return SelectionResult{Outcome: OutcomeDiverged, Candidates: cands, FailedChains: sortedFailed}, nil
			}
		}
	}
	if lookupErr != nil {
		return SelectionResult{}, lookupErr
	}
	// 3. No common history across empty/non-empty audit tables.
	if noCommonErr != nil {
		return SelectionResult{Candidates: cands, FailedChains: sortedFailed}, noCommonErr
	}
	// 4. Failed-chain eligibility error, reporting canonically first (lowest ChainID, then lowest seq).
	var firstFailed *CopyCandidate
	for i := range cands {
		c := &cands[i]
		if c.Kind != CopyReplica || c.LastSeq == 0 {
			continue
		}
		if _, isFailed := failed[c.ChainID]; !isFailed {
			continue
		}
		if firstFailed == nil ||
			bytes.Compare(c.ChainID[:], firstFailed.ChainID[:]) < 0 ||
			(c.ChainID == firstFailed.ChainID && c.LastSeq < firstFailed.LastSeq) {
			firstFailed = c
		}
	}
	if firstFailed != nil {
		return SelectionResult{}, fmt.Errorf("%w: chain %s seq %d", ErrFailedChain, firstFailed.ChainID, firstFailed.LastSeq)
	}

	chosen := cands[0].clone()
	return SelectionResult{Outcome: OutcomeChosen, Chosen: &chosen, Candidates: cands, FailedChains: sortedFailed}, nil
}

func sameReplicaPoint(a, b CopyCandidate) bool {
	if a.WireSHA256 != b.WireSHA256 || a.StateDigest != b.StateDigest || a.AuditPosition != b.AuditPosition {
		return false
	}
	if (a.FailedChainID == nil) != (b.FailedChainID == nil) {
		return false
	}
	return a.FailedChainID == nil || *a.FailedChainID == *b.FailedChainID
}

func hasExactCandidate(cands []CopyCandidate, c CopyCandidate) bool {
	for i := range cands {
		if cands[i].Kind == c.Kind && cands[i].ChainID == c.ChainID && cands[i].LastSeq == c.LastSeq &&
			cands[i].ArchiveID == c.ArchiveID && cands[i].WireSHA256 == c.WireSHA256 &&
			cands[i].StateDigest == c.StateDigest && cands[i].AuditPosition == c.AuditPosition {
			cands[i].IsCurrent = cands[i].IsCurrent || c.IsCurrent
			return true
		}
	}
	return false
}

func validateCandidate(c CopyCandidate) error {
	if c.InstallationID == "" {
		return fmt.Errorf("%w: candidate requires non-empty installationId", ErrManifest)
	}
	switch c.Kind {
	case CopyReplica:
		if c.ChainID.IsZero() || c.StateDigest.IsZero() || c.WireSHA256.IsZero() {
			return fmt.Errorf("%w: replica candidate requires non-zero chainId, stateDigest, and wireSha256", ErrFormat)
		}
	case CopyArchive:
		if c.ArchiveID == "" {
			return fmt.Errorf("%w: archive candidate has empty archiveId", ErrFormat)
		}
	default:
		return fmt.Errorf("%w: invalid copy kind %s", ErrFormat, c.Kind)
	}
	if !validAuditPosition(c.AuditPosition) {
		return fmt.Errorf("%w: invalid audit position %+v", ErrManifest, c.AuditPosition)
	}
	return nil
}

func pairRelation(a, b CopyCandidate, lookup HistoryLookup) (diverged bool, err error) {
	// Within a single verified chain, sequence ordering decides.
	if a.Kind == CopyReplica && b.Kind == CopyReplica && a.ChainID == b.ChainID {
		if a.LastSeq == b.LastSeq {
			return a.WireSHA256 != b.WireSHA256 || a.StateDigest != b.StateDigest || a.AuditPosition != b.AuditPosition, nil
		}
		earlier, later := a, b
		if a.LastSeq > b.LastSeq {
			earlier, later = b, a
		}
		if later.AuditPosition.EventOrder < earlier.AuditPosition.EventOrder {
			return true, nil
		}
		if later.AuditPosition.EventOrder == earlier.AuditPosition.EventOrder {
			return later.AuditPosition.EventID != earlier.AuditPosition.EventID, nil
		}
		if earlier.AuditPosition.EventOrder == 0 {
			return false, nil
		}
		if lookup == nil {
			return false, fmt.Errorf("%w: nil HistoryLookup", ErrFormat)
		}
		gotID, found, lerr := lookup(later, earlier.AuditPosition.EventOrder)
		if lerr != nil {
			return false, lerr
		}
		return !found || gotID != earlier.AuditPosition.EventID, nil
	}

	if a.AuditPosition.EventOrder == b.AuditPosition.EventOrder {
		if a.AuditPosition.EventID != b.AuditPosition.EventID {
			return true, nil
		}
		return a.Kind == CopyReplica && b.Kind == CopyReplica && a.StateDigest != b.StateDigest, nil
	}
	lo, hi := a, b
	if a.AuditPosition.EventOrder > b.AuditPosition.EventOrder {
		lo, hi = b, a
	}
	if lo.AuditPosition.EventOrder == 0 {
		// Direct-only lineage exception: hi's own authenticated FailedChainID
		// must directly name lo.ChainID (no transitive or borrowed lineage).
		if lo.Kind == CopyReplica && hi.Kind == CopyReplica && hi.FailedChainID != nil && *hi.FailedChainID == lo.ChainID {
			return false, nil
		}
		return false, fmt.Errorf("%w: empty audit table cannot establish common ancestry with eventOrder %d", ErrNoCommonHistory, hi.AuditPosition.EventOrder)
	}
	if lookup == nil {
		return false, fmt.Errorf("%w: nil HistoryLookup", ErrFormat)
	}
	gotID, found, lerr := lookup(hi, lo.AuditPosition.EventOrder)
	if lerr != nil {
		return false, lerr
	}
	return !found || gotID != lo.AuditPosition.EventID, nil
}

// compareCandidates defines a strict total order (best-first) for Decision 9
// selection. HostTime is intentionally ignored. Chain-level current status is
// evaluated per chain so higher LastSeq within one chain always beats an older
// prefix of the same chain even if the listing marked the older prefix current.
func compareCandidates(a, b CopyCandidate, chainCurrent map[ChainID]bool) int {
	if c := cmp.Compare(b.AuditPosition.EventOrder, a.AuditPosition.EventOrder); c != 0 {
		return c
	}
	if a.Kind != b.Kind {
		return cmp.Compare(a.Kind, b.Kind) // CopyReplica(1) < CopyArchive(2)
	}
	if a.Kind == CopyReplica {
		ac, bc := chainCurrent[a.ChainID], chainCurrent[b.ChainID]
		if ac != bc {
			if ac {
				return -1
			}
			return 1
		}
		if c := bytes.Compare(a.ChainID[:], b.ChainID[:]); c != 0 {
			return c
		}
		if c := cmp.Compare(b.LastSeq, a.LastSeq); c != 0 {
			return c
		}
		return bytes.Compare(a.WireSHA256[:], b.WireSHA256[:])
	}
	if a.IsCurrent != b.IsCurrent {
		if a.IsCurrent {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.ArchiveID, b.ArchiveID); c != 0 {
		return c
	}
	return bytes.Compare(a.WireSHA256[:], b.WireSHA256[:])
}

func sortedChainIDs(m map[ChainID]struct{}) []ChainID {
	if len(m) == 0 {
		return nil
	}
	out := make([]ChainID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b ChainID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// FallbackMaxSeq returns a pointer to 0 if chainID is marked failed in failed
// (limiting fallback rebuilds to the base object per Decision 8), or nil.
func FallbackMaxSeq(chainID ChainID, failed map[ChainID]struct{}) *uint64 {
	if _, ok := failed[chainID]; ok {
		var zero uint64
		return &zero
	}
	return nil
}

// AllowsSamePathFallback reports whether an error returned by RebuildChain,
// RebuildExplicit, or Rebuilder.Finalize leaves outDBPath safe for an
// automatic fallback restore into the same output path. It returns false when
// err is nil or matches *PublishedError, *LinkedError, or *OutputConflictError:
// in all three cases an entry exists at outDBPath (verified or conflicting)
// and automatic fallback into the same path must not run.
func AllowsSamePathFallback(err error) bool {
	if err == nil {
		return false
	}
	var pe *PublishedError
	var le *LinkedError
	var oce *OutputConflictError
	return !errors.As(err, &pe) && !errors.As(err, &le) && !errors.As(err, &oce)
}

// ResumeToken binds a restore retry to both the derived RestoreID and the
// authenticated tip object's wire SHA-256 (ADR-0075 Decision 9), so a retry
// cannot switch to a different sealed alternative under the same ID.
type ResumeToken struct {
	RestoreID  string `json:"restoreId"`
	WireSHA256 Digest `json:"wireSha256"`
}

// NewResumeToken builds a ResumeToken from an authenticated TipSummary.
func NewResumeToken(tip TipSummary) (ResumeToken, error) {
	if tip.RestoreID == "" || tip.WireSHA256.IsZero() {
		return ResumeToken{}, fmt.Errorf("%w: incomplete tip for resume token", ErrFormat)
	}
	return ResumeToken{RestoreID: tip.RestoreID, WireSHA256: tip.WireSHA256}, nil
}

// Verify checks that tip matches both RestoreID and WireSHA256 in rt.
func (rt ResumeToken) Verify(tip TipSummary) error {
	if rt.RestoreID == "" || rt.WireSHA256.IsZero() {
		return fmt.Errorf("%w: empty resume token", ErrFormat)
	}
	if tip.RestoreID != rt.RestoreID {
		return fmt.Errorf("%w: restoreId %q != expected %q", ErrResumeMismatch, tip.RestoreID, rt.RestoreID)
	}
	if tip.WireSHA256 != rt.WireSHA256 {
		return fmt.Errorf("%w: tip wireSha256 %s != expected %s for restoreId %s", ErrResumeMismatch, tip.WireSHA256, rt.WireSHA256, rt.RestoreID)
	}
	return nil
}

// ExplicitTarget identifies an explicit operator restore (--chain or --at).
// When Seq is non-nil, the authenticated tip must reach exactly *Seq with no
// prefix stop; when Seq is nil, the full available chain (bounded by
// RebuildOptions.MaxSeq when set) must rebuild cleanly.
type ExplicitTarget struct {
	ChainID ChainID
	Seq     *uint64
}

// ValidateExplicitRestore verifies that res reached the exact authenticated
// point requested by target, refusing wrong chains, short chains, or stops.
func ValidateExplicitRestore(target ExplicitTarget, res RebuildResult) error {
	if target.ChainID.IsZero() {
		return fmt.Errorf("%w: explicit target has zero chainId", ErrFormat)
	}
	if res.Tip.ChainID != target.ChainID {
		return fmt.Errorf("%w: rebuilt chainId %s != requested %s", ErrChainMismatch, res.Tip.ChainID, target.ChainID)
	}
	if res.Stopped != nil {
		return fmt.Errorf("%w: explicit restore stopped at seq %d: %w", ErrChainStopped, res.Stopped.Seq, res.Stopped.Err)
	}
	if target.Seq != nil && res.Tip.LastSeq != *target.Seq {
		return fmt.Errorf("%w: rebuilt seq %d != requested %d", ErrSequenceOrder, res.Tip.LastSeq, *target.Seq)
	}
	return nil
}

// ExplicitOptions configures RebuildExplicit.
type ExplicitOptions struct {
	Rebuild     RebuildOptions
	ResumeToken *ResumeToken // optional; verified before Finalize publishes outDBPath
}

// RebuildExplicit verifies and publishes an explicit restore target (--chain or
// --at). It enforces opts.Rebuild.MaxSeq (including a 0 cap from
// FallbackMaxSeq) before fetching any segment, refuses an exact target above
// the cap before fetching any object, and refuses to publish outDBPath if the
// authenticated ChainID differs, if any segment fails, if the source ends
// before *target.Seq, or if opts.ResumeToken does not match the tip's RestoreID
// and WireSHA256. Once Finalize publishes outDBPath, any subsequent cleanup or
// deferred Close error returns *PublishedError (or joins into *LinkedError)
// with Result.Published == true; a post-link identity conflict returns
// *OutputConflictError (Published == false). Callers must check
// AllowsSamePathFallback(err) and never fall back automatically into outDBPath
// when *PublishedError, *LinkedError, or *OutputConflictError matches.
func RebuildExplicit(src ObjectSource, bek backup.BEK, outDBPath, scratchDir string, target ExplicitTarget, opts ExplicitOptions) (res RebuildResult, err error) {
	if src == nil || target.ChainID.IsZero() || opts.Rebuild.Inspector == nil {
		return RebuildResult{}, fmt.Errorf("%w: explicit restore requires non-nil source, chainId, and TipInspector", ErrFormat)
	}
	if opts.Rebuild.MaxSeq != nil && target.Seq != nil && *target.Seq > *opts.Rebuild.MaxSeq {
		return RebuildResult{}, fmt.Errorf("%w: explicit target seq %d exceeds MaxSeq cap %d", ErrSequenceOrder, *target.Seq, *opts.Rebuild.MaxSeq)
	}
	if opts.ResumeToken != nil {
		if opts.ResumeToken.RestoreID == "" || opts.ResumeToken.WireSHA256.IsZero() {
			return RebuildResult{}, fmt.Errorf("%w: empty resume token", ErrFormat)
		}
		if target.Seq != nil && opts.ResumeToken.RestoreID != RestoreID(target.ChainID, *target.Seq) {
			return RebuildResult{}, fmt.Errorf("%w: resume restoreId %q != target %q", ErrResumeMismatch, opts.ResumeToken.RestoreID, RestoreID(target.ChainID, *target.Seq))
		}
	}
	rb, err := NewRebuilder(bek, outDBPath, scratchDir, opts.Rebuild)
	if err != nil {
		return RebuildResult{}, err
	}
	defer func() {
		if cerr := rb.Close(); cerr != nil {
			if res.Published {
				var le *LinkedError
				var pe *PublishedError
				if errors.As(err, &le) {
					err = errors.Join(err, cerr)
				} else if errors.As(err, &pe) {
					pe.Err = errors.Join(pe.Err, cerr)
				} else {
					err = &PublishedError{Path: outDBPath, Result: res, Err: cerr}
				}
			} else {
				err = errors.Join(err, cerr)
			}
		}
	}()

	if err := func() error {
		baseRC, baseSize, err := src.Base()
		if err != nil {
			return err
		}
		defer func() { _ = baseRC.Close() }()
		_, err = rb.ApplyBase(baseRC, baseSize)
		return err
	}(); err != nil {
		return RebuildResult{}, err
	}
	if rb.tip.ChainID != target.ChainID {
		return rb.buildResult(false), fmt.Errorf("%w: base chainId %s != requested %s", ErrChainMismatch, rb.tip.ChainID, target.ChainID)
	}

	wantSeq := src.MaxAvailableSeq()
	if opts.Rebuild.MaxSeq != nil && *opts.Rebuild.MaxSeq < wantSeq {
		wantSeq = *opts.Rebuild.MaxSeq
	}
	if target.Seq != nil {
		wantSeq = *target.Seq
	}
	for seq := uint64(1); seq <= wantSeq; seq++ {
		raw, err := src.Segment(seq)
		if err != nil {
			_, _ = rb.recordStop(seq, err)
			return rb.buildResult(false), fmt.Errorf("%w: explicit restore missing segment %d: %w", ErrSequenceOrder, seq, err)
		}
		if _, err := rb.ApplySegment(raw); err != nil {
			return rb.buildResult(false), err
		}
	}

	cand := rb.buildResult(false)
	if err := ValidateExplicitRestore(target, cand); err != nil {
		return cand, err
	}
	if opts.ResumeToken != nil {
		if err := opts.ResumeToken.Verify(cand.Tip); err != nil {
			return cand, err
		}
	}
	return rb.Finalize()
}
