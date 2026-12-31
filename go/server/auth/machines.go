// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/jsvalue"
)

// A person's machines (ADR-0082 Decision 1): each is a remote renewal chain
// (ADR-0074) with the name its person gave it. The server says what state a
// machine is in, by the rules a request is admitted with, so that the
// dashboard keeps no copy of them.

const (
	// MachineNameMax is a machine name's longest, in code points.
	MachineNameMax = 64
	// machineShownFor is how long a machine that can no longer ask stays
	// listed after its session ended.
	machineShownFor = 30 * 24 * time.Hour
)

// Machine states.
const (
	// MachineWaiting: a request waits for its person.
	MachineWaiting = "waiting"
	// MachineSignedIn: its session is valid.
	MachineSignedIn = "signed-in"
	// MachineCanAsk: its session ended, and it may ask for a new one.
	MachineCanAsk = "can-ask"
	// MachineSignIn: only a sign-in at the machine helps.
	MachineSignIn = "sign-in"
)

var machineOrder = map[string]int{MachineWaiting: 0, MachineSignedIn: 1, MachineCanAsk: 2, MachineSignIn: 3}

// Machine is one of a person's machines.
type Machine struct {
	ChainID string
	// CredentialID is the chain's newest credential, which turning remote
	// renewal off and revoking name.
	CredentialID string
	// Name is untrusted text; Named is whether the machine has a name of its
	// own (false: enrolled before names, Name is its session's).
	Name       string
	Named      bool
	System     *string
	State      string
	EnrolledAt int64
	LastUsedAt *int64
	// SessionExpiresAt is when its newest session ends or ended.
	SessionExpiresAt int64
	// PickedUp is false for an approved session the machine has not used yet.
	PickedUp bool
	// Rule is why the machine cannot ask, as admission would refuse it; ""
	// when it can. AskUntil is until when it can, 0 when it cannot.
	Rule     string
	AskUntil int64
	// Remembered is whether its person remembered it (ADR-0082 Decision 2);
	// RememberRule why it cannot be remembered now, "" when it can.
	Remembered   bool
	RememberRule string
	Request      *PendingRenewal
}

// MachineSession is a CLI session without remote renewal.
type MachineSession struct {
	CredentialID string
	Name         string
	System       *string
	CreatedAt    int64
	LastUsedAt   *int64
	ExpiresAt    *int64
}

// invisible is a character that shows nothing or changes how the ones
// around it show, so that two names could look the same.
func invisible(r rune) bool {
	return !unicode.IsPrint(r) || r == '\u2800' || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Variation_Selector, r)
}

// CleanMachineName is a machine name as it is kept: composed, without
// invisible characters, white space collapsed; "" when nothing is left.
func CleanMachineName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if r == utf8.RuneError || invisible(r) {
			return -1
		}
		return r
	}, name)
	return strings.Join(strings.Fields(norm.NFC.String(name)), " ")
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n]))
	}
	return s
}

// proposedMachineName is the name a machine proposed, cleaned and cut
// rather than refused: its person decides on the confirmation page.
func proposedMachineName(name string) sql.NullString {
	name = truncateRunes(CleanMachineName(name), MachineNameMax)
	return sql.NullString{String: name, Valid: name != ""}
}

// chosenMachineName is the name a person typed.
func chosenMachineName(name string) (string, error) {
	name = CleanMachineName(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > MachineNameMax {
		return "", domainerr.New("VALIDATION_FAILED", "name: must be 1 to 64 visible characters")
	}
	return name, nil
}

// nameKey is what two names that look the same share: compatibility forms
// and case folded.
func nameKey(name string) string { return strings.ToLower(norm.NFKC.String(CleanMachineName(name))) }

// handoffSignInName names a session signed in through this machine's browser.
const handoffSignInName = "browser-handoff login"

// genericSessionName is whether a session's name says only how it was signed
// in, so that it tells no machine apart.
func genericSessionName(name string) bool {
	return name == handoffSignInName || name == deviceSignInName
}

// suggestedMachineName is an enrollment's name before its person confirms
// it: the proposal, else one from its session.
func suggestedMachineName(proposed, name, client sql.NullString) string {
	if proposed.Valid {
		return proposed.String
	}
	if own := proposedMachineName(name.String); own.Valid && !genericSessionName(own.String) {
		return own.String
	}
	if system := systemOf(client); system != nil {
		return *system + " machine"
	}
	return "My machine"
}

// systemOf is the system a client label names ("varlatch CLI 0.71.0 on
// Linux, assisted"), nil when it names none.
func systemOf(client sql.NullString) *string {
	_, system, found := strings.Cut(client.String, " on ")
	if !found {
		return nil
	}
	system, _, _ = strings.Cut(system, ",")
	return &system
}

// freeName is name, or name with the first number that makes it free.
func freeName(name string, taken map[string]bool) string {
	free := name
	for i := 2; taken[nameKey(free)]; i++ {
		suffix := " " + strconv.Itoa(i)
		free = truncateRunes(name, MachineNameMax-len(suffix)) + suffix
	}
	return free
}

// chain is a chain's newest credential and what its older ones add.
type chain struct {
	tip        query.CLICredentialsOfIdentityRow
	enrolledAt int64
	lastUsedAt sql.NullInt64
}

func (c chain) name() string { return machineName(c.tip.MachineName, c.tip.Name, c.tip.Client) }

// holdsName is whether no other machine of the person may take this one's
// name: it is signed in, or may ask within its window. An
// installation setting that keeps it from asking now does not free the
// name, since the setting can change back.
func (c chain) holdsName(settings RenewalSettings, now int64) bool {
	live := c.tip.ExpiresAt.Int64 > now
	if live {
		return true
	}
	settings.Remembered = RemoteRenewalAllowed
	window := settings.rules(c.tip.ChainStartedAt.Int64, c.tip.RememberedAt).window
	lapsed := c.tip.RenewedFrom.Valid && !c.tip.ActivatedAt.Valid
	return !lapsed && !c.tip.RenewalDisabledAt.Valid && c.tip.ExpiresAt.Int64+window > now
}

// chainsOf groups a person's unrevoked CLI credentials: their chains, and
// the ones without. A chain that ended has every credential revoked, so it
// is not among them.
func chainsOf(ctx context.Context, db query.DBTX, identityID string) ([]chain, []query.CLICredentialsOfIdentityRow, error) {
	rows, err := query.New(db).CLICredentialsOfIdentity(ctx, identityID)
	if err != nil {
		return nil, nil, err
	}
	renewed := map[string]bool{}
	for _, r := range rows {
		if r.RenewedFrom.Valid {
			renewed[r.RenewedFrom.String] = true
		}
	}
	at := map[string]int{}
	var chains []chain
	var rest []query.CLICredentialsOfIdentityRow
	for _, r := range rows {
		if !r.ChainID.Valid {
			rest = append(rest, r)
			continue
		}
		i, seen := at[r.ChainID.String]
		if !seen {
			i = len(chains)
			at[r.ChainID.String] = i
			chains = append(chains, chain{enrolledAt: r.ChainStartedAt.Int64})
		}
		if r.LastUsedAt.Valid && r.LastUsedAt.Int64 > chains[i].lastUsedAt.Int64 {
			chains[i].lastUsedAt = r.LastUsedAt
		}
		if !renewed[r.ID] {
			chains[i].tip = r
		}
	}
	return chains, rest, nil
}

// takenNames are the names a person's other machines hold.
func takenNames(ctx context.Context, db query.DBTX, identityID, exceptChain string, now int64) (map[string]bool, error) {
	chains, _, err := chainsOf(ctx, db, identityID)
	if err != nil {
		return nil, err
	}
	settings, err := renewalSettings(ctx, db)
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for _, c := range chains {
		if c.tip.ChainID.String != exceptChain && c.holdsName(settings, now) {
			taken[nameKey(c.name())] = true
		}
	}
	return taken, nil
}

func machineNameTaken(name string) error {
	return &domainerr.Error{Code: "VALIDATION_FAILED", Message: "name: another machine of yours is called " + strconv.Quote(name),
		Details: jsvalue.Object{{Key: "reason", Value: "name-taken"}}}
}

// credential is the chain's newest credential as renewable reads it.
func (c chain) credential() query.RenewalCredentialRow {
	t := c.tip
	return query.RenewalCredentialRow{
		ID: t.ID, Kind: t.Kind, ExpiresAt: t.ExpiresAt, MaxUses: t.MaxUses, RenewalKey: t.RenewalKey, ChainID: t.ChainID,
		ChainStartedAt: t.ChainStartedAt, RenewedFrom: t.RenewedFrom, ActivatedAt: t.ActivatedAt, SupersededAt: t.SupersededAt,
		RenewalDisabledAt: t.RenewalDisabledAt, IdentityKind: t.IdentityKind, Disabled: t.Disabled, RememberedAt: t.RememberedAt,
	}
}

// machineOf is a chain as its person sees it at now.
func machineOf(c chain, settings RenewalSettings, request *PendingRenewal, now int64) Machine {
	t := c.tip
	m := Machine{
		ChainID: t.ChainID.String, CredentialID: t.ID, Name: c.name(), Named: t.MachineName.Valid, System: systemOf(t.Client),
		EnrolledAt: c.enrolledAt, LastUsedAt: ptrInt(c.lastUsedAt), SessionExpiresAt: t.ExpiresAt.Int64,
		Remembered: t.RememberedAt.Valid, RememberRule: rememberRule(c, settings, now),
		PickedUp: !t.RenewedFrom.Valid || t.ActivatedAt.Valid, Request: request,
	}
	if r := renewable(c.credential(), settings, now); r != nil {
		m.Rule = r.Rule
	} else {
		m.AskUntil = chainRulesOf(c.credential(), settings).askUntil(t.ExpiresAt.Int64)
	}
	switch {
	case request != nil:
		m.State = MachineWaiting
	case t.ExpiresAt.Int64 > now:
		m.State = MachineSignedIn
	case m.Rule == "":
		m.State = MachineCanAsk
	default:
		m.State = MachineSignIn
	}
	return m
}

// ListMachines is GET /v1/me/machines: the person's machines, those waiting
// for them first, and their CLI sessions without remote renewal. A machine
// that needs a sign-in is left out once another has its name, or 30 days
// after its session ended unless it still holds its name (holdsName): a
// remembered one can ask again once the installation allows it, so its person
// can still end it.
func (s *Service) ListMachines(ctx context.Context, identityID string) ([]Machine, []MachineSession, error) {
	db := s.store.Reader()
	now := s.micros()
	chains, rest, err := chainsOf(ctx, db, identityID)
	if err != nil {
		return nil, nil, err
	}
	settings, err := renewalSettings(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	pending, err := s.ListPendingRenewals(ctx, identityID)
	if err != nil {
		return nil, nil, err
	}
	requests := map[string]*PendingRenewal{}
	for i := range pending {
		requests[pending[i].SourceCredentialID] = &pending[i]
	}
	all := make([]Machine, 0, len(chains))
	holds := map[string]bool{}
	for _, c := range chains {
		all = append(all, machineOf(c, settings, requests[c.tip.ID], now))
		holds[c.tip.ChainID.String] = c.holdsName(settings, now)
	}
	slices.SortStableFunc(all, func(a, b Machine) int {
		return cmp.Or(cmp.Compare(machineOrder[a.State], machineOrder[b.State]), cmp.Compare(b.SessionExpiresAt, a.SessionExpiresAt), cmp.Compare(a.ChainID, b.ChainID))
	})
	machines := make([]Machine, 0, len(all))
	listed := map[string]bool{}
	for _, m := range all {
		if m.State == MachineSignIn && (m.Named && listed[nameKey(m.Name)] || m.SessionExpiresAt+micro(machineShownFor) <= now && !holds[m.ChainID]) {
			continue
		}
		listed[nameKey(m.Name)] = true
		machines = append(machines, m)
	}
	sessions := []MachineSession{}
	for _, r := range rest {
		if r.ExpiresAt.Valid && r.ExpiresAt.Int64 <= now {
			continue
		}
		sessions = append(sessions, MachineSession{
			CredentialID: r.ID, Name: machineName(sql.NullString{}, r.Name, r.Client), System: systemOf(r.Client),
			CreatedAt: r.CreatedAt, LastUsedAt: ptrInt(r.LastUsedAt), ExpiresAt: ptrInt(r.ExpiresAt),
		})
	}
	slices.Reverse(sessions)
	return machines, sessions, nil
}

// RenameMachine is PATCH /v1/me/machines/{machine}: the name is checked
// against the person's other machines in the write job that sets it.
func (s *Service) RenameMachine(ctx context.Context, identityID, chainID, name, auditRequest string) error {
	name, err := chosenMachineName(name)
	if err != nil {
		return err
	}
	return s.store.Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		now := s.micros()
		row, err := q.MachineOfIdentity(ctx, query.MachineOfIdentityParams{ChainID: sql.NullString{String: chainID, Valid: true}, IdentityID: identityID})
		if errors.Is(err, sql.ErrNoRows) {
			return domainerr.New("RESOURCE_NOT_FOUND", "Machine not found")
		}
		if err != nil || row.MachineName.String == name {
			return err
		}
		taken, err := takenNames(ctx, tx, identityID, chainID, now)
		if err != nil {
			return err
		}
		if taken[nameKey(name)] {
			return machineNameTaken(name)
		}
		if err := q.SetMachineName(ctx, query.SetMachineNameParams{MachineName: sql.NullString{String: name, Valid: true}, ID: row.ID}); err != nil {
			return err
		}
		return renewalEvent(ctx, tx, "authentication.renewal_machine_renamed", identityID, row.CredentialID, chainID, "", &auditRequest,
			jsvalue.Object{{Key: "previousName", Value: machineName(row.MachineName, row.Name, row.Client)}, {Key: "name", Value: name}})
	})
}
