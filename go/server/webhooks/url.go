// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/outbound"
	"github.com/varlatch/varlatch/go/server/write"
)

// A webhook's URL rests sealed under its Organization's KEK (schema
// version 9, envelope purpose webhook-url, bound to the Organization and
// the webhook), as its signing secret does: a URL may carry a token in its
// path or query. This release writes the envelope and the plaintext url
// column both, in one statement, so the release before it, which reads url
// only, reads the same webhooks after a rollback.
//
// The reader rule of this release (URLOf; every reader of a webhook's URL
// goes through it: the list, the read an update starts from, delivery, the
// member review, the outbound check):
//   - no envelope: url (a row an import, a restore or an older release
//     wrote);
//   - an envelope that opens to url: that URL;
//   - an envelope that opens to another URL: url. Every writer of this
//     release writes both forms at once, so the two differ only when an
//     older release, run after a rollback, wrote url and left the envelope
//     of the URL before: url is the newer value. SealURLs seals it again;
//   - an envelope that opens, url empty: the envelope's URL. No writer of
//     this release or the one before writes an empty URL, so the next
//     release may blank url and still roll back to this one;
//   - an envelope that does not open: an error, never a reason to read url.
//
// url is written by varlatchd alone (this release and the one before), so
// letting it win takes nothing from the envelope: whoever can write url
// could already clear the envelope and be read by url. The next release
// stops writing url and drops it; from then on the envelope is the only
// source, and one that does not open is the only answer.

// SealURL is a webhook's url_envelope: its URL sealed under the
// Organization's KEK.
func SealURL(orgKEK []byte, organizationID, webhookID, url string) (string, error) {
	sealed, err := envelope.Seal(orgKEK, []byte(url), envelope.WebhookURLContext(organizationID, webhookID))
	if err != nil {
		return "", err
	}
	text, err := json.Marshal(sealed)
	return string(text), err
}

// The kinds of URLError.
const (
	// NotAnEnvelope: url_envelope is no envelope.
	NotAnEnvelope = "not-an-envelope"
	// DoesNotOpen: url_envelope does not open under the Organization's KEK.
	DoesNotOpen = "does-not-open"
	// KEKDoesNotOpen: the Organization's KEK does not open under the Root
	// KEK (WebhookID is empty).
	KEKDoesNotOpen = "organization-kek-does-not-open"
)

// URLError is why a webhook's URL cannot be read: Kind is one of the
// kinds above.
type URLError struct {
	OrganizationID, WebhookID, Kind string
	Err                             error
}

func (e *URLError) Error() string {
	switch e.Kind {
	case NotAnEnvelope:
		return fmt.Sprintf("webhook %s: its URL envelope is not an envelope", e.WebhookID)
	case KEKDoesNotOpen:
		return fmt.Sprintf("organization %s: its KEK does not open: %v", e.OrganizationID, e.Err)
	}
	return fmt.Sprintf("webhook %s: its URL envelope does not open: %v", e.WebhookID, e.Err)
}

func (e *URLError) Unwrap() error { return e.Err }

// OpenURL opens what SealURL sealed.
func OpenURL(orgKEK []byte, organizationID, webhookID, sealed string) (string, error) {
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(sealed), &env); err != nil {
		return "", &URLError{OrganizationID: organizationID, WebhookID: webhookID, Kind: NotAnEnvelope, Err: err}
	}
	url, err := envelope.Open(orgKEK, env, envelope.WebhookURLContext(organizationID, webhookID))
	if err != nil {
		return "", &URLError{OrganizationID: organizationID, WebhookID: webhookID, Kind: DoesNotOpen, Err: err}
	}
	return string(url), nil
}

// URLOf is the reader rule (above) on a row's url (plain) and url_envelope
// (sealed), under its Organization's KEK. stale is whether the envelope
// opened to another URL than url: SealURLs seals it again.
func URLOf(orgKEK []byte, organizationID, webhookID, plain string, sealed sql.NullString) (url string, stale bool, err error) {
	if !sealed.Valid {
		return plain, false, nil
	}
	held, err := OpenURL(orgKEK, organizationID, webhookID, sealed.String)
	if err != nil {
		return "", false, err
	}
	if plain == "" {
		// No writer of this release or the one before writes an empty URL
		// (ValidateURL): url blanked by the next release, rolled back from.
		return held, false, nil
	}
	return plain, held != plain, nil
}

// unwrapOrgKEK is orgKekOf on a row's wrapped_org_kek and root_kek_version: a
// deleted Organization's KEK is destroyed, so it fails closed.
func unwrapOrgKEK(keys *envelope.KeyRing, organizationID string, wrapped sql.NullString, version int64) ([]byte, error) {
	if !wrapped.Valid {
		return nil, domainerr.New("ORGANIZATION_DELETED", "This Organization was deleted: its key is destroyed")
	}
	var env envelope.Envelope
	if err := json.Unmarshal([]byte(wrapped.String), &env); err != nil {
		return nil, err
	}
	return keys.UnwrapOrgKEK(env, organizationID, version)
}

// URLs reads webhooks' URLs in one snapshot (DB) by the reader rule, each
// Organization's KEK unwrapped once, when its first envelope needs it.
// Close clears the keys.
type URLs struct {
	RootKEK  []byte
	RootKeys *envelope.KeyRing
	DB       query.DBTX
	keks     map[string][]byte
}

func (u *URLs) keys() *envelope.KeyRing { return envelope.EnsureKeyRing(u.RootKeys, u.RootKEK) }

// NewURLs reads URLs in db's snapshot.
func NewURLs(rootKEK []byte, db query.DBTX) *URLs { return &URLs{RootKEK: rootKEK, DB: db} }

// NewURLsWithKeys reads URLs in db's snapshot using a multi-version KeyRing.
func NewURLsWithKeys(keys *envelope.KeyRing, db query.DBTX) *URLs {
	return &URLs{RootKeys: keys, DB: db}
}

// URLReader is NewURLs as the outbound check takes it (outbound.WebhookURLs:
// that package cannot import this one).
func URLReader(rootKEK []byte) outbound.WebhookURLs {
	return func(db query.DBTX) (outbound.URLReader, error) { return NewURLs(rootKEK, db), nil }
}

// URLReaderWithKeys is URLReader using a multi-version KeyRing.
func URLReaderWithKeys(keys *envelope.KeyRing) outbound.WebhookURLs {
	return func(db query.DBTX) (outbound.URLReader, error) { return NewURLsWithKeys(keys, db), nil }
}

func (u *URLs) kek(ctx context.Context, organizationID string) ([]byte, error) {
	if kek, ok := u.keks[organizationID]; ok {
		return kek, nil
	}
	o, err := query.New(u.DB).RetrievalOrganization(ctx, organizationID)
	if err != nil {
		return nil, err
	}
	kek, err := unwrapOrgKEK(u.keys(), organizationID, o.WrappedOrgKek, o.RootKekVersion)
	if err != nil {
		return nil, err
	}
	if u.keks == nil {
		u.keks = map[string][]byte{}
	}
	u.keks[organizationID] = kek
	return kek, nil
}

// Of is a webhook's URL by the reader rule (URLOf), from its row's url
// (plain) and url_envelope (sealed).
func (u *URLs) Of(ctx context.Context, organizationID, webhookID, plain string, sealed sql.NullString) (string, error) {
	if !sealed.Valid {
		return plain, nil
	}
	kek, err := u.kek(ctx, organizationID)
	if err != nil {
		return "", err
	}
	url, _, err := URLOf(kek, organizationID, webhookID, plain, sealed)
	return url, err
}

// Envelope is what a webhook's url_envelope holds, whatever url says
// (tests and checks: no reader takes it alone in this release).
func (u *URLs) Envelope(ctx context.Context, organizationID, webhookID, sealed string) (string, error) {
	kek, err := u.kek(ctx, organizationID)
	if err != nil {
		return "", err
	}
	return OpenURL(kek, organizationID, webhookID, sealed)
}

// Close clears the keys the reads unwrapped.
func (u *URLs) Close() {
	for _, k := range u.keks {
		clear(k)
	}
	u.keks = nil
}

// sealBatch is how many webhooks one write job of SealURLs seals at most.
const sealBatch = 100

// FullCompareInterval is how often the delivery loop's seal pass opens
// every envelope to hold it against url (sealPass); the passes between
// seal only the rows with none.
const FullCompareInterval = time.Hour

// afterSealBatch, when set (tests), is told how many rows each batch
// sealed, once its job committed; an error it answers ends the pass there.
var afterSealBatch func(n int) error

// SealURLs is a full seal pass (sealURLs with full): every webhook whose
// row has no envelope or one of another URL than url is sealed; the rows
// whose URL cannot be read are joined into the error.
func SealURLs(ctx context.Context, w *write.Writer, rootKEK []byte) (sealed int, err error) {
	return SealURLsWithKeys(ctx, w, envelope.NewKeyRing(1, rootKEK))
}

func SealURLsWithKeys(ctx context.Context, w *write.Writer, keys *envelope.KeyRing) (sealed int, err error) {
	sealed, problems, err := sealURLs(ctx, w, keys, true, nil)
	if err != nil {
		return sealed, err
	}
	joined := make([]error, len(problems))
	for i, p := range problems {
		joined[i] = p
	}
	return sealed, errors.Join(joined...)
}

// sealURLs seals, under its Organization's KEK, the URL of every webhook
// (revoked ones included) whose row has no envelope and, when full, one
// whose envelope opens to another URL than url (the reader rule: an older
// release that ran after a rollback changed url and left the envelope of
// the URL before). A pass that is not full reads only the rows with no
// envelope, and opens none: a stale envelope is harmless meanwhile, url is
// what every reader takes. A webhook whose Organization's KEK was
// destroyed is left as it is: no key seals it.
//
// It reads in batches by id, opens and seals outside the writer, then
// writes each batch in one job, every row only while it still holds the
// url and the envelope the pass read (a change made meanwhile is the newer
// one, and already sealed). So a pass cut short (a crash, a stop) leaves
// what it sealed sealed and the rest to the next, and a pass with nothing
// to do writes nothing. An envelope that does not open is left as it is,
// never sealed again from url: it is a problem, and the pass goes on.
// sealed is how many rows were written; read is told, for every row a full
// pass opened (or every Organization whose KEK it unwrapped), that it read
// (nil: none).
func sealURLs(ctx context.Context, w *write.Writer, keys *envelope.KeyRing, full bool, read func(key string)) (sealed int, problems []*URLError, err error) {
	type pending struct {
		id, url, seen, envelope string
	}
	keks := map[string][]byte{}
	defer func() {
		for _, k := range keks {
			clear(k)
		}
	}()
	after := ""
	for {
		var rows []query.WebhookURLsAfterRow
		if full {
			rows, err = query.New(w.Store.Reader()).WebhookURLsAfter(ctx, query.WebhookURLsAfterParams{After: after, Batch: sealBatch})
		} else {
			var unsealed []query.UnsealedWebhookURLsAfterRow
			unsealed, err = query.New(w.Store.Reader()).UnsealedWebhookURLsAfter(ctx, query.UnsealedWebhookURLsAfterParams{After: after, Batch: sealBatch})
			for _, r := range unsealed {
				rows = append(rows, query.WebhookURLsAfterRow(r))
			}
		}
		if err != nil {
			return sealed, problems, err
		}
		if len(rows) == 0 {
			break
		}
		after = rows[len(rows)-1].ID
		var batch []pending
		for _, r := range rows {
			if !r.WrappedOrgKek.Valid {
				continue
			}
			kek, ok := keks[r.OrganizationID]
			if !ok {
				if kek, err = unwrapOrgKEK(keys, r.OrganizationID, r.WrappedOrgKek, r.RootKekVersion); err != nil {
					problems = append(problems, &URLError{OrganizationID: r.OrganizationID, Kind: KEKDoesNotOpen, Err: err})
					keks[r.OrganizationID] = nil
					continue
				}
				keks[r.OrganizationID] = kek
				if read != nil {
					read(organizationKey(r.OrganizationID))
				}
			}
			if kek == nil {
				continue
			}
			if r.UrlEnvelope.Valid {
				_, stale, err := URLOf(kek, r.OrganizationID, r.ID, r.Url, r.UrlEnvelope)
				if err != nil {
					var problem *URLError
					if !errors.As(err, &problem) {
						return sealed, problems, err
					}
					problems = append(problems, problem)
					continue
				}
				if read != nil {
					read(webhookKey(r.ID))
				}
				if !stale {
					continue
				}
			} else if read != nil {
				read(webhookKey(r.ID))
			}
			if r.Url == "" {
				// Never an empty URL sealed (URLOf: url blanked).
				continue
			}
			text, err := SealURL(kek, r.OrganizationID, r.ID, r.Url)
			if err != nil {
				return sealed, problems, err
			}
			batch = append(batch, pending{id: r.ID, url: r.Url, seen: r.UrlEnvelope.String, envelope: text})
		}
		if len(batch) > 0 {
			n := 0
			if err := w.Job(ctx, nil, func(ctx context.Context, tx *storage.Tx) error {
				n = 0
				q := query.New(tx)
				for _, p := range batch {
					written, err := q.SealWebhookURL(ctx, query.SealWebhookURLParams{
						UrlEnvelope: sql.NullString{String: p.envelope, Valid: true}, ID: p.id, Url: p.url,
						Seen: sql.NullString{String: p.seen, Valid: true},
					})
					if err != nil {
						return err
					}
					n += int(written)
				}
				return nil
			}); err != nil {
				return sealed, problems, err
			}
			sealed += n
			if afterSealBatch != nil {
				if err := afterSealBatch(n); err != nil {
					return sealed, problems, err
				}
			}
		}
		if len(rows) < sealBatch {
			break
		}
	}
	return sealed, problems, nil
}

func webhookKey(id string) string      { return "webhook " + id }
func organizationKey(id string) string { return "organization " + id }

func (e *URLError) key() string {
	if e.WebhookID == "" {
		return organizationKey(e.OrganizationID)
	}
	return webhookKey(e.WebhookID)
}

// urlTrouble is what the delivery loop last logged about webhook URLs, in
// memory: a URL that cannot be read is logged when its trouble starts or
// changes kind, and once when it is read again, never on every pass.
type urlTrouble struct {
	mu   sync.Mutex
	kind map[string]string
}

// report logs p unless the same trouble was logged last for its webhook
// (or Organization).
func (t *urlTrouble) report(log *slog.Logger, p *URLError) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := p.key()
	if t.kind[k] == p.Kind {
		return
	}
	if t.kind == nil {
		t.kind = map[string]string{}
	}
	t.kind[k] = p.Kind
	log.Error("cannot read a webhook URL; logged again only if this changes", "webhook", p.WebhookID, "organization", p.OrganizationID, "kind", p.Kind, "error", p)
}

// read logs, once, that a webhook (or Organization) in trouble reads again.
func (t *urlTrouble) read(log *slog.Logger, key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.kind[key]; !ok {
		return
	}
	delete(t.kind, key)
	log.Info("a webhook URL reads again", "what", key)
}

// sealPass is the delivery loop's seal pass: full on the first pass and
// then every FullCompareInterval, otherwise only the rows with no
// envelope. A full pass is due again until one completes.
func (s *Service) sealPass(ctx context.Context) {
	now := s.now()
	full := s.lastFull.IsZero() || now.Sub(s.lastFull) >= FullCompareInterval
	n, problems, err := sealURLs(ctx, s.Writer, s.keys(), full, func(key string) { s.trouble.read(s.log(), key) })
	for _, p := range problems {
		s.trouble.report(s.log(), p)
	}
	switch {
	case err != nil && ctx.Err() == nil:
		s.log().Error("cannot seal every webhook URL under its Organization KEK; tried again on the next pass", "sealed", n, "error", err)
	case err == nil && full:
		s.lastFull = now
	}
	if n > 0 {
		s.log().Info("sealed webhook URLs under their Organization KEK", "webhooks", n)
	}
}
