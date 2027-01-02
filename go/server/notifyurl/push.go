// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/lib/envelope"
	"github.com/varlatch/varlatch/go/lib/storage"
	"github.com/varlatch/varlatch/go/lib/webpush"
	"github.com/varlatch/varlatch/go/server/audit"
	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/db/query"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/ids"
	"github.com/varlatch/varlatch/go/server/jsvalue"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// Phone notifications (ADR-0082 Decision 5): the same alerts as a
// notification URL's, sent by web push to the browsers a person chose.
//
//   - Choosing one takes a trusted passkey with user verification, bound to
//     the person, their dashboard session and the subscription.
//   - The installation's signing key and every subscription are sealed under
//     the Root KEK: a subscription's address can itself be used to send.
//     Answers, audit events and logs never hold it.
//   - The browser gives the address, so it gets the notification URL's
//     outbound policy: public https only, checked as it connects, no
//     redirect, no proxy, none of the host operator's exceptions.
//   - A browser belongs to one person, and goes with the dashboard session
//     it was chosen in when that is signed out (auth.deleteSession), not when it only
//     expires.

// The audit events of phone notifications. None holds the address.
const (
	EventSubscribed   = "identity.push_subscribed"
	EventUnsubscribed = "identity.push_unsubscribed"
	EventRenamed      = "identity.push_renamed"
)

const (
	// maxBrowsers a person may choose.
	maxBrowsers = 10
	// pushTTL is how long the push service keeps an alert for a phone it
	// cannot reach: a renewal request's own life.
	pushTTL = 10 * time.Minute
	// pushSubject says who sends, for the push service's operator (RFC
	// 8292): the software, not the installation's address.
	pushSubject = "https://github.com/varlatch/varlatch"
	// testsPerWindow bounds the test button.
	testsPerWindow = 10
	testWindow     = 10 * time.Minute
	// settleTime: a push service may not know a subscription yet that it
	// has just handed out. Seen with Firebase, which Chrome uses: 410 within
	// the first second, delivered 5 seconds later.
	settleTime = time.Minute
)

// The results of one push.
const (
	pushDelivered = "delivered"
	pushFailed    = "failed"
	// pushGone: the browser took its permission back; the subscription is
	// removed.
	pushGone = "gone"
)

// Push holds the browsers that get people's alerts, and sends to them.
type Push struct {
	Auth     *auth.Service
	RootKeys *envelope.KeyRing
	// Policy is notification URLs' (an empty allow list).
	Policy *outbound.Policy
	// Dashboard is the public URL, which a test notification opens.
	Dashboard string
	Log       *slog.Logger
	Now       func() time.Time
	Timeout   time.Duration

	// queue is a notification URL service used for its queue alone: at most
	// once per request, dropped when it closes, never blocking.
	once  sync.Once
	queue *Service

	mu     sync.Mutex
	client *http.Client
	tests  map[string][]time.Time
}

var _ auth.RenewalNotifier = (*Push)(nil)

func (p *Push) alerts() *Service {
	p.once.Do(func() {
		p.queue = &Service{Auth: p.Auth, Log: p.Log, Now: p.Now, Timeout: p.Timeout, send: p.deliver}
	})
	return p.queue
}

// RenewalRequested queues the request's alert to its person's browsers: a
// lock screen's few words, without the account or the installation, which
// the browser names itself.
func (p *Push) RenewalRequested(_ context.Context, n auth.RenewalNotice) {
	p.alerts().Enqueue(n.IdentityID, n.RequestID, Message{
		Title: n.Machine + " asks for more time",
		Body:  "About " + about(time.UnixMicro(n.EstimateExpiresAt).Sub(p.now())) + ". Tap to answer.",
		Click: n.Page,
	})
}

// RenewalClosed drops it: the request was answered, cancelled or expired.
func (p *Push) RenewalClosed(requestID string) { p.alerts().RenewalClosed(requestID) }

// Close stops sending, as Service.Close.
func (p *Push) Close() { p.alerts().Close() }

// Notifiers tells several about each request.
type Notifiers []auth.RenewalNotifier

func (ns Notifiers) RenewalRequested(ctx context.Context, n auth.RenewalNotice) {
	for _, to := range ns {
		to.RenewalRequested(ctx, n)
	}
}

func (ns Notifiers) RenewalClosed(requestID string) {
	for _, to := range ns {
		to.RenewalClosed(requestID)
	}
}

// Browser is one that gets a person's alerts.
type Browser struct {
	ID, Name   string
	CreatedAt  int64
	LastSentAt sql.NullInt64
	LastResult string
	// Current: chosen in the session that asks.
	Current bool
}

// PushState is a person's phone notifications, and the key a browser
// subscribes with.
type PushState struct {
	PublicKey string
	Browsers  []Browser
}

// Get is the person's phone notifications. The installation's key is made
// here, the first time anybody looks.
func (p *Push) Get(ctx context.Context, identityID, sessionID string) (PushState, error) {
	key, err := p.publicKey(ctx)
	if err != nil {
		return PushState{}, err
	}
	rows, err := query.New(p.Auth.Store().Reader()).PushSubscriptionsOf(ctx, identityID)
	if err != nil {
		return PushState{}, err
	}
	out := PushState{PublicKey: key, Browsers: []Browser{}}
	for _, r := range rows {
		out.Browsers = append(out.Browsers, Browser{ID: r.ID, Name: r.Name.String, CreatedAt: r.CreatedAt,
			LastSentAt: r.LastSentAt, LastResult: r.LastResult.String, Current: r.AuthSessionID == sessionID})
	}
	return out, nil
}

// publicKey is the installation's key. One sealed under a Root KEK this
// server no longer has (an older release rotated it after a rollback) is
// replaced, and the browsers, which subscribed with it, are forgotten.
func (p *Push) publicKey(ctx context.Context) (string, error) {
	usable := func(db query.DBTX) (string, error) {
		row, err := query.New(db).PushKey(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if _, ok := p.RootKeys.Key(row.RootKekVersion); !ok {
			return "", nil
		}
		return row.PublicKey, nil
	}
	if key, err := usable(p.Auth.Store().Reader()); err != nil || key != "" {
		return key, err
	}
	var out string
	err := p.Auth.Store().Write(ctx, func(tx *storage.Tx) error {
		var err error
		if out, err = usable(tx); err != nil || out != "" {
			return err
		}
		key, err := webpush.GenerateKey()
		if err != nil {
			return err
		}
		raw, err := key.Private()
		if err != nil {
			return err
		}
		defer clear(raw)
		if out, err = key.Public(); err != nil {
			return err
		}
		sealed, version, err := sealActive(ctx, tx, p.RootKeys, raw, envelope.PushKeyContext())
		if err != nil {
			return err
		}
		q := query.New(tx)
		if _, err := q.DeleteAllPushSubscriptions(ctx); err != nil {
			return err
		}
		return q.PutPushKey(ctx, query.PutPushKeyParams{PublicKey: out, PrivateEnvelope: sealed, RootKekVersion: version, Now: p.now().UnixMicro()})
	})
	return out, err
}

func (p *Push) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func refusePush(reason string) error {
	return &domainerr.Error{Code: "VALIDATION_FAILED", Message: "subscription: This browser's notifications cannot be used here",
		Details: jsvalue.Object{{Key: "reason", Value: reason}}}
}

// check is a subscription as it is stored and bound: its address public
// https (checked again as each alert connects), its keys keys.
func (p *Push) check(ctx context.Context, sub webpush.Subscription) (webpush.Subscription, string, error) {
	c, err := Validate(ctx, p.Policy, sub.Endpoint)
	if err != nil {
		reason := ReasonInvalid
		var d *domainerr.Error
		if errors.As(err, &d) {
			for _, m := range d.Details {
				if s, ok := m.Value.(string); ok && m.Key == "reason" {
					reason = s
				}
			}
		}
		return sub, "", refusePush(reason)
	}
	sub.Endpoint = c.URL
	if sub.Validate() != nil {
		return sub, "", refusePush(ReasonInvalid)
	}
	raw, err := json.Marshal(sub)
	return sub, string(raw), err
}

// Start begins choosing a browser: its subscription is checked, then the
// passkey is asked for.
func (p *Push) Start(ctx context.Context, identityID, sessionID string, sub webpush.Subscription) (auth.RequestOptions, error) {
	_, value, err := p.check(ctx, sub)
	if err != nil {
		return auth.RequestOptions{}, err
	}
	return p.Auth.StartPushSubscription(ctx, identityID, sessionID, value)
}

// BrowserName is what a browser says it is: its device's model ("Pixel 9a")
// when it gave one, and the label of its User-Agent ("Chrome on Android").
type BrowserName struct{ Model, Label string }

func (n BrowserName) model() string { return auth.CleanMachineName(n.Model) }

// Subscribe chooses the browser with the passkey Start asked for, named
// after what it says it is. A browser another person had chosen is theirs no
// longer.
func (p *Push) Subscribe(ctx context.Context, identityID, sessionID string, sub webpush.Subscription, name BrowserName, assertion json.RawMessage, requestID string) error {
	sub, value, err := p.check(ctx, sub)
	if err != nil {
		return err
	}
	if _, err := p.publicKey(ctx); err != nil {
		return err
	}
	return p.Auth.ConfirmPushSubscription(ctx, identityID, sessionID, value, assertion, requestID, func(ctx context.Context, tx *storage.Tx, ev auth.Evidence) error {
		q := query.New(tx)
		now := p.now().UnixMicro()
		if err := liveSession(ctx, q, identityID, sessionID, now); err != nil {
			return err
		}
		hash := endpointHash(sub.Endpoint)
		before, err := q.PushSubscriptionByEndpoint(ctx, hash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if _, err := q.DeletePushSubscription(ctx, query.DeletePushSubscriptionParams{ID: before.ID, IdentityID: before.IdentityID}); err != nil {
				return err
			}
			if before.IdentityID != identityID {
				if err := recordUnsubscribed(ctx, tx, before, "another-account", nil); err != nil {
					return err
				}
			}
		}
		list, err := q.PushSubscriptionsOf(ctx, identityID)
		if err != nil {
			return err
		}
		if len(list) >= maxBrowsers {
			return domainerr.New("CONFLICT", "You already get notifications on 10 devices; remove one first")
		}
		id := ids.New(ids.PushSubscription)
		sealed, version, err := sealActive(ctx, tx, p.RootKeys, []byte(value), envelope.PushSubscriptionContext(id, identityID))
		if err != nil {
			return err
		}
		label := sql.NullString{String: name.model(), Valid: true}
		if label.String == "" {
			label = sql.NullString{String: name.Label, Valid: name.Label != ""}
		}
		if err := q.InsertPushSubscription(ctx, query.InsertPushSubscriptionParams{
			ID: id, IdentityID: identityID, AuthSessionID: sessionID, EndpointHash: hash, SubscriptionEnvelope: sealed,
			RootKekVersion: version, Name: label, CreatedAt: now,
		}); err != nil {
			return err
		}
		method := "passkey"
		_, err = audit.Record(ctx, tx, audit.Event{
			Type: EventSubscribed, Decision: audit.Info, ActorIdentityID: &identityID, AuthenticationMethodID: &method, RequestID: &requestID,
			Resource: jsvalue.Object{{Key: "identityId", Value: identityID}, {Key: "subscriptionId", Value: id}},
			Metadata: jsvalue.Object{{Key: "name", Value: hostOrNull(label.String)}, {Key: "passkeyId", Value: ev.PasskeyID}, {Key: "userVerified", Value: ev.UserVerified}},
		})
		return err
	})
}

// liveSession refuses a session signed out since the request authenticated:
// its subscription would outlive it.
func liveSession(ctx context.Context, q *query.Queries, identityID, sessionID string, now int64) error {
	_, err := q.LiveSessionOfIdentity(ctx, query.LiveSessionOfIdentityParams{ID: sessionID, IdentityID: identityID, Now: now})
	if errors.Is(err, sql.ErrNoRows) {
		return domainerr.New("INVALID_CREDENTIAL", "Credential is invalid, revoked, or expired")
	}
	return err
}

// Keep moves this browser's subscription to the session it signed in with
// now, so that signing out ends it. false when the server has none for it
// and this person: the browser may drop its own. One chosen before it gave
// its model gets that name now.
func (p *Push) Keep(ctx context.Context, identityID, sessionID, endpoint string, name BrowserName) (bool, error) {
	c, err := Parse(endpoint)
	if err != nil {
		return false, refusePush(ReasonInvalid)
	}
	kept := false
	err = p.Auth.Store().Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		if err := liveSession(ctx, q, identityID, sessionID, p.now().UnixMicro()); err != nil {
			return err
		}
		n, err := q.MovePushSubscription(ctx, query.MovePushSubscriptionParams{AuthSessionID: sessionID, EndpointHash: endpointHash(c.URL), IdentityID: identityID})
		kept = n > 0
		if err != nil || !kept || name.model() == "" {
			return err
		}
		return q.NamePushSubscription(ctx, query.NamePushSubscriptionParams{Name: sql.NullString{String: name.model(), Valid: true},
			EndpointHash: endpointHash(c.URL), IdentityID: identityID, Label: sql.NullString{String: name.Label, Valid: true}})
	})
	return kept, err
}

// Rename gives one of the person's browsers the name they chose.
func (p *Push) Rename(ctx context.Context, identityID, id, name, requestID string) error {
	name = auth.CleanMachineName(name)
	if n := utf8.RuneCountInString(name); n < 1 || n > auth.MachineNameMax {
		return domainerr.New("VALIDATION_FAILED", "name: must be 1 to 64 visible characters")
	}
	return p.Auth.Store().Write(ctx, func(tx *storage.Tx) error {
		q := query.New(tx)
		row, err := findBrowser(ctx, q, identityID, id)
		if err != nil {
			return err
		}
		if row == nil {
			return errNoBrowser
		}
		if row.Name.String == name {
			return nil
		}
		if _, err := q.RenamePushSubscription(ctx, query.RenamePushSubscriptionParams{Name: sql.NullString{String: name, Valid: true}, ID: id, IdentityID: identityID}); err != nil {
			return err
		}
		_, err = audit.Record(ctx, tx, audit.Event{
			Type: EventRenamed, Decision: audit.Info, ActorIdentityID: &identityID, RequestID: &requestID,
			Resource: jsvalue.Object{{Key: "identityId", Value: identityID}, {Key: "subscriptionId", Value: id}},
			Metadata: jsvalue.Object{{Key: "previousName", Value: hostOrNull(row.Name.String)}, {Key: "name", Value: name}},
		})
		return err
	})
}

var errNoBrowser = domainerr.New("RESOURCE_NOT_FOUND", "This device no longer gets notifications")

// Remove forgets one of the person's browsers; one that is not theirs, or
// gone, is not an error.
func (p *Push) Remove(ctx context.Context, identityID, id, requestID string) error {
	return p.Auth.Store().Write(ctx, func(tx *storage.Tx) error {
		row, err := findBrowser(ctx, query.New(tx), identityID, id)
		if err != nil || row == nil {
			return err
		}
		return p.remove(ctx, tx, *row, "removed", &requestID)
	})
}

func (p *Push) remove(ctx context.Context, tx *storage.Tx, row query.PushSubscription, reason string, requestID *string) error {
	n, err := query.New(tx).DeletePushSubscription(ctx, query.DeletePushSubscriptionParams{ID: row.ID, IdentityID: row.IdentityID})
	if err != nil || n == 0 {
		return err
	}
	return recordUnsubscribed(ctx, tx, row, reason, requestID)
}

// recordUnsubscribed records a browser that gets nothing any more. Only a
// person's own removal has an actor.
func recordUnsubscribed(ctx context.Context, tx *storage.Tx, row query.PushSubscription, reason string, requestID *string) error {
	e := audit.Event{Type: EventUnsubscribed, Decision: audit.Info, RequestID: requestID,
		Resource: jsvalue.Object{{Key: "identityId", Value: row.IdentityID}, {Key: "subscriptionId", Value: row.ID}},
		Metadata: jsvalue.Object{{Key: "name", Value: hostOrNull(row.Name.String)}, {Key: "reason", Value: reason}}}
	if reason == "removed" {
		e.ActorIdentityID = &row.IdentityID
	}
	_, err := audit.Record(ctx, tx, e)
	return err
}

func findBrowser(ctx context.Context, q *query.Queries, identityID, id string) (*query.PushSubscription, error) {
	rows, err := q.PushSubscriptionsOf(ctx, identityID)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.ID == id {
			return &r, nil
		}
	}
	return nil, nil
}

// Test sends one of the person's browsers a notification now and answers
// how it went: delivered, failed or gone.
func (p *Push) Test(ctx context.Context, identityID, id string) (string, error) {
	row, err := findBrowser(ctx, query.New(p.Auth.Store().Reader()), identityID, id)
	if err != nil {
		return "", err
	}
	if row == nil {
		return "", errNoBrowser
	}
	if err := p.countTest(identityID); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, positive(p.Timeout, DefaultTimeout))
	defer cancel()
	o := p.push(ctx, *row, "test", Message{Title: "It works", Body: "You'll see a message like this when a computer of yours asks for more time.",
		Click: strings.TrimSuffix(p.Dashboard, "/") + "/account/machines"})
	return o.result, nil
}

func (p *Push) countTest(identityID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	recent := []time.Time{}
	for _, at := range p.tests[identityID] {
		if now.Sub(at) < testWindow {
			recent = append(recent, at)
		}
	}
	if len(recent) >= testsPerWindow {
		retryAt := auth.ISO(recent[0].Add(testWindow).UnixMicro())
		return &domainerr.Error{Code: "RATE_LIMITED", Message: "Too many test notifications; try again after " + retryAt,
			Details: jsvalue.Object{{Key: "retryAt", Value: retryAt}}}
	}
	if p.tests == nil {
		p.tests = map[string][]time.Time{}
	}
	p.tests[identityID] = append(recent, now)
	return nil
}

// deliver sends one queued alert to every browser its person has now, side
// by side.
func (p *Push) deliver(ctx context.Context, j *job) outcome {
	rows, err := query.New(p.Auth.Store().Reader()).PushSubscriptionsOf(ctx, j.identityID)
	if errors.Is(ctx.Err(), context.Canceled) {
		return outcome{result: "dropped"}
	}
	if err != nil {
		return outcome{result: "failed", reason: "storage"}
	}
	results := make([]outcome, len(rows))
	var wg sync.WaitGroup
	for i, row := range rows {
		wg.Go(func() { results[i] = p.push(ctx, row, j.requestID, j.msg) })
	}
	wg.Wait()
	// The queue logs one outcome: the first that failed, else delivered.
	out := outcome{result: "none"}
	for _, o := range results {
		if o.result == pushDelivered && out.result == "none" || o.result != pushDelivered && (out.result == "none" || out.result == pushDelivered) {
			out = o
		}
	}
	return out
}

// push sends m to one browser, keeps how it went and forgets a browser that
// is gone.
func (p *Push) push(ctx context.Context, row query.PushSubscription, tag string, m Message) outcome {
	o := p.post(ctx, row, tag, m)
	if o.result == pushFailed && errors.Is(ctx.Err(), context.Canceled) {
		o = outcome{result: "dropped"}
	}
	if o.result == "dropped" {
		return o // the request closed meanwhile: nothing to keep
	}
	if o.result == pushGone && p.now().UnixMicro()-row.CreatedAt < settleTime.Microseconds() {
		o.result, o.reason = pushFailed, "too-new"
	}
	// The result is kept although ctx, the sending's, may be over.
	err := p.Auth.Store().Write(context.WithoutCancel(ctx), func(tx *storage.Tx) error {
		if o.result == pushGone {
			return p.remove(ctx, tx, row, pushGone, nil)
		}
		return query.New(tx).RecordPushResult(ctx, query.RecordPushResultParams{
			Now: sql.NullInt64{Int64: p.now().UnixMicro(), Valid: true}, Result: sql.NullString{String: o.result, Valid: true}, ID: row.ID})
	})
	if err != nil {
		p.alerts().log().Warn("varlatchd: a phone notification's result could not be kept", "subscriptionId", row.ID, "error", err)
	}
	return o
}

func (p *Push) post(ctx context.Context, row query.PushSubscription, tag string, m Message) outcome {
	key, sub, ok := p.open(ctx, row)
	if !ok {
		return outcome{result: pushFailed, reason: "unreadable"}
	}
	payload, err := json.Marshal(pushMessage(tag, m))
	if err != nil {
		return outcome{result: pushFailed, reason: "request"}
	}
	req, err := webpush.Request(key, sub, payload, webpush.Options{TTL: pushTTL, Subject: pushSubject, Now: p.now()})
	if err != nil {
		return outcome{result: pushFailed, reason: "request"}
	}
	resp, err := p.httpClient().Do(req.WithContext(ctx))
	if resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
	if err != nil {
		o := classify(ctx, err, resp)
		if o.result != "dropped" {
			if o.reason == "" {
				o.reason = o.result
			}
			o.result = pushFailed
		}
		return o
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return outcome{result: pushDelivered, status: resp.StatusCode}
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return outcome{result: pushGone, status: resp.StatusCode}
	}
	return outcome{result: pushFailed, reason: "status", status: resp.StatusCode}
}

// pushMessage is the declarative format Safari shows by itself
// (webkit.org/blog/16535); the dashboard's sw.js shows it elsewhere. Every
// part is cut so the whole always fits.
func pushMessage(tag string, m Message) map[string]any {
	return map[string]any{"web_push": 8030, "notification": map[string]any{
		"title": clip(m.Title, maxTitle), "body": clip(m.Body, 512), "navigate": clickURL(m.Click), "tag": tag, "lang": "en",
	}}
}

func (p *Push) open(ctx context.Context, row query.PushSubscription) (webpush.Key, webpush.Subscription, bool) {
	var sub webpush.Subscription
	k, err := query.New(p.Auth.Store().Reader()).PushKey(ctx)
	if err != nil {
		return webpush.Key{}, sub, false
	}
	raw, ok := openSealed(p.RootKeys, k.RootKekVersion, k.PrivateEnvelope, envelope.PushKeyContext())
	if !ok {
		return webpush.Key{}, sub, false
	}
	defer clear(raw)
	key, err := webpush.ParseKey(raw)
	if err != nil {
		return webpush.Key{}, sub, false
	}
	plain, ok := openSealed(p.RootKeys, row.RootKekVersion, row.SubscriptionEnvelope, envelope.PushSubscriptionContext(row.ID, row.IdentityID))
	if !ok {
		return webpush.Key{}, sub, false
	}
	defer clear(plain)
	return key, sub, json.Unmarshal(plain, &sub) == nil
}

func (p *Push) httpClient() *http.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client == nil {
		p.client = p.Policy.SingleRequestClient(outbound.Push)
	}
	return p.client
}

func endpointHash(endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return hex.EncodeToString(sum[:])
}
