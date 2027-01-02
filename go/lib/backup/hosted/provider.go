// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Authenticated provider requests: the Archive Read Key's calls to the
// storage provider, the only hosted requests that carry a signature. The
// provider is pinned by the destination (archiveStore), never by the key, and
// the key must match it before any call (ReadKey.Match). https only,
// path-style addressing (every request goes to the pinned origin itself), no
// user information, redirects refused, never through a proxy, on a pool of
// their own with the address check on every connection. Only the calls a
// check needs, on one object name in the pinned bucket: list its versions,
// read their retention, read one version. Their errors are a closed list of
// reasons; the SDK's own text, which can carry the access key ID or a signed
// URL, is never shown.

// RouteProvider names the provider's requests in a failure.
const RouteProvider Route = "archive store"

// Provider limits.
const (
	// maxVersions bounds the versions of one object name considered: each
	// costs a retention read.
	maxVersions = 100
	// maxProviderObjects bounds a bare machine's listing of a slot.
	maxProviderObjects = maxListingItems
	// listingPageKeys is a version listing page's size: with
	// maxListingAnswer, about 2 KiB per entry, several times a real one.
	listingPageKeys = 500
	// maxListingAnswer bounds a version listing's answer, and
	// maxSmallAnswer every other answer but the archive's own bytes (a
	// retention read, and every error): read past them, the answer is
	// refused before the SDK has decoded it.
	maxListingAnswer = 1 << 20
	maxSmallAnswer   = 64 << 10
)

// errAnswerTooLarge is a provider answer longer than its bound.
var errAnswerTooLarge = errors.New("the answer is larger than it can be")

// errAnswerStalled is a provider answer whose body brought no byte for
// the stall limit.
var errAnswerStalled = errors.New("the answer stalled")

// boundedClient bounds every provider answer's body before the SDK reads it,
// the archive's own GET included: the SDK buffers an error's body, decodes a
// listing whole, and drains a body whose headers it refuses (a malformed
// Last-Modified) before Fetch's own guards ever see it. So every body is read
// through a bound and a stall limit here; the archive's bound is its expected
// size plus one byte (callWatch), and Fetch's own guards stay. do is the
// storage transport's client (its pool, address check and redirect refusal).
type boundedClient struct {
	do    func(*http.Request) (*http.Response, error)
	stall time.Duration
}

func (b boundedClient) Do(req *http.Request) (*http.Response, error) {
	resp, err := b.do(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	w, _ := req.Context().Value(callWatchKey{}).(*callWatch)
	if w != nil && w.size > 0 {
		w.status = resp.StatusCode
		w.versions = resp.Header.Values(headerVersion)
	}
	limit := answerBound(req, resp.StatusCode, w)
	resp.Body = newBoundedBody(resp.Body, limit, resp.ContentLength > limit, b.stall, w)
	return resp, nil
}

// callWatch is one SDK call's: the archive's expected size when the call is
// its read (0 otherwise), and whether an answer of the call went past its
// bound or stalled. The SDK may parse a complete answer and only log what its
// reader said after it (padding past the closing tag), so the caller asks the
// watch after each call (exceeded) and fails the call. ended is a read of an
// answer that failed once the call's context had ended (its request
// deadline): the SDK may have parsed the answer and only logged the error of
// the drain after it.
type callWatch struct {
	ctx      context.Context
	size     int64
	status   int
	versions []string
	exceeded atomic.Bool
	stalled  atomic.Bool
	ended    atomic.Bool
}

type callWatchKey struct{}

// watchCall is ctx with a fresh watch for one call; size is the archive's
// expected size for its read, else 0.
func watchCall(ctx context.Context, size int64) (context.Context, *callWatch) {
	w := &callWatch{size: size}
	w.ctx = context.WithValue(ctx, callWatchKey{}, w)
	return w.ctx, w
}

// failed is the call's failure as the watch saw it, nil when none: the
// reason is the closed list's. answered is whether the SDK gave an answer: one
// given after the call's context ended is a failure too, whichever read the
// deadline ended.
func (w *callWatch) failed(step string, answered bool) error {
	switch {
	case w.exceeded.Load():
		return &ProviderError{Step: step, Reason: ReasonMalformed + " (too large)"}
	case w.stalled.Load():
		return &ProviderError{Step: step, Reason: ReasonNetwork + " (no progress)"}
	case w.ended.Load(), answered && w.ctx.Err() != nil:
		return &ProviderError{Step: step, Reason: ReasonNetwork + " (request deadline)"}
	}
	return nil
}

// answerBound is the bound of an answer to req: the archive's read (a
// 2xx versioned GET) is bounded by its expected size plus one byte, and by
// the small bound when no size is known for it; never exempt.
func answerBound(req *http.Request, status int, w *callWatch) int64 {
	q := req.URL.Query()
	switch {
	case status < 200 || status > 299:
		return maxSmallAnswer
	case q.Has("versions"):
		return maxListingAnswer
	case req.Method == http.MethodGet && q.Has("versionId") && !q.Has("retention") && w != nil && w.size > 0:
		return w.size + 1
	}
	return maxSmallAnswer
}

// boundedBody reads at most left bytes; one more is errAnswerTooLarge,
// as is a Content-Length above the bound (over), before any byte. No byte
// for stall (when set) closes the answer: errAnswerStalled. The watch,
// when there is one, records either.
type boundedBody struct {
	rc      io.ReadCloser
	left    int64
	over    bool
	watch   *callWatch
	stall   time.Duration
	timer   *time.Timer
	stalled atomic.Bool
}

func newBoundedBody(rc io.ReadCloser, limit int64, over bool, stall time.Duration, w *callWatch) *boundedBody {
	b := &boundedBody{rc: rc, left: limit, over: over, watch: w, stall: stall}
	if stall > 0 {
		b.timer = time.AfterFunc(stall, func() {
			b.stalled.Store(true)
			rc.Close()
		})
	}
	return b
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.over {
		b.note(errAnswerTooLarge)
		return 0, errAnswerTooLarge
	}
	if b.stalled.Load() {
		b.note(errAnswerStalled)
		return 0, errAnswerStalled
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	if b.stalled.Load() {
		b.note(errAnswerStalled)
		return 0, errAnswerStalled
	}
	if err != nil && err != io.EOF && b.watch != nil && b.watch.ctx != nil && b.watch.ctx.Err() != nil {
		// The call's deadline ended this read: a failure, also when the
		// SDK already parsed the answer and was only draining it.
		b.watch.ended.Store(true)
	}
	if n > 0 && b.timer != nil {
		b.timer.Reset(b.stall)
	}
	if int64(n) > b.left {
		b.over = true
		b.note(errAnswerTooLarge)
		return int(b.left), errAnswerTooLarge
	}
	b.left -= int64(n)
	return n, err
}

func (b *boundedBody) note(err error) {
	if b.watch == nil {
		return
	}
	if err == errAnswerStalled {
		b.watch.stalled.Store(true)
	} else {
		b.watch.exceeded.Store(true)
	}
}

func (b *boundedBody) Close() error {
	if b.timer != nil {
		b.timer.Stop()
	}
	return b.rc.Close()
}

// Provider reasons (the closed list).
const (
	ReasonRefused   = "refused"
	ReasonNotFound  = "not found"
	ReasonNetwork   = "network"
	ReasonMalformed = "malformed"
)

// ProviderError is a provider request that failed: the step and one of
// the closed reasons, nothing else.
type ProviderError struct {
	Step   string
	Reason string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("the archive store's answer to %s: %s", e.Step, e.Reason)
}

// providerReason maps an SDK error to a closed reason.
func providerReason(err error) string {
	var re *smithyhttp.ResponseError
	var ae smithy.APIError
	status := 0
	if errors.As(err, &re) {
		status = re.HTTPStatusCode()
	}
	code := ""
	if errors.As(err, &ae) {
		code = ae.ErrorCode()
	}
	switch {
	case status == 401 || status == 403 || code == "AccessDenied" || code == "InvalidAccessKeyId" || code == "SignatureDoesNotMatch":
		return ReasonRefused
	case status == 404 || code == "NoSuchKey" || code == "NoSuchVersion" || code == "NoSuchBucket":
		return ReasonNotFound
	case status >= 300 && status <= 399:
		return ReasonMalformed
	case errors.Is(err, errAnswerTooLarge):
		return ReasonMalformed + " (too large)"
	case errors.Is(err, errAnswerStalled):
		return ReasonNetwork + " (no progress)"
	case status == 0 && !errors.As(err, &ae):
		return ReasonNetwork
	}
	return ReasonMalformed
}

// noLockConfiguration is a version with no retention: not locked.
func noLockConfiguration(err error) bool {
	var ae smithy.APIError
	return errors.As(err, &ae) && (ae.ErrorCode() == "NoSuchObjectLockConfiguration" || ae.ErrorCode() == "ObjectLockConfigurationNotFoundError")
}

// Provider is the Archive Read Key's client of one pinned store and slot.
type Provider struct {
	s3     *s3.Client
	bucket string
	prefix string
	stall  time.Duration
	now    func() time.Time
}

// ProviderOptions adjust a Provider.
type ProviderOptions struct {
	Storage StorageOptions
	Now     func() time.Time
}

// NewProvider is the client of store with key, for the slot installationRef
// of installationID ("" on a bare machine): refused, with no call made,
// unless the key matches them.
func NewProvider(store backup.ArchiveStore, key *ReadKey, installationRef, installationID string, o ProviderOptions) (*Provider, error) {
	if key == nil {
		return nil, errors.New("hosted: no Archive Read Key")
	}
	if err := key.Match(store, installationRef, installationID); err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	// The download's transport (the address check, the answer's headers
	// bounded), with every answer's body bounded too.
	transport := newDownloads(o.Storage)
	origin, _ := backup.HTTPSOrigin(store.Endpoint)
	client := s3.New(s3.Options{
		Region:                     store.Region,
		BaseEndpoint:               aws.String(origin),
		UsePathStyle:               true,
		Credentials:                credentials.NewStaticCredentialsProvider(key.AccessKeyID, string(key.SecretAccessKey), ""),
		RetryMaxAttempts:           1,
		HTTPClient:                 boundedClient{do: transport.client.Do, stall: transport.stall},
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return &Provider{s3: client, bucket: store.Bucket, prefix: installationRef + "/", stall: transport.stall, now: o.Now}, nil
}

// Version is one stored version of an archive.
type Version struct {
	ArchiveID   string
	VersionID   string
	Size        int64
	RetainUntil time.Time
	// LastModified is the store's own time for the version, zero when it
	// named none.
	LastModified time.Time
}

// objectName is the archive's object name in the slot.
func (p *Provider) objectName(archiveID string) string { return p.prefix + archiveID + ".vltbak" }

var archiveObject = regexp.MustCompile(`^([a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})\.vltbak$`)

// versions lists the versions under prefix (one object name, or the
// slot), at most limit, delete markers left out.
func (p *Provider) versions(ctx context.Context, prefix string, limit int) ([]Version, error) {
	var out []Version
	err := p.visitVersions(ctx, prefix, func(v types.ObjectVersion) error {
		name := aws.ToString(v.Key)
		m := archiveObject.FindStringSubmatch(strings.TrimPrefix(name, p.prefix))
		if !strings.HasPrefix(name, p.prefix) || m == nil || aws.ToString(v.VersionId) == "" {
			return nil
		}
		if len(out) >= limit {
			return &ProviderError{Step: "the version listing", Reason: ReasonMalformed + " (too many versions)"}
		}
		out = append(out, Version{ArchiveID: m[1], VersionID: aws.ToString(v.VersionId), Size: aws.ToInt64(v.Size), LastModified: aws.ToTime(v.LastModified)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (p *Provider) visitVersions(ctx context.Context, prefix string, visit func(types.ObjectVersion) error) error {
	var keyMarker, versionMarker *string
	seen := make(map[[2]string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxListingPages {
			return &ProviderError{Step: "the version listing", Reason: ReasonMalformed}
		}
		rctx, cancel := context.WithTimeout(ctx, requestDeadline)
		rctx, w := watchCall(rctx, 0)
		got, err := p.s3.ListObjectVersions(rctx, &s3.ListObjectVersionsInput{Bucket: &p.bucket, Prefix: &prefix, KeyMarker: keyMarker, VersionIdMarker: versionMarker, MaxKeys: aws.Int32(listingPageKeys)})
		werr := w.failed("the version listing", err == nil)
		cancel()
		if werr != nil {
			return werr
		}
		if err != nil {
			return &ProviderError{Step: "the version listing", Reason: providerReason(err)}
		}
		for _, v := range got.Versions {
			if err := visit(v); err != nil {
				return err
			}
		}
		if !aws.ToBool(got.IsTruncated) {
			return nil
		}
		keyMarker, versionMarker = got.NextKeyMarker, got.NextVersionIdMarker
		marker := [2]string{aws.ToString(keyMarker), aws.ToString(versionMarker)}
		if _, repeated := seen[marker]; repeated || marker == [2]string{} {
			return &ProviderError{Step: "the version listing", Reason: ReasonMalformed}
		}
		seen[marker] = struct{}{}
	}
}

// retainUntil is a version's lock date; zero when it has none.
func (p *Provider) retainUntil(ctx context.Context, v Version) (time.Time, error) {
	name := p.objectName(v.ArchiveID)
	rctx, cancel := context.WithTimeout(ctx, requestDeadline)
	defer cancel()
	rctx, w := watchCall(rctx, 0)
	got, err := p.s3.GetObjectRetention(rctx, &s3.GetObjectRetentionInput{Bucket: &p.bucket, Key: &name, VersionId: aws.String(v.VersionID)})
	if err := w.failed("the retention read", err == nil); err != nil {
		return time.Time{}, err
	}
	if noLockConfiguration(err) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, &ProviderError{Step: "the retention read", Reason: providerReason(err)}
	}
	if got.Retention == nil || got.Retention.RetainUntilDate == nil {
		return time.Time{}, nil
	}
	return *got.Retention.RetainUntilDate, nil
}

// ErrNoLockedVersion and ErrSeveralLocked: the one locked version is taken,
// none or several is refused, never guessed.
var (
	ErrNoLockedVersion = errors.New("the archive store holds no locked version of this archive")
	ErrSeveralLocked   = errors.New("the archive store holds several locked versions of this archive: none is taken")
)

// LockedVersion is the one locked version of archiveID.
func (p *Provider) LockedVersion(ctx context.Context, archiveID string) (Version, error) {
	if !uuidPattern.MatchString(archiveID) {
		return Version{}, errors.New("hosted: an invalid archive ID")
	}
	all, err := p.versions(ctx, p.objectName(archiveID), maxVersions)
	if err != nil {
		return Version{}, err
	}
	var locked []Version
	for _, v := range all {
		if v.ArchiveID != archiveID {
			continue
		}
		until, err := p.retainUntil(ctx, v)
		if err != nil {
			return Version{}, err
		}
		if until.After(p.now()) {
			v.RetainUntil = until
			locked = append(locked, v)
		}
	}
	switch len(locked) {
	case 0:
		return Version{}, ErrNoLockedVersion
	case 1:
		return locked[0], nil
	}
	return Version{}, ErrSeveralLocked
}

// List is a bare machine's listing of the slot with the key: every
// archive with exactly one locked version, newest lock first. An archive
// with none (expired, or not yet locked) or several is left out and
// counted.
func (p *Provider) List(ctx context.Context) (listed []Version, skipped int, err error) {
	all, err := p.versions(ctx, p.prefix, maxProviderObjects)
	if err != nil {
		return nil, 0, err
	}
	by := map[string][]Version{}
	var order []string
	for _, v := range all {
		if _, ok := by[v.ArchiveID]; !ok {
			order = append(order, v.ArchiveID)
		}
		by[v.ArchiveID] = append(by[v.ArchiveID], v)
	}
	for _, id := range order {
		var locked []Version
		for _, v := range by[id] {
			until, err := p.retainUntil(ctx, v)
			if err != nil {
				return nil, 0, err
			}
			if until.After(p.now()) {
				v.RetainUntil = until
				locked = append(locked, v)
			}
		}
		if len(locked) != 1 {
			skipped++
			continue
		}
		listed = append(listed, locked[0])
	}
	sortVersions(listed)
	return listed, skipped, nil
}

func sortVersions(v []Version) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && (v[j].RetainUntil.After(v[j-1].RetainUntil) || v[j].RetainUntil.Equal(v[j-1].RetainUntil) && v[j].ArchiveID > v[j-1].ArchiveID); j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// Fetch reads version v of its archive into out, a new file, bounded as
// every download is (fetch.go).
func (p *Provider) Fetch(ctx context.Context, v Version, exp Expect, out string) (Received, error) {
	if err := exp.check(RouteProvider); err != nil {
		return Received{}, err
	}
	if v.Size != exp.Size {
		return Received{}, malformed(RouteProvider, 0, "the stored version's size is not the archive's")
	}
	return p.fetchVersion(ctx, p.objectName(v.ArchiveID), v.VersionID, exp, out, "the archive's read")
}

func (p *Provider) fetchVersion(ctx context.Context, name, version string, exp Expect, out, step string) (Received, error) {
	if err := roomFor(out, exp.Size); err != nil {
		return Received{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, transferDeadline(exp.Size))
	defer cancel()
	// The transport bounds this answer's body too, to the expected size
	// plus one byte and the stall limit (boundedClient), whatever the SDK
	// does with it before it is returned.
	wctx, w := watchCall(ctx, exp.Size)
	got, err := p.s3.GetObject(wctx, &s3.GetObjectInput{Bucket: &p.bucket, Key: &name, VersionId: &version})
	if err != nil {
		if werr := w.failed(step, false); werr != nil {
			return Received{}, werr
		}
		return Received{}, &ProviderError{Step: step, Reason: providerReason(err)}
	}
	defer got.Body.Close()
	// The version read is the one asked for: the answer must name it (a
	// missing x-amz-version-id refuses, as a presigned download's does).
	if len(w.versions) == 0 || w.versions[0] == "" {
		return Received{}, &ProviderError{Step: step, Reason: ReasonMalformed + " (no version named)"}
	}
	if len(w.versions) != 1 || w.versions[0] != version {
		return Received{}, &ProviderError{Step: step, Reason: ReasonMalformed + " (another version)"}
	}
	length := int64(-1)
	if got.ContentLength != nil {
		length = *got.ContentLength
	}
	if err := fetchAnswer(RouteProvider, w.status, length, exp); err != nil {
		return Received{}, err
	}
	return receive(ctx, cancel, got.Body, exp, out, p.stall, RouteProvider)
}
