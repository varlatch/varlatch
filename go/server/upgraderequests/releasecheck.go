// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/domainerr"
	"github.com/varlatch/varlatch/go/server/outbound"
)

const (
	// DailyCheckInterval is how often varlatchd checks for newer releases in
	// container managed mode (ADR-0076 Decision 11).
	DailyCheckInterval = 24 * time.Hour

	defaultReleasesAPIURL = "https://api.github.com/repos/" + release.Repository + "/releases?per_page=100"
	maxReleasesPageBytes  = 4 << 20
	maxReleasesPages      = 20
	minGoRelease          = "0.50.0"
	targetImageAsset      = "varlatchd-image.txt"
	maxImageAssetBytes    = 4 << 10
)

// ReleaseChecker runs the daily release check inside varlatchd in container
// managed mode (ADR-0076 Decision 11), through the outbound policy, writing
// release-check.json and release-target.json into DataDir.
type ReleaseChecker struct {
	DataDir          string
	Running          string
	AllowPrereleases bool
	Source           ReleaseSource
	ListClient       *http.Client
	ListURL          string // empty -> GitHub API; non-empty only for unsigned dev/tests
	UserAgent        string
	Trusted          func(context.Context) (root.TrustedMaterial, error)
	AllowUnsigned    func() bool
	Enabled          func() bool
	Now              func() time.Time
	Log              *slog.Logger

	// checking is held by the check under way, the daily one or CheckNow's.
	checking sync.Mutex
	// life is Open's context, which CheckNow's checks end with. Nil before:
	// ListURL is not settled yet, and CheckNow refuses.
	life atomic.Pointer[context.Context]
}

func (c *ReleaseChecker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// RunLoop waits for startOpen, exits immediately unless Enabled() is true
// (container managed mode), and then runs CheckOnce daily inside admit().
func (c *ReleaseChecker) RunLoop(ctx context.Context, interval, settleDelay time.Duration, startOpen <-chan struct{}, admit func() (func(), bool)) {
	select {
	case <-startOpen:
	case <-ctx.Done():
		return
	}
	if c.Enabled != nil && !c.Enabled() {
		return
	}
	if interval <= 0 {
		interval = DailyCheckInterval
	}
	firstWait := settleDelay
	if rc, err := release.ReadReleaseCheck(c.DataDir); err == nil && rc != nil {
		if at, perr := time.Parse(time.RFC3339, rc.LastAttempt.CheckedAt); perr == nil {
			if age := c.now().Sub(at); age >= 0 && age < interval {
				remaining := interval - age
				if remaining > firstWait {
					firstWait = remaining
				}
			}
		}
	}
	timer := time.NewTimer(firstWait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if c.Enabled != nil && !c.Enabled() {
			return
		}
		if leave, ok := admit(); ok {
			checkCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if err := c.CheckOnce(checkCtx); err != nil && ctx.Err() == nil && c.Log != nil {
				c.Log.Warn("managed daily release check failed", "error", err)
			}
			cancel()
			leave()
		}
		timer.Reset(interval)
	}
}

type githubReleaseEntry struct {
	TagName     string `json:"tag_name"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
	PublishedAt string `json:"published_at"`
}

var linkNextPattern = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// errNotRecorded marks a check whose finding could not be written.
var errNotRecorded = errors.New("recording release-check.json")

// CheckNowTimeout bounds a check an Installation Admin asks for.
const CheckNowTimeout = 45 * time.Second

// Open lets CheckNow run until ctx ends (varlatchd stops); the fields are
// not changed after it.
func (c *ReleaseChecker) Open(ctx context.Context) { c.life.Store(&ctx) }

// Available is whether CheckNow runs a check: in container managed mode,
// once varlatchd is open. A host's own check stays the host's (ADR-0049).
func (c *ReleaseChecker) Available() bool {
	return c.life.Load() != nil && (c.Enabled == nil || c.Enabled())
}

// CheckNow is the daily check, run now because an Installation Admin asked.
// One check runs at a time. A look that found no answer is not an error:
// the record says why, as it does for the daily check.
func (c *ReleaseChecker) CheckNow() error {
	if !c.Available() {
		return domainerr.NotFound("Release check")
	}
	if !c.checking.TryLock() {
		return stateChanged("checking", "A release check is already running: wait a moment")
	}
	defer c.checking.Unlock()
	// Not the request's context: a browser that goes away must not leave a
	// failed check on record.
	ctx, cancel := context.WithTimeout(*c.life.Load(), CheckNowTimeout)
	defer cancel()
	if err := c.checkOnce(ctx); errors.Is(err, errNotRecorded) {
		return err
	}
	return nil
}

// CheckOnce is one check, after any under way has ended.
func (c *ReleaseChecker) CheckOnce(ctx context.Context) error {
	c.checking.Lock()
	defer c.checking.Unlock()
	return c.checkOnce(ctx)
}

// checkOnce queries the release list, records release-check.json, and when a
// newer release is found verifies and records release-target.json.
func (c *ReleaseChecker) checkOnce(ctx context.Context) error {
	if c.Enabled != nil && !c.Enabled() {
		return nil
	}
	now := c.now()
	latest, published, listErr := c.findNewest(ctx)
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err() // varlatchd stops: not a failed check
	}
	if listErr != nil {
		failClass := classifyCheckFailure(listErr)
		if _, rerr := release.RecordReleaseCheck(c.DataDir, release.CheckOutcome{
			Repo:   release.Repository,
			Failed: failClass,
		}, now); rerr != nil {
			return fmt.Errorf("%w: %w (the check itself: %w)", errNotRecorded, rerr, listErr)
		}
		return listErr
	}

	var pubPtr *string
	if published != "" {
		if _, err := time.Parse(time.RFC3339, published); err == nil {
			pubPtr = &published
		}
	}
	if _, err := release.RecordReleaseCheck(c.DataDir, release.CheckOutcome{
		Repo:       release.Repository,
		Latest:     &release.Latest{Version: latest, PublishedAt: pubPtr},
		ReleaseSet: true,
	}, now); err != nil {
		return fmt.Errorf("%w: %w", errNotRecorded, err)
	}

	if cmp, ok := release.CompareVersions(latest, c.Running); ok && cmp > 0 {
		if err := c.verifyAndRecordTarget(ctx, latest, now); err != nil && c.Log != nil {
			c.Log.Warn("managed release check could not verify the newer release or the ones before it", "version", latest, "error", err)
		}
	}
	return nil
}

func (c *ReleaseChecker) findNewest(ctx context.Context) (string, string, error) {
	if c.ListClient == nil {
		return "", "", &release.UnreachableError{Err: errors.New("no HTTP client configured for release check")}
	}
	rawURL := c.ListURL
	if rawURL == "" {
		rawURL = defaultReleasesAPIURL
	}
	allowPre := c.AllowPrereleases || release.Prerelease(c.Running)
	bestVer := ""
	bestPub := ""

	nextURL := rawURL
	for page := 0; page < maxReleasesPages && nextURL != ""; page++ {
		if c.ListURL == "" {
			u, err := url.Parse(nextURL)
			if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "api.github.com") {
				return "", "", fmt.Errorf("refusing unexpected release list URL %q", nextURL)
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return "", "", err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		res, err := c.ListClient.Do(req)
		if err != nil {
			return "", "", &release.UnreachableError{Err: err}
		}
		body, readErr := io.ReadAll(io.LimitReader(res.Body, maxReleasesPageBytes+1))
		_ = res.Body.Close()
		if readErr != nil {
			return "", "", &release.UnreachableError{Err: readErr}
		}
		if res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusTooManyRequests {
			return "", "", errors.New("GitHub API rate limit reached")
		}
		if res.StatusCode >= 500 {
			return "", "", &release.UnreachableError{Err: fmt.Errorf("GitHub API answered %d", res.StatusCode)}
		}
		if res.StatusCode != http.StatusOK {
			return "", "", fmt.Errorf("GitHub API answered %d", res.StatusCode)
		}
		if int64(len(body)) > maxReleasesPageBytes {
			return "", "", errors.New("GitHub release list page too large")
		}
		var entries []githubReleaseEntry
		if err := json.Unmarshal(body, &entries); err != nil {
			return "", "", fmt.Errorf("invalid GitHub release list: %w", err)
		}
		for _, e := range entries {
			if e.Draft {
				continue
			}
			v := strings.TrimPrefix(e.TagName, "v")
			if !release.ValidVersion(v) {
				continue
			}
			if (e.Prerelease || release.Prerelease(v)) && !allowPre {
				continue
			}
			if cmp, ok := release.CompareVersions(v, minGoRelease); !ok || cmp < 0 {
				continue
			}
			if bestVer == "" {
				bestVer, bestPub = v, e.PublishedAt
			} else if cmp, ok := release.CompareVersions(v, bestVer); ok && cmp > 0 {
				bestVer, bestPub = v, e.PublishedAt
			}
		}
		nextURL = ""
		if m := linkNextPattern.FindStringSubmatch(res.Header.Get("Link")); len(m) == 2 {
			nextURL = m[1]
		}
	}
	if bestVer == "" {
		return "", "", errors.New("no release found")
	}
	return bestVer, bestPub, nil
}

// verifyAndRecordTarget verifies version, the newest release, and records
// what it declares, or why it could not be verified; and, when it does not
// follow the running release, the releases in between.
func (c *ReleaseChecker) verifyAndRecordTarget(ctx context.Context, version string, now time.Time) error {
	trusted := release.TrustedOnce(c.Trusted)
	newest, newestSums, err := c.verifyTarget(ctx, version, trusted)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err() // varlatchd stops: not a failed check
		}
		var unreach *release.UnreachableError
		isUnreach := errors.As(err, &unreach) || outbound.RefusalOf(err) != nil
		class := release.TargetFailure(err, isUnreach)
		_, _ = release.RecordReleaseTarget(c.DataDir, release.Target{
			Version: version,
			Failed:  &class,
		}, now)
		return err
	}
	if _, err := release.RecordReleaseTarget(c.DataDir, release.Target{
		Version:  version,
		Verified: &newest,
	}, now); err != nil {
		return err
	}
	if p := newest.Previous; p == nil || p.Version == c.Running {
		return nil
	}
	path, err := release.FindReleasePath(ctx, c.Running, version, func(ctx context.Context, v string) (release.VerifiedTarget, string, error) {
		if v == version {
			return newest, newestSums, nil
		}
		return c.verifyTarget(ctx, v, trusted)
	})
	if err == nil {
		_, err = release.RecordReleasePath(c.DataDir, path, now)
	}
	if err != nil {
		return fmt.Errorf("the releases between %s and %s: %w", c.Running, version, err)
	}
	return nil
}

// verifyTarget is what version declares, verified as an upgrade would,
// and the SHA-256 of its SHA256SUMS.
func (c *ReleaseChecker) verifyTarget(ctx context.Context, version string, trusted func(context.Context) (root.TrustedMaterial, error)) (release.VerifiedTarget, string, error) {
	var none release.VerifiedTarget
	if c.Source == nil {
		return none, "", &release.UnreachableError{Err: errors.New("no release download source")}
	}
	sumsBytes, err := c.Source.Get(ctx, version, "SHA256SUMS", upgraderequest.MaxSumsBytes)
	if err != nil {
		return none, "", err
	}
	allowUnsigned := c.AllowUnsigned != nil && c.AllowUnsigned()
	bundleBytes, berr := c.Source.Get(ctx, version, "SHA256SUMS.sigstore.json", upgraderequest.MaxBundleBytes)
	var sums release.Sums
	switch {
	case berr == nil:
		if trusted == nil {
			return none, "", errors.New("no trusted root configured")
		}
		tm, terr := trusted(ctx)
		if terr != nil {
			return none, "", &release.UnreachableError{Err: terr}
		}
		v, verr := release.NewVerifier(tm)
		if verr != nil {
			return none, "", verr
		}
		sums, err = v.VerifySums(version, sumsBytes, bundleBytes)
		if err != nil {
			return none, "", fmt.Errorf("SHA256SUMS does NOT verify: %w", err)
		}
	case allowUnsigned && errors.Is(berr, release.ErrNotFound):
		if _, uerr := c.Source.Get(ctx, version, "UNSIGNED", upgraderequest.MaxUnsignedMarkerBytes); uerr != nil {
			return none, "", uerr
		}
		sums, err = release.ParseSumsWithRole(release.RoleRelease, version, sumsBytes)
		if err != nil {
			return none, "", err
		}
	default:
		return none, "", berr
	}

	manifestWant, ok := sums[release.ManifestAsset]
	if !ok {
		return none, "", fmt.Errorf("SHA256SUMS does not list %s", release.ManifestAsset)
	}
	imageWant, ok := sums[targetImageAsset]
	if !ok {
		return none, "", fmt.Errorf("SHA256SUMS does not list %s", targetImageAsset)
	}
	manifestBytes, err := c.Source.Get(ctx, version, release.ManifestAsset, upgraderequest.MaxManifestBytes)
	if err != nil {
		return none, "", err
	}
	if sha256.Sum256(manifestBytes) != manifestWant {
		return none, "", fmt.Errorf("%s does not match SHA256SUMS", release.ManifestAsset)
	}
	imageBytes, err := c.Source.Get(ctx, version, targetImageAsset, maxImageAssetBytes)
	if err != nil {
		return none, "", err
	}
	if sha256.Sum256(imageBytes) != imageWant {
		return none, "", fmt.Errorf("%s does not match SHA256SUMS", targetImageAsset)
	}
	m, err := release.ParseManifest(manifestBytes)
	if err != nil || m.Version != version {
		if err == nil {
			err = fmt.Errorf("release.json version %q does not match %q", m.Version, version)
		}
		return none, "", err
	}
	img := strings.TrimSpace(string(imageBytes))
	if !release.ValidImageReference(version, img) {
		return none, "", fmt.Errorf("invalid image reference %q in %s", img, targetImageAsset)
	}
	digest := sha256.Sum256(sumsBytes)
	return release.VerifiedTargetOf(m, img), hex.EncodeToString(digest[:]), nil
}

// VerifiedSums is the SHA-256 of version's SHA256SUMS, the release verified
// now as an upgrade would (Service.VerifiedSums).
func (c *ReleaseChecker) VerifiedSums(ctx context.Context, version string) (string, error) {
	_, sums, err := c.verifyTarget(ctx, version, c.Trusted)
	return sums, err
}

func classifyCheckFailure(err error) string {
	if outbound.RefusalOf(err) != nil {
		return "unreachable"
	}
	var unreach *release.UnreachableError
	if errors.As(err, &unreach) {
		return "unreachable"
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "rate limit"):
		return "rate-limited"
	case strings.Contains(low, "no release"):
		return "not-found"
	default:
		return "invalid-answer"
	}
}
