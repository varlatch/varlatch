// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// The recovery listing and the download (protocol v1), with a Download Token.
// A listing is paged by bytes: the client follows nextCursor until it is
// null, and refuses a cursor over 4,096 bytes, a cursor it already followed,
// an archive ID it already received, and a listing over 1,000 pages or 10,000
// entries. Each is a malformed answer: the listing fails as a whole, never
// shown as a shorter list (L4).

// Listing limits.
const (
	maxCursorBytes  = 4096
	maxListingPages = 1000
	maxListingItems = 10000
	listingPageSize = 100
)

// Listed is one entry of a listing (P9).
type Listed struct {
	ArchiveID   string
	VersionID   string
	Size        int64
	SHA256      string
	DeliveredAt string
	RetainUntil string
	// Reported is the Installation's own claim, display only (L5): nil
	// when absent or invalid, which never fails the listing.
	Reported *Reported
}

// Reported is a listing entry's reported facts, sanitized (D1).
type Reported struct {
	CreatedAt string
	Release   string
}

// decodeListingPage reads one page: its entries and the next cursor (""
// on the last page, C9).
func decodeListingPage(status int, body []byte) ([]Listed, string, *Failure) {
	bad := func(why string) ([]Listed, string, *Failure) { return nil, "", malformed(RouteListing, status, why) }
	if status != http.StatusOK {
		return bad("an unexpected status")
	}
	n, err := parseAnswer(body)
	if err != nil {
		return bad("not one JSON object")
	}
	f := objectOf(n)
	arr, _ := f.take("archives", kindArray, true)
	next := ""
	if c, ok := f.n.get("nextCursor"); !ok {
		f.fail("nextCursor", "is missing")
	} else if c.kind == kindString {
		if len(c.text) == 0 || len(c.text) > maxCursorBytes {
			f.fail("nextCursor", "is not 1 to 4096 bytes")
		}
		next = c.text
	} else if c.kind != kindNull {
		f.fail("nextCursor", "has the wrong type")
	}
	if f.err != nil {
		return bad(f.err.Error())
	}
	var out []Listed
	for _, item := range arr.items {
		e := objectOf(item)
		l := Listed{ArchiveID: e.pattern("archiveId", true, uuidPattern)}
		if conf, ok := e.take("confirmed", kindObject, true); ok {
			cf := objectOf(conf)
			l.VersionID = cf.text("versionId", true, 200)
			l.Size = cf.integer("size", true, 1, maxSafeInteger)
			l.SHA256 = cf.pattern("sha256", true, sha256Pattern)
			l.DeliveredAt = cf.timestamp("deliveredAt", true)
			l.RetainUntil = cf.timestamp("retainUntil", true)
			if cf.err != nil {
				e.fail("confirmed", cf.err.Error())
			}
		}
		if e.err != nil {
			return bad(e.err.Error())
		}
		// reported is display only: an invalid one is dropped (L5).
		if r, ok := item.get("reported"); ok && r.kind == kindObject {
			rf := objectOf(r)
			rep := Reported{CreatedAt: rf.timestamp("createdAt", true), Release: rf.text("release", true, 100)}
			if rf.err == nil {
				rep.Release = Display(rep.Release, 400)
				l.Reported = &rep
			}
		}
		out = append(out, l)
	}
	return out, next, nil
}

// ListPages lists the slot's delivered archives page by page, calling
// page for each; it stops early when page returns false. The client's
// limits (L3, L4) refuse the listing as a whole.
func (c *Control) ListPages(ctx context.Context, token string, page func([]Listed) bool) error {
	_, err := c.listPages(ctx, token, 0, page)
	return err
}

// ListFirstPages is ListPages for at most pages pages (a budget): more is
// whether the listing went on past where it stopped, a cursor left, whether
// the budget or page ended it.
func (c *Control) ListFirstPages(ctx context.Context, token string, pages int, page func([]Listed) bool) (more bool, err error) {
	return c.listPages(ctx, token, min(max(pages, 1), maxListingPages), page)
}

// listPages is the listing, stopped after limit pages (0: none but the
// listing's own limits).
func (c *Control) listPages(ctx context.Context, token string, limit int, page func([]Listed) bool) (bool, error) {
	followed := map[string]bool{}
	seen := map[string]bool{}
	cursor := ""
	for pages, items := 0, 0; ; pages++ {
		if pages >= maxListingPages {
			return false, malformed(RouteListing, 200, "more than 1,000 pages")
		}
		q := url.Values{"limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		a, err := c.do(ctx, RouteListing, http.MethodGet, "/v1/archives?"+q.Encode(), token, nil, MaxListingBytes)
		if err != nil {
			return false, err
		}
		entries, next, f := decodeListingPage(a.status, a.body)
		if f != nil {
			return false, f
		}
		for _, e := range entries {
			if seen[e.ArchiveID] {
				return false, malformed(RouteListing, 200, "an archive ID given twice")
			}
			seen[e.ArchiveID] = true
		}
		if items += len(entries); items > maxListingItems {
			return false, malformed(RouteListing, 200, "more than 10,000 entries")
		}
		if next != "" {
			if followed[next] {
				return false, malformed(RouteListing, 200, "a cursor given twice")
			}
			followed[next] = true
		}
		if !page(entries) || next == "" || limit > 0 && pages+1 >= limit {
			return next != "", nil
		}
		cursor = next
	}
}

// List is the whole listing.
func (c *Control) List(ctx context.Context, token string) ([]Listed, error) {
	var all []Listed
	if err := c.ListPages(ctx, token, func(p []Listed) bool { all = append(all, p...); return true }); err != nil {
		// Never a shorter list presented as complete (L4).
		return nil, err
	}
	return all, nil
}

// Download is a download's answer (P10): a presigned GET of the confirmed
// version. Its size and SHA-256 are the service's claim; the caller compares
// them with what it recorded.
type Download struct {
	URL       string
	ExpiresAt time.Time
	VersionID string
	Size      int64
	SHA256    string
}

func decodeDownload(status int, body []byte) (Download, *Failure) {
	bad := func(why string) (Download, *Failure) { return Download{}, malformed(RouteDownload, status, why) }
	if status != http.StatusOK {
		return bad("an unexpected status")
	}
	n, err := parseAnswer(body)
	if err != nil {
		return bad("not one JSON object")
	}
	f := objectOf(n)
	d := Download{
		URL:       f.str("url", true, func(s string) bool { return len(s) <= 8192 }),
		VersionID: f.text("versionId", true, 200),
		Size:      f.integer("size", true, 1, maxSafeInteger),
		SHA256:    f.pattern("sha256", true, sha256Pattern),
	}
	exp := f.timestamp("expiresAt", true)
	if f.err != nil {
		return bad(f.err.Error())
	}
	d.ExpiresAt, _ = ParseTimestamp(exp)
	return d, nil
}

// DownloadURL asks for a presigned GET of archiveID's confirmed version.
func (c *Control) DownloadURL(ctx context.Context, token, archiveID string) (Download, error) {
	if !uuidPattern.MatchString(archiveID) {
		return Download{}, &Failure{Kind: KindRetry, Route: RouteDownload, Reason: "an invalid archive ID"}
	}
	a, err := c.do(ctx, RouteDownload, http.MethodPost, "/v1/archives/"+archiveID+"/download", token, map[string]string{}, MaxAnswerBytes)
	if err != nil {
		return Download{}, err
	}
	d, f := decodeDownload(a.status, a.body)
	if f != nil {
		return Download{}, f
	}
	return d, nil
}
