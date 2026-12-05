// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/lib/whatwg"
)

// ErrURL is CanonicalURL's error: the text is not a URL `browser open`
// opens. Its message never quotes the URL.
var ErrURL = errors.New("not an absolute http: or https: URL with a host, without a user name or password, control characters or spaces")

// CanonicalURL is Decision 6's launch serializer: raw parsed with the
// WHATWG parser and written back whole (not as an HTTP request target,
// which drops the fragment), an internationalized host in its ASCII
// form, the query's existing percent-escapes and the fragment kept as
// they are. It gives the canonical string and its origin.
func CanonicalURL(raw string) (canonical, origin string, err error) {
	if raw == "" || !utf8.ValidString(raw) {
		return "", "", ErrURL
	}
	for _, r := range raw {
		if r <= 0x20 || r >= 0x7f && r <= 0x9f || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) && r != 0x200d && r != 0x200c {
			return "", "", ErrURL
		}
	}
	u, ok := whatwg.ParseURL(raw)
	if !ok || u.Protocol != "http:" && u.Protocol != "https:" || u.Host == "" || u.Username != "" || u.Password != "" {
		return "", "", ErrURL
	}
	// A user-info part with neither name nor password ("https://@host")
	// is refused too: what was written had one.
	if authority := authorityOf(raw); strings.Contains(authority, "@") {
		return "", "", ErrURL
	}
	path, query := u.RequestTarget()
	canonical = u.Protocol + "//" + u.Host + path
	if u.Search != "" {
		canonical += "?" + query
	}
	if u.Hash != "" {
		canonical += "#" + percentEncodeFragment(u.Hash[1:])
	}
	return canonical, u.Protocol + "//" + u.Host, nil
}

// authorityOf is the authority part of an http(s) URL as written: after
// the scheme's slashes, up to the first slash, backslash, "?" or "#".
func authorityOf(raw string) string {
	_, rest, ok := strings.Cut(raw, ":")
	if !ok {
		return ""
	}
	rest = strings.TrimLeft(rest, `/\`)
	if i := strings.IndexAny(rest, `/\?#`); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// percentEncodeFragment is the fragment percent-encode set: C0 controls,
// space, `"`, `<`, `>`, "`", DEL and non-ASCII bytes; an existing escape
// is kept.
func percentEncodeFragment(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("\"<>`", c) >= 0 {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Origin is server's origin (scheme, host and port, a default port left
// out), "" when it is not an http: or https: URL with a host.
func Origin(server string) string {
	u, ok := whatwg.ParseURL(server)
	if !ok || u.Protocol != "http:" && u.Protocol != "https:" || u.Host == "" {
		return ""
	}
	return u.Protocol + "//" + u.Host
}
