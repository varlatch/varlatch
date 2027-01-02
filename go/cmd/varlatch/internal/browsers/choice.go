// SPDX-License-Identifier: Apache-2.0

package browsers

import (
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Where a choice came from (Decision 4's lookup order).
const (
	SourceServer  = "server"
	SourceDefault = "default"
	SourceSystem  = "system"
)

// Choice is the browser choice that applies to a link: from the server's
// entry in settings.json's browsers object, else its default, else the
// system opener. Install is what was stored, as it was stored when it is
// a string: it is checked when the link is opened, not here.
type Choice struct {
	Source string
	// Install is an installation ID, System, or (from a hand-edited file)
	// anything else, which opens nothing but the system opener.
	Install string
	// Profile is the stored profile directory when HasProfile.
	Profile    string
	HasProfile bool
	// App is whether the entry asks for app mode ("app": true).
	App bool
}

// SystemChoice is the system opener, chosen by nothing.
var SystemChoice = Choice{Source: SourceSystem, Install: System}

// object is v as an object, if it is one.
func object(v any) (jsjson.Object, bool) {
	o, ok := v.(jsjson.Object)
	return o, ok
}

// parseEntry is one stored entry: false when there is none (absent or
// null), which inherits. Any other value is an entry; one that is not an
// object, or whose install is not a string, has an install that is no
// installation, so the link falls back (Decision 8).
func parseEntry(v any, present bool, source string) (Choice, bool) {
	if !present || v == nil {
		return Choice{}, false
	}
	c := Choice{Source: source}
	o, ok := object(v)
	if !ok {
		return c, true
	}
	if install, ok := o.Value("install").(string); ok {
		c.Install = install
	}
	if p, ok := o.Get("profile"); ok && p != nil {
		c.HasProfile = true
		c.Profile, _ = p.(string) // not a string: "", which no profile has
	}
	c.App = o.Value("app") == true
	return c, true
}

// Browsers is settings.json's browsers object, empty when absent or not
// an object.
func Browsers(settings jsjson.Object) jsjson.Object {
	b, _ := object(settings.Value("browsers"))
	return b
}

// Servers is the browsers object's servers, empty when absent or not an
// object.
func Servers(browsers jsjson.Object) jsjson.Object {
	s, _ := object(browsers.Value("servers"))
	return s
}

// Resolve is the choice for serverKey (a StoredServerKey form), or for
// the default when serverKey is "": the server's entry, then the default,
// then the system opener. A server's "install": "system" is the system
// opener, whatever the default says.
func Resolve(settings jsjson.Object, serverKey string) Choice {
	browsers := Browsers(settings)
	if serverKey != "" {
		v, ok := Servers(browsers).Get(serverKey)
		if c, ok := parseEntry(v, ok, SourceServer); ok {
			return c
		}
	}
	v, ok := browsers.Get("default")
	if c, ok := parseEntry(v, ok, SourceDefault); ok {
		return c
	}
	return SystemChoice
}

// Entry is the object `browser set` stores.
func Entry(install, profile string, app bool) jsjson.Object {
	o := jsjson.Object{{Key: "install", Value: install}}
	if profile != "" {
		o = append(o, jsjson.Member{Key: "profile", Value: profile})
	}
	if app {
		o = append(o, jsjson.Member{Key: "app", Value: true})
	}
	return o
}

// WithServer is settings with serverKey's entry set to entry, or removed
// when entry is nil. Every other key is kept; a browsers or servers value
// that is not an object is replaced by one.
func WithServer(settings jsjson.Object, serverKey string, entry jsjson.Object) jsjson.Object {
	browsers := Browsers(settings)
	servers := Servers(browsers)
	if entry != nil {
		servers = servers.Set(serverKey, entry)
	} else {
		servers = without(servers, serverKey)
	}
	if len(servers) > 0 {
		browsers = browsers.Set("servers", servers)
	} else {
		browsers = without(browsers, "servers")
	}
	return withBrowsers(settings, browsers)
}

// WithDefault is settings with the default entry set, or removed when
// entry is nil.
func WithDefault(settings jsjson.Object, entry jsjson.Object) jsjson.Object {
	browsers := Browsers(settings)
	if entry != nil {
		browsers = browsers.Set("default", entry)
	} else {
		browsers = without(browsers, "default")
	}
	return withBrowsers(settings, browsers)
}

// withBrowsers sets the browsers object, or removes it once empty, so
// settings with no choice are as they were before any.
func withBrowsers(settings, browsers jsjson.Object) jsjson.Object {
	if len(browsers) == 0 {
		return without(settings, "browsers")
	}
	return settings.Set("browsers", browsers)
}

func without(o jsjson.Object, key string) jsjson.Object {
	kept := jsjson.Object{}
	for _, m := range o {
		if m.Key != key {
			kept = append(kept, m)
		}
	}
	return kept
}
