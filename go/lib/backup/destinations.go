// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/lib/preread"
)

// The destinations file with its two kinds of entry (ADR-0040). An S3 entry
// has no kind member (an older release reads the named entry strictly and
// would refuse one); a hosted entry has "kind": "hosted". The selection of a
// hosted destination next to an S3 one lives inside the hosted entry
// ("additional": true), so varlatchd.conf keeps naming one entry and an older
// release, which reads only the named one, still starts and uploads after a
// rollback.
//
// Writers keep the file readable by older releases: every top-level member
// is an object, no name appears twice, and an S3 entry is written back
// exactly as it was read.

// KindHosted is a hosted entry's kind member.
const KindHosted = "hosted"

// The files of pairing and unpairing, beside the destinations file.
const (
	// PairingLockFile is the lock pair and unpair take.
	PairingLockFile = ".hosted-pairing.lock"
	// PairingFile is an interrupted pairing's record.
	PairingFile = "hosted-pairing.json"
	// DetachFile is an interrupted unpair's record: varlatchd never
	// delivers to an entry it names.
	DetachFile = "hosted-detach.json"
)

// DefaultHostedEndpoint is the hosted backup service's origin.
const DefaultHostedEndpoint = "https://backup.varlatch.com"

// ArchiveStore pins where an Archive Read Key's calls go: an https origin, a
// region and a bucket.
type ArchiveStore struct {
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Bucket   string `json:"bucket"`
}

// DefaultArchiveStore is the archive store of the hosted backup service at
// endpoint (HTTPSOrigin's form): the one behind DefaultHostedEndpoint, nil
// for any other service, whose store the operator pins (--archive-store).
func DefaultArchiveStore(endpoint string) *ArchiveStore {
	if endpoint != DefaultHostedEndpoint {
		return nil
	}
	return &ArchiveStore{Endpoint: "https://s3.eu-central-003.backblazeb2.com", Region: "eu-central-003", Bucket: "varlatch-archives"}
}

// HostedDestination is a hosted entry.
type HostedDestination struct {
	// Name is the entry's member name in the file.
	Name string `json:"-"`
	// Additional selects it beside the named destination.
	Additional      bool   `json:"-"`
	Endpoint        string `json:"endpoint"`
	InstallationID  string `json:"installationId"`
	InstallationRef string `json:"installationRef"`
	// DeliveryCredentialFile is relative to the destinations file's
	// directory, or absolute.
	DeliveryCredentialFile string        `json:"deliveryCredentialFile"`
	ArchiveStore           *ArchiveStore `json:"archiveStore,omitempty"`
	// StorageAllow opens private addresses to this destination's storage URLs
	// only (outbound_allow's syntax, empty by default): a lab service on a
	// private network. The general outbound_allow never applies to them.
	StorageAllow string `json:"storageAllow,omitempty"`
}

// Origin is the entry's endpoint origin (HTTPSOrigin's form).
func (h HostedDestination) Origin() string {
	o, _ := HTTPSOrigin(h.Endpoint)
	return o
}

// IdentityKey names the entry's identity, the endpoint origin and the
// installationRef, in a progress record's file name: the first 16 hex digits
// of the SHA-256 of the origin, a newline and the reference.
func (h HostedDestination) IdentityKey() string { return IdentityKey(h.Origin(), h.InstallationRef) }

// IdentityKey is the key of an endpoint origin and an installationRef.
func IdentityKey(origin, installationRef string) string {
	sum := sha256.Sum256([]byte(origin + "\n" + installationRef))
	return hex.EncodeToString(sum[:])[:16]
}

// CredentialPath is the delivery credential file's path, resolved against
// the destinations file's directory.
func (h HostedDestination) CredentialPath(destinationsFile string) string {
	return ResolveBeside(destinationsFile, h.DeliveryCredentialFile)
}

// ResolveBeside resolves name against file's directory, as
// writeCredentialsFile is.
func ResolveBeside(file, name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(filepath.Dir(file), name)
}

// Marshal is the entry as written: kind first, additional only when set.
func (h HostedDestination) Marshal() json.RawMessage {
	var b bytes.Buffer
	b.WriteString(`{"kind":"hosted"`)
	if h.Additional {
		b.WriteString(`,"additional":true`)
	}
	rest, _ := json.Marshal(h)
	b.WriteByte(',')
	b.Write(rest[1:])
	return b.Bytes()
}

// Patterns of a hosted entry's members (protocol v1).
var (
	installationIDPattern  = regexp.MustCompile(`^inst_[A-Za-z0-9_-]{1,96}$`)
	installationRefPattern = regexp.MustCompile(`^hbi_[A-Za-z0-9_-]{1,96}$`)
	// HostedNamePattern is a hosted entry's name: it is part of its
	// credential file's name, so always a plain base name.
	HostedNamePattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// ValidInstallationID is whether s fits v1's Installation ID pattern.
func ValidInstallationID(s string) bool { return installationIDPattern.MatchString(s) }

// ValidInstallationRef is whether s fits an installationRef.
func ValidInstallationRef(s string) bool { return installationRefPattern.MatchString(s) }

// HTTPSOrigin is s as an https origin, "https://host[:port]" with the host
// in lower case and the default port left out. A path other than "/", a
// query, a fragment or user information is refused.
func HTTPSOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "\\ \t\r\n") {
		return "", &Error{"not an https origin (https://host[:port], with no path, query or user information)"}
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || port == "443" {
		return "https://" + host, nil
	}
	return "https://" + host + ":" + port, nil
}

// destMember is one top-level member of the file, as read.
type destMember struct {
	name string
	raw  json.RawMessage
}

// Destinations is a destinations file: its members, in order, each as the
// bytes it was read as.
type Destinations struct {
	members []destMember
	// cloudErr is why the container's hosted destinations could not be
	// added (addHosted): a bucket is used without them, and ReadSelection
	// reports it.
	cloudErr error
}

// ErrDuplicateDestination refuses a file with a name twice: an older release
// takes the last, and the new one cannot know which was meant.
var ErrDuplicateDestination = &Error{"The destinations file names a destination twice"}

// errDestinationsInvalid is a file that is not an object of objects.
var errDestinationsInvalid = &Error{"The destinations file is not valid"}

// ParseDestinations reads a destinations file: one object whose members
// are objects, with no name twice at any level.
func ParseDestinations(raw []byte) (*Destinations, error) {
	if dup, err := hasDuplicateNames(raw); err != nil {
		return nil, errDestinationsInvalid
	} else if dup {
		return nil, ErrDuplicateDestination
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errDestinationsInvalid
	}
	f := &Destinations{}
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return nil, errDestinationsInvalid
		}
		name, _ := tok.(string)
		var member json.RawMessage
		if err := d.Decode(&member); err != nil {
			return nil, errDestinationsInvalid
		}
		if t := bytes.TrimSpace(member); len(t) == 0 || t[0] != '{' {
			return nil, errDestinationsInvalid
		}
		f.members = append(f.members, destMember{name, member})
	}
	if _, err := d.Token(); err != nil {
		return nil, errDestinationsInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errDestinationsInvalid
	}
	return f, nil
}

// ReadDestinations reads and parses the destinations file at path.
func ReadDestinations(path string) (*Destinations, error) {
	managed := clouddir.Managed()
	cloud := filepath.Join(clouddir.Dir(""), clouddir.DestinationsFile)
	if managed && filepath.Clean(path) == cloud {
		raw, err := readCloud()
		if err != nil {
			return nil, err
		}
		if raw == nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		}
		return ParseDestinations(raw)
	}
	raw, err := preread.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f, err := ParseDestinations(raw)
	if err == nil && managed {
		f.cloudErr = f.addHosted(cloud)
	}
	return f, err
}

// readCloud is the destinations file pairing keeps in a managed container,
// nil when there is none.
func readCloud() ([]byte, error) {
	d, err := OpenCloud()
	if d == nil || err != nil {
		return nil, err
	}
	defer d.Close()
	raw, _, err := d.Read(clouddir.DestinationsFile, 1<<20)
	return raw, err
}

// CloudProblem is why the hosted destinations pairing keeps in a managed
// container cannot be read, nil when they can or there are none.
func CloudProblem() error {
	if !clouddir.Managed() {
		return nil
	}
	return new(Destinations).addHosted(filepath.Join(clouddir.Dir(""), clouddir.DestinationsFile))
}

// addHosted adds the hosted destinations of the file pairing keeps in a
// managed container (lib/clouddir), where the operator's own file is
// mounted read-only. A name the operator's file has is the operator's.
func (f *Destinations) addHosted(path string) error {
	raw, err := readCloud()
	if err != nil || raw == nil {
		return err
	}
	paired, err := ParseDestinations(raw)
	if err != nil {
		return err
	}
	for _, name := range paired.Names() {
		if f.Has(name) || !paired.IsHosted(name) {
			continue
		}
		h, err := paired.Hosted(name)
		if err != nil {
			return err
		}
		h.DeliveryCredentialFile = h.CredentialPath(path)
		f.Set(h)
	}
	return nil
}

// hasDuplicateNames reports whether any object in raw names a member
// twice; an error when raw is not one JSON value.
func hasDuplicateNames(raw []byte) (bool, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token is a member name
	}
	var stack []*frame
	values := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if delim, ok := tok.(json.Delim); ok && delim == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].key = true
				}
				continue
			}
			name := tok.(string)
			if top.names[name] {
				return true, nil
			}
			top.names[name] = true
			top.key = false
			continue
		}
		if top == nil {
			values++
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, names: map[string]bool{}, key: true})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].key = true
		}
	}
	if values != 1 {
		return false, errors.New("backup: not one JSON value")
	}
	return false, nil
}

// Names are the members' names, in order.
func (f *Destinations) Names() []string {
	var out []string
	for _, m := range f.members {
		out = append(out, m.name)
	}
	return out
}

func (f *Destinations) member(name string) (json.RawMessage, bool) {
	for _, m := range f.members {
		if m.name == name {
			return m.raw, true
		}
	}
	return nil, false
}

// Has is whether the file has an entry named name.
func (f *Destinations) Has(name string) bool {
	_, ok := f.member(name)
	return ok
}

// IsHosted is whether the entry named name is a hosted one (it has a kind
// member; an S3 entry has none).
func (f *Destinations) IsHosted(name string) bool {
	raw, ok := f.member(name)
	if !ok {
		return false
	}
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	_, kind := o["kind"]
	return kind
}

// S3 reads the S3 entry named name (destinationSchema), with the schema's
// defaults (prefix "varlatch/", path-style addressing).
func (f *Destinations) S3(name string) (Destination, error) {
	raw, ok := f.member(name)
	if !ok {
		return Destination{}, &Error{fmt.Sprintf("No destination named %s", name)}
	}
	var o map[string]any
	if err := decodeStrict(raw, &o); err != nil {
		return Destination{}, errDestinationsInvalid
	}
	if k, ok := o["kind"]; ok && k == KindHosted {
		return Destination{}, &HostedNamedError{Name: name}
	}
	return s3Entry(o)
}

// HostedNamedError is the S3 path asked for a hosted entry.
type HostedNamedError struct{ Name string }

func (e *HostedNamedError) Error() string {
	return fmt.Sprintf("The destination %s is a hosted backup destination, not a bucket", e.Name)
}

// Hosted reads the hosted entry named name, strictly: an unknown member,
// a member of the wrong type or out of its pattern is refused.
func (f *Destinations) Hosted(name string) (HostedDestination, error) {
	raw, ok := f.member(name)
	if !ok {
		return HostedDestination{}, &Error{fmt.Sprintf("No destination named %s", name)}
	}
	return parseHosted(name, raw)
}

func parseHosted(name string, raw json.RawMessage) (HostedDestination, error) {
	bad := func(what string) error {
		return &Error{fmt.Sprintf("The hosted destination %s's %s is not valid", name, what)}
	}
	var o map[string]json.RawMessage
	if err := json.Unmarshal(raw, &o); err != nil {
		return HostedDestination{}, errDestinationsInvalid
	}
	h := HostedDestination{Name: name}
	str := func(k string) (string, bool) {
		var s string
		v, ok := o[k]
		return s, ok && json.Unmarshal(v, &s) == nil && s != ""
	}
	// The kind first, then the members in name order: the same file always
	// gives the same reason.
	if s, ok := str("kind"); !ok || s != KindHosted {
		return h, bad("kind")
	}
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := o[k]
		switch k {
		case "kind":
			if s, ok := str(k); !ok || s != KindHosted {
				return h, bad("kind")
			}
		case "additional":
			if json.Unmarshal(v, &h.Additional) != nil || string(bytes.TrimSpace(v)) == "null" {
				return h, bad("additional")
			}
		case "endpoint":
			s, ok := str(k)
			if _, err := HTTPSOrigin(s); !ok || err != nil {
				return h, bad("endpoint")
			}
			h.Endpoint = s
		case "installationId":
			s, ok := str(k)
			if !ok || !installationIDPattern.MatchString(s) {
				return h, bad("installationId")
			}
			h.InstallationID = s
		case "installationRef":
			s, ok := str(k)
			if !ok || !installationRefPattern.MatchString(s) {
				return h, bad("installationRef")
			}
			h.InstallationRef = s
		case "deliveryCredentialFile":
			s, ok := str(k)
			if !ok || strings.ContainsRune(s, 0) {
				return h, bad("deliveryCredentialFile")
			}
			h.DeliveryCredentialFile = s
		case "storageAllow":
			var a string
			if json.Unmarshal(v, &a) != nil {
				return h, bad("storageAllow")
			}
			h.StorageAllow = a
		case "archiveStore":
			var a ArchiveStore
			if decodeExact(v, &a) != nil || a.Region == "" || a.Bucket == "" {
				return h, bad("archiveStore")
			}
			if _, err := HTTPSOrigin(a.Endpoint); err != nil {
				return h, bad("archiveStore")
			}
			h.ArchiveStore = &a
		default:
			return h, &Error{fmt.Sprintf("The hosted destination %s has an unknown setting %s", name, k)}
		}
	}
	if h.Endpoint == "" || h.InstallationID == "" || h.InstallationRef == "" || h.DeliveryCredentialFile == "" {
		return h, &Error{fmt.Sprintf("The hosted destination %s needs a kind, an endpoint, an installationId, an installationRef and a deliveryCredentialFile", name)}
	}
	return h, nil
}

// Set puts the hosted entry h in the file under h.Name: in place of an
// entry of that name, else last.
func (f *Destinations) Set(h HostedDestination) {
	raw := h.Marshal()
	for i := range f.members {
		if f.members[i].name == h.Name {
			f.members[i].raw = raw
			return
		}
	}
	f.members = append(f.members, destMember{h.Name, raw})
}

// Remove takes the entry named name out of the file.
func (f *Destinations) Remove(name string) {
	for i := range f.members {
		if f.members[i].name == name {
			f.members = append(f.members[:i], f.members[i+1:]...)
			return
		}
	}
}

// Marshal is the file: every member as it was read but those Set wrote,
// in order; an empty object when none is left.
func (f *Destinations) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString("{\n")
	for i, m := range f.members {
		name, _ := json.Marshal(m.name)
		b.WriteString("  ")
		b.Write(name)
		b.WriteString(": ")
		b.Write(bytes.TrimSpace(m.raw))
		if i < len(f.members)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// Selection is what a run delivers to: the entry backup_destination names, S3
// or hosted, and at most one additional hosted entry.
type Selection struct {
	// Named is the named entry's name; S3 is it when it is a bucket,
	// Hosted when it is hosted (nil when an unpair detached it).
	Named  string
	S3     *Destination
	Hosted *HostedDestination
	// Additional is the additional hosted entry, nil when there is none
	// or an unpair detached it.
	Additional *HostedDestination
	// Detached is the destination an interrupted unpair names, when it is one
	// of the two above.
	Detached string
}

// HostedNamed is whether the named entry is a hosted one.
func (s Selection) HostedNamed() bool { return s.S3 == nil }

// Select is the selection of a run: named, and the additional hosted
// entry. More than one additional entry, an additional entry that is not
// hosted, and a named entry marked additional are refused. An entry the
// detach record names is left out.
func (f *Destinations) Select(named string, detach *DetachRecord) (Selection, error) {
	sel := Selection{Named: named}
	if !f.Has(named) {
		return sel, &Error{fmt.Sprintf("No destination named %s", named)}
	}
	for _, m := range f.members {
		var o map[string]json.RawMessage
		if json.Unmarshal(m.raw, &o) != nil {
			return sel, errDestinationsInvalid
		}
		_, additional := o["additional"]
		if !additional {
			continue
		}
		if !f.IsHosted(m.name) {
			return sel, &Error{fmt.Sprintf("The destination %s is marked additional, but only a hosted destination can be", m.name)}
		}
		h, err := parseHosted(m.name, m.raw)
		if err != nil {
			return sel, err
		}
		if !h.Additional {
			continue
		}
		if m.name == named {
			return sel, &Error{fmt.Sprintf("The destination %s is named by backup_destination and marked additional", m.name)}
		}
		if sel.Additional != nil {
			return sel, &Error{fmt.Sprintf("More than one destination is marked additional (%s and %s)", sel.Additional.Name, m.name)}
		}
		sel.Additional = &h
	}
	if f.IsHosted(named) {
		h, err := f.Hosted(named)
		if err != nil {
			return sel, err
		}
		sel.Hosted = &h
	} else {
		d, err := f.S3(named)
		if err != nil {
			return sel, err
		}
		sel.S3 = &d
	}
	if detach != nil {
		if sel.Additional != nil && detach.Names(*sel.Additional) {
			sel.Detached, sel.Additional = sel.Additional.Name, nil
		}
		if sel.Hosted != nil && detach.Names(*sel.Hosted) {
			sel.Detached, sel.Hosted = sel.Hosted.Name, nil
		}
	}
	return sel, nil
}

// DetachRecord is an unpair's intent: the entry's name, its identity, and its
// credential file as resolved. No secret is in it.
type DetachRecord struct {
	Name                   string `json:"name"`
	Endpoint               string `json:"endpoint"`
	InstallationRef        string `json:"installationRef"`
	DeliveryCredentialFile string `json:"deliveryCredentialFile"`
	// DestinationsFile is the destinations file the entry was in when the
	// unpair began (absolute); HostedOnly, whether it was the named
	// destination; Config, the absolute path of the varlatchd.conf the
	// unpair was for (a resume for another is refused).
	DestinationsFile string `json:"destinationsFile"`
	HostedOnly       bool   `json:"hostedOnly"`
	Config           string `json:"config"`
}

// Names is whether the record names h: by its name, or by its identity.
func (r *DetachRecord) Names(h HostedDestination) bool {
	return r != nil && (r.Name == h.Name || r.Endpoint == h.Origin() && r.InstallationRef == h.InstallationRef)
}

// Bound is whether h is the destination the record was made for: the same
// endpoint origin and installationRef.
func (r *DetachRecord) Bound(h HostedDestination) bool {
	return r != nil && r.Endpoint == h.Origin() && r.InstallationRef == h.InstallationRef
}

// ErrDetachMismatch is an entry, at the name an unpair recorded, that is
// not the destination it recorded: nothing of it is changed.
var ErrDetachMismatch = errors.New("the entry at the unpair's recorded name is not the hosted destination it recorded (another endpoint or installation), so nothing was changed: unpair it with its own name once this unpair is finished, or restore the recorded entry")

// RemoveRecorded takes out the entry r names when it is the hosted
// destination r recorded (Bound); it reports whether it removed one. An
// entry of that name that is a bucket, or another hosted destination, is
// ErrDetachMismatch, and nothing is removed.
func (f *Destinations) RemoveRecorded(r DetachRecord) (bool, error) {
	if !f.Has(r.Name) {
		return false, nil
	}
	if !f.IsHosted(r.Name) {
		return false, ErrDetachMismatch
	}
	h, err := f.Hosted(r.Name)
	if err != nil {
		return false, err
	}
	if !r.Bound(h) {
		return false, ErrDetachMismatch
	}
	f.Remove(r.Name)
	return true, nil
}

// MaxRecordBytes bounds a pairing or detach record.
const MaxRecordBytes = 16 << 10

// ReadDetach reads the detach record in dir, nil when there is none. It is
// read as a trusted record (ReadTrustedFile: no link followed, no
// blocking, root's or this user's, writable by no one else, bounded), and
// one that cannot be read so is an error: a delivery then does not start.
func ReadDetach(dir string) (*DetachRecord, error) {
	path := filepath.Join(dir, DetachFile)
	raw, err := ReadTrustedFile(path, MaxRecordBytes)
	if err != nil {
		return nil, &Error{"The hosted detach record " + path + " cannot be read safely: " + err.Error()}
	}
	if raw == nil {
		return nil, nil
	}
	var r DetachRecord
	if decodeExact(raw, &r) != nil || r.Name == "" || r.Endpoint == "" || r.InstallationRef == "" {
		return nil, &Error{"The hosted detach record " + path + " is not valid"}
	}
	return &r, nil
}

// ReadSelection reads the destinations file at path, the detach record in
// stateDir (varlatchd.conf's directory; "" is the destinations file's),
// and the selection of named.
func ReadSelection(path, named, stateDir string) (Selection, error) {
	f, err := ReadDestinations(path)
	if err == nil {
		err = f.cloudErr
	}
	if err != nil {
		return Selection{Named: named}, err
	}
	if stateDir == "" {
		stateDir = filepath.Dir(path)
	}
	detach, err := ReadDetach(stateDir)
	if err != nil {
		return Selection{Named: named}, err
	}
	return f.Select(named, detach)
}

// DecodeExact decodes JSON with no member the type does not name, and no
// trailing data.
func DecodeExact(b []byte, v any) error { return decodeExact(b, v) }
