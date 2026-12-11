// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/preread"
)

// A read credential: a Download Token or an Archive Read Key, given at
// invocation time for one check or one recovery, never written by this
// package. Its errors never carry it, nor any part of it.

// ReadKeyKind is an Archive Read Key file's kind member.
const ReadKeyKind = "varlatch-archive-read-key"

// MaxReadCredentialBytes bounds a read credential file's read.
const MaxReadCredentialBytes = 8 << 10

// ReadKey is an Archive Read Key file (Cloud's format).
type ReadKey struct {
	InstallationID string
	Slot           string
	Endpoint       string
	Region         string
	Bucket         string
	Prefix         string
	AccessKeyID    string
	// SecretAccessKey is the key's secret: bytes Clear zeroes. Zeroing is
	// best effort: the file's parse, and the SDK's copy for its calls,
	// are Go strings that stay in memory until they are collected.
	SecretAccessKey []byte
}

// Clear zeroes the key's secret and forgets it (best effort, above).
func (k *ReadKey) Clear() {
	if k != nil {
		clear(k.SecretAccessKey)
		k.SecretAccessKey = nil
	}
}

var (
	downloadTokenPattern = regexp.MustCompile(`^vlbt_[A-Za-z0-9_-]{43}$`)
	// Region and bucket names: what S3 and B2 allow, and nothing that
	// could change a path.
	regionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	// An access key's ID and secret: printable, no space, bounded.
	keyIDPattern     = regexp.MustCompile(`^[A-Za-z0-9+/=_.-]{4,256}$`)
	keySecretPattern = regexp.MustCompile(`^[\x21-\x7e]{8,512}$`)
)

// ValidDownloadToken is whether s has a Download Token's form.
func ValidDownloadToken(s string) bool { return downloadTokenPattern.MatchString(s) }

var readKeyMembers = []string{"kind", "version", "installationId", "slot", "endpoint", "region", "bucket", "prefix", "accessKeyId", "secretAccessKey"}

// errReadKey is a key file that is not an Archive Read Key; it names no
// value of the file.
var errReadKey = errors.New("the file is not a version 1 Archive Read Key")

// ParseReadKey reads an Archive Read Key file strictly: one JSON object,
// exactly its members (names compared exactly, none twice), every one
// valid.
func ParseReadKey(raw []byte) (*ReadKey, error) {
	n, err := parseAnswer(bytes.TrimSpace(raw))
	if err != nil || n.kind != kindObject {
		return nil, errReadKey
	}
	// Every error below is a fixed text: a key file's bytes (a member's
	// name as much as its value, which may be a secret pasted in the wrong
	// place) are never put in one.
	for _, m := range n.members {
		if !slices.Contains(readKeyMembers, m.name) {
			return nil, fmt.Errorf("%w: it has a member this release does not know", errReadKey)
		}
	}
	f := objectOf(n)
	kind := f.text("kind", true, 64)
	version := f.integer("version", true, 1, 1000)
	secret := f.text("secretAccessKey", true, 512)
	k := &ReadKey{
		InstallationID: f.text("installationId", true, 200),
		Slot:           f.text("slot", true, 200),
		Endpoint:       f.text("endpoint", true, 2048),
		Region:         f.text("region", true, 64),
		Bucket:         f.text("bucket", true, 64),
		Prefix:         f.text("prefix", true, 200),
		AccessKeyID:    f.text("accessKeyId", true, 256),
	}
	switch {
	case f.err != nil:
		return nil, fmt.Errorf("%w: a member is missing or has the wrong type", errReadKey)
	case kind != ReadKeyKind || version != 1:
		return nil, errReadKey
	case !backup.ValidInstallationID(k.InstallationID):
		return nil, fmt.Errorf("%w: installationId is not an Installation ID", errReadKey)
	case !backup.ValidInstallationRef(k.Slot):
		return nil, fmt.Errorf("%w: slot is not an installationRef", errReadKey)
	case !regionPattern.MatchString(k.Region) || !bucketPattern.MatchString(k.Bucket):
		return nil, fmt.Errorf("%w: region or bucket is not valid", errReadKey)
	case !keyIDPattern.MatchString(k.AccessKeyID) || !keySecretPattern.MatchString(secret):
		return nil, fmt.Errorf("%w: the access key is not valid", errReadKey)
	}
	origin, err := backup.HTTPSOrigin(k.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: endpoint is not an https origin", errReadKey)
	}
	k.Endpoint = origin
	k.SecretAccessKey = []byte(secret)
	return k, nil
}

// ErrKeyForAnother is a key for another provider, bucket, slot or
// installation: refused before any call.
var ErrKeyForAnother = errors.New("this Archive Read Key is for another installation or another archive store")

// Match is whether the key is for store and the slot installationRef of
// installationID ("The key must match it before any call"): the same endpoint
// origin, region and bucket, the slot, the Installation ID, and a prefix of
// exactly "<installationRef>/". installationID "" (a bare machine, which
// knows no installation) is not compared.
func (k *ReadKey) Match(store backup.ArchiveStore, installationRef, installationID string) error {
	origin, err := backup.HTTPSOrigin(store.Endpoint)
	switch {
	case err != nil:
		return fmt.Errorf("the archive store's endpoint is not an https origin: %w", err)
	case k.Endpoint != origin, k.Region != store.Region, k.Bucket != store.Bucket:
		return ErrKeyForAnother
	case k.Slot != installationRef, k.Prefix != installationRef+"/":
		return ErrKeyForAnother
	case installationID != "" && k.InstallationID != installationID:
		return ErrKeyForAnother
	}
	return nil
}

// ReadCredential is a read credential given for one call: a Download
// Token or an Archive Read Key. Exactly one is set. Its secrets are bytes
// the holder clears once used (Clear). Best effort: a call that needs a
// string (an HTTP header, the SDK's credentials) makes a copy that lives
// for that call, until it is collected.
type ReadCredential struct {
	Token []byte
	Key   *ReadKey
}

// Clear zeroes the credential's secrets and forgets them.
func (c *ReadCredential) Clear() {
	if c == nil {
		return
	}
	clear(c.Token)
	c.Token = nil
	c.Key.Clear()
}

// Kind names the credential's kind for messages: "Download Token" or
// "Archive Read Key".
func (c ReadCredential) Kind() string {
	if c.Key != nil {
		return "Archive Read Key"
	}
	return "Download Token"
}

// ParseDownloadToken reads a Download Token file: the token, with only
// surrounding white space (a newline) around it, as a copy of its bytes
// (raw stays the caller's to clear).
func ParseDownloadToken(raw []byte) ([]byte, error) {
	t := bytes.TrimSpace(raw)
	if !downloadTokenPattern.Match(t) {
		return nil, errors.New("the file does not hold a Download Token (vlbt_…): get one in the portal")
	}
	return bytes.Clone(t), nil
}

// ParseReadCredential reads a credential of the kind named: "token" (a
// Download Token file's content) or "key" (an Archive Read Key file's).
func ParseReadCredential(kind string, raw []byte) (ReadCredential, error) {
	switch kind {
	case "token":
		t, err := ParseDownloadToken(raw)
		return ReadCredential{Token: t}, err
	case "key":
		k, err := ParseReadKey(raw)
		return ReadCredential{Key: k}, err
	}
	return ReadCredential{}, errors.New("hosted: a read credential is a token or a key")
}

// ReadSecretFile reads a read credential's file: at most
// MaxReadCredentialBytes, a larger file refused. The caller clears the bytes
// once used. It is opened as root opened it before the command became the
// data directory's owner, when root kept it (preread). A regular file only (a
// symbolic link's target must be one): a FIFO or a device is refused at once,
// never waited on.
func ReadSecretFile(path string) ([]byte, error) {
	f, err, ok := preread.Kept(path)
	if !ok {
		f, err = preread.OpenRegular(path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := ReadSecret(f)
	if err != nil && strings.Contains(err.Error(), "larger than") {
		return nil, fmt.Errorf("%s is larger than a read credential (%d bytes at most)", path, MaxReadCredentialBytes)
	}
	return raw, err
}

// ReadSecret reads a read credential from r: at most
// MaxReadCredentialBytes, more refused. The caller clears the bytes once
// used.
func ReadSecret(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxReadCredentialBytes+1))
	if err != nil {
		clear(raw)
		return nil, err
	}
	if len(raw) > MaxReadCredentialBytes {
		clear(raw)
		return nil, fmt.Errorf("the read credential is larger than one can be (%d bytes at most)", MaxReadCredentialBytes)
	}
	return raw, nil
}
