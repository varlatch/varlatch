// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/preread"
)

// The Delivery Credential's file: beside the destinations file, root:varlatch
// 0640 on a systemd host, read by varlatchd itself at each delivery as it
// reads an S3 write key. It is bound to its destination: it holds what the
// credential was issued for, and a delivery refuses a file whose endpoint
// origin or installationRef differ from the entry's. Every pairing writes a
// new file under a new name, never over an old one.

// CredentialFile is the file's content. Only DeliveryCredential is secret.
type CredentialFile struct {
	DeliveryCredential string `json:"deliveryCredential"`
	Endpoint           string `json:"endpoint"`
	InstallationRef    string `json:"installationRef"`
	Generation         int64  `json:"generation"`
	// Pairing is the redemption ID that wrote the file: a resumed pair
	// treats a file as its own only when it holds this.
	Pairing string `json:"pairing"`
}

// maxCredentialFileBytes bounds the file's read.
const maxCredentialFileBytes = 4 << 10

// ErrCredentialFile is a credential file that is not valid.
var ErrCredentialFile = errors.New("the Delivery Credential file is not valid")

// ParseCredentialFile reads the file's content strictly.
func ParseCredentialFile(raw []byte) (CredentialFile, error) {
	var c CredentialFile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.More() {
		return CredentialFile{}, ErrCredentialFile
	}
	if _, err := d.Token(); err != io.EOF {
		return CredentialFile{}, ErrCredentialFile
	}
	if _, err := parseAnswer(raw); err != nil {
		return CredentialFile{}, ErrCredentialFile
	}
	if !deliveryCredentialPattern.MatchString(c.DeliveryCredential) || !backup.ValidInstallationRef(c.InstallationRef) || c.Generation < 1 || c.Pairing == "" {
		return CredentialFile{}, ErrCredentialFile
	}
	if _, err := httpsOrigin(c.Endpoint); err != nil {
		return CredentialFile{}, ErrCredentialFile
	}
	return c, nil
}

// ReadCredentialFile reads the file at path.
func ReadCredentialFile(path string) (CredentialFile, error) {
	raw, err := preread.ReadFile(path)
	if err != nil {
		return CredentialFile{}, err
	}
	defer clear(raw)
	if len(raw) > maxCredentialFileBytes {
		return CredentialFile{}, ErrCredentialFile
	}
	return ParseCredentialFile(raw)
}

// ErrCredentialMismatch is a file bound to another destination.
var ErrCredentialMismatch = errors.New("the credential file is for another destination: pair again")

// BoundTo checks the file is for h: the same endpoint origin and
// installationRef. A mismatch sends nothing.
func (c CredentialFile) BoundTo(h backup.HostedDestination) error {
	o, err := httpsOrigin(c.Endpoint)
	if err != nil || o != h.Origin() || c.InstallationRef != h.InstallationRef {
		return ErrCredentialMismatch
	}
	return nil
}

// CredentialFileName is a new credential file's name for the entry name
// and generation: hosted-<name>.g<generation>.<8 random hex digits>.json.
func CredentialFileName(name string, generation int64) (string, error) {
	if !backup.HostedNamePattern.MatchString(name) {
		return "", fmt.Errorf("the destination name %q is not 1 to 32 of a-z, 0-9 and -", name)
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("hosted-%s.g%d.%s.json", name, generation, hex.EncodeToString(b)), nil
}

// ErrNameTaken is a credential file name that exists: it is never
// touched, and a new name is recorded.
var ErrNameTaken = errors.New("hosted: the name is taken")

// useTmpfile is whether InstallCredentialFile may use an unnamed file, and
// useFdLink whether the fallback may link its temporary file by its open
// descriptor (tests turn them off to cover the fallbacks); afterTemp runs
// once the fallback's temporary file is created and recorded (tests: a
// crash, or the file replaced at its name).
var (
	useTmpfile = true
	useFdLink  = true
	afterTemp  func() error
)

// tempPrefix starts a fallback temporary file's name.
const tempPrefix = ".hosted-credential-"

// InstallCredentialFile writes c at name in the trusted directory d
// without replacing anything: an unnamed file linked into place where the
// system has one; otherwise a new temporary file, created exclusively
// under an unpredictable name and recorded with its identity (record)
// before anything is written to it, filled, linked to name (publish), and
// removed only while its name still leads to the file created. The link
// fails when the name exists: ErrNameTaken, and the temporary file, still
// the one created, is removed first, so no copy of the credential is left
// under a name nothing records. record("", FileID{}) is called once the
// temporary file is gone.
func InstallCredentialFile(d *backup.Dir, name string, c CredentialFile, mode fs.FileMode, gid int, record func(temp string, id backup.FileID) error) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	defer clear(b)
	if ok, err := linkNew(d, name, b, mode, gid); ok {
		if err != nil {
			return err
		}
		return d.Sync()
	}
	if d.Exists(name) {
		return ErrNameTaken
	}
	temp, f, err := d.CreateExclusive(tempPrefix)
	if err != nil {
		return err
	}
	id, err := backup.IDOf(f)
	if err != nil {
		f.Close()
		d.Unlink(temp)
		return err
	}
	if err := record(filepath.Join(d.Path(), temp), id); err != nil {
		f.Close()
		d.Unlink(temp)
		return err
	}
	if afterTemp != nil {
		if err := afterTemp(); err != nil {
			f.Close()
			return err
		}
	}
	err = fillOpen(f, b, mode, gid)
	if err == nil {
		err = publish(d, f, temp, name, id)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, backup.ErrExist) {
		// The name was taken since: the filled temporary file goes now,
		// only while it is still the one created.
		removed, rerr := d.RemoveSame(temp, id, maxCredentialFileBytes)
		if rerr != nil {
			return rerr
		}
		if !removed {
			return fmt.Errorf("%s is no longer the temporary file this pairing created; it was left", filepath.Join(d.Path(), temp))
		}
		if err := record("", backup.FileID{}); err != nil {
			return err
		}
		return ErrNameTaken
	}
	if err != nil {
		return err
	}
	// The temporary name goes only while it leads to the file created;
	// anything else there is not this pairing's and is left.
	if _, err := d.RemoveSame(temp, id, maxCredentialFileBytes); err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		return err
	}
	return record("", backup.FileID{})
}

// fillOpen writes b to the new file f, gives it its mode and group, and
// syncs it; f stays open.
func fillOpen(f *os.File, b []byte, mode fs.FileMode, gid int) error {
	if _, err := f.Write(b); err != nil {
		return err
	}
	if gid >= 0 {
		if err := f.Chown(-1, gid); err != nil {
			return err
		}
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return f.Sync()
}

// publish links the filled temporary file f (at temp, of identity id) to
// name, never over anything (backup.ErrExist): by its open descriptor
// where the system allows (linkFd), so what is published is the file this
// pairing wrote whatever is at temp now; otherwise by temp, only while
// temp still leads to that file. Either way name must lead to it after
// the link, or the pairing stops and leaves name alone (it is not its
// file). By temp, a replacement between the check and the link is the
// residual window: pairing assumes no one replaces files in the
// credential directory while it runs.
func publish(d *backup.Dir, f *os.File, temp, name string, id backup.FileID) error {
	linked, err := linkFd(d, f, name)
	if !linked {
		if got, ok := d.ID(temp); !ok || !got.Same(id) {
			return fmt.Errorf("%s is no longer the temporary file this pairing created; nothing was published", filepath.Join(d.Path(), temp))
		}
		err = d.Link(temp, name)
	}
	if err != nil {
		return err
	}
	if got, ok := d.ID(name); !ok || !got.Same(id) {
		return fmt.Errorf("%s is not the file this pairing wrote; it was left", filepath.Join(d.Path(), name))
	}
	return nil
}

// credentialIn reads name in d as a credential file: only a trusted
// regular file (backup.Dir.Read); ok is false for anything else.
func credentialIn(d *backup.Dir, name string) (CredentialFile, bool) {
	raw, _, err := d.Read(name, maxCredentialFileBytes)
	if err != nil || raw == nil {
		return CredentialFile{}, false
	}
	defer clear(raw)
	c, err := ParseCredentialFile(raw)
	return c, err == nil
}

// removeCredential removes path when its directory is trusted and the
// file there is a trusted regular credential file that owned accepts.
// It reports whether it removed it; anything else at the name is left.
func removeCredential(path string, owned func(CredentialFile) bool) (bool, error) {
	d, err := backup.OpenTrusted(filepath.Dir(path))
	if err != nil {
		return false, nil
	}
	defer d.Close()
	return d.RemoveIf(filepath.Base(path), maxCredentialFileBytes, func(_ fs.FileInfo, raw []byte) bool {
		c, err := ParseCredentialFile(raw)
		return err == nil && owned(c)
	})
}

// OwnedByPairing is whether the file at path, in a trusted directory, is
// a regular credential file written by the redemption pairing.
func OwnedByPairing(path, pairing string) bool {
	d, err := backup.OpenTrusted(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer d.Close()
	c, ok := credentialIn(d, filepath.Base(path))
	return ok && c.Pairing == pairing
}

// OwnedByIdentity is whether the file at path, in a trusted directory, is
// a regular credential file bound to origin and installationRef.
func OwnedByIdentity(path, origin, installationRef string) bool {
	d, err := backup.OpenTrusted(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer d.Close()
	c, ok := credentialIn(d, filepath.Base(path))
	if !ok {
		return false
	}
	o, err := httpsOrigin(c.Endpoint)
	return err == nil && o == origin && c.InstallationRef == installationRef
}

// CredentialModeProblem is what is wrong with the credential file's mode, ""
// when nothing is: the rules S3 key files have (root:varlatch 0640, or the
// service user's 0600).
func CredentialModeProblem(path string, info fs.FileInfo, serviceGID int) string {
	p := backup.CredentialsModeProblem(path, info, serviceGID)
	return strings.Replace(p, "the bucket key file", "the Delivery Credential file", 1)
}
