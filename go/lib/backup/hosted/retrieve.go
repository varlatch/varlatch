// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
)

// Retrieval of a hosted copy ("--verify-remote and remote checks of a hosted
// copy"; "Restore on a bare machine"), with a read credential given for this
// one call:
//
//   - on a configured host, the copy must be exactly the one the service
//     confirmed: its version ID, size and SHA-256 equal to the progress
//     record's (RetrieveRecorded). With a Download Token, the download
//     answer must name them, and the presigned URL and the storage's
//     answer must name that version; with the Archive Read Key, the one locked
//     version must be that version and size. A mismatch fails the check as
//     the service disagreeing with what it confirmed;
//   - on a bare machine, with no record (RetrieveBare): with a Download
//     Token, the service's listing gives the version, size and SHA-256 and
//     the download must agree with it (the presigned URL and the storage's
//     answer must name that version); with the Archive Read Key, the one
//     locked version is taken, its size from the store, and the archive's
//     own seal is the check of its bytes.
//
// Either way the download is bounded (fetch.go).

// Retrieval is how a retrieval reaches the copy.
type Retrieval struct {
	Credential ReadCredential
	// Control is the service's client (a Download Token's calls).
	Control *Control
	// Storage adjusts the storage transport (presigned URLs) and the
	// provider's: the address check above all.
	Storage StorageOptions
	// Store is the pinned archive store (the Archive Read Key's).
	Store *backup.ArchiveStore
	// InstallationRef is the slot; InstallationID the installation ("" on
	// a bare machine).
	InstallationRef string
	InstallationID  string
	Now             func() time.Time
}

// Recorded is what a configured host recorded of a confirmed delivery.
type Recorded struct {
	VersionID string
	Size      int64
	SHA256    string
}

// Retrieved is a retrieval's outcome.
type Retrieved struct {
	VersionID string
	Size      int64
	SHA256    string
}

// ErrDisagrees is a copy that is not the one the service confirmed.
var ErrDisagrees = errors.New("the service's answer disagrees with what it confirmed")

// ErrNoStore is an Archive Read Key with no pinned archive store.
var ErrNoStore = errors.New("no archive store is pinned for this destination, so an Archive Read Key cannot be used with it: give a Download Token, or pair again with --archive-store")

func (r Retrieval) provider() (*Provider, error) {
	if r.Store == nil {
		return nil, ErrNoStore
	}
	return NewProvider(*r.Store, r.Credential.Key, r.InstallationRef, r.InstallationID, ProviderOptions{Storage: r.Storage, Now: r.Now})
}

// RetrieveRecorded downloads archiveID's confirmed version into out, a
// new file, and checks it is exactly rec.
func RetrieveRecorded(ctx context.Context, r Retrieval, archiveID string, rec Recorded, out string) (Retrieved, error) {
	exp := Expect{Size: rec.Size, SHA256: rec.SHA256}
	if rec.VersionID == "" || !sha256Pattern.MatchString(rec.SHA256) {
		return Retrieved{}, errors.New("hosted: the confirmed delivery's record is incomplete")
	}
	if r.Credential.Key != nil {
		p, err := r.provider()
		if err != nil {
			return Retrieved{}, err
		}
		v, err := p.LockedVersion(ctx, archiveID)
		if err != nil {
			return Retrieved{}, err
		}
		if v.VersionID != rec.VersionID || v.Size != rec.Size {
			return Retrieved{}, fmt.Errorf("%w: the locked version is not the confirmed one", ErrDisagrees)
		}
		got, err := p.Fetch(ctx, v, exp, out)
		if err != nil {
			return Retrieved{}, err
		}
		return Retrieved{VersionID: v.VersionID, Size: got.Size, SHA256: got.SHA256}, nil
	}
	if r.Control == nil || len(r.Credential.Token) == 0 {
		return Retrieved{}, errors.New("hosted: no read credential")
	}
	d, err := r.Control.DownloadURL(ctx, string(r.Credential.Token), archiveID)
	if err != nil {
		return Retrieved{}, ReadFailure(err)
	}
	if d.VersionID != rec.VersionID || d.Size != rec.Size || d.SHA256 != rec.SHA256 {
		return Retrieved{}, fmt.Errorf("%w: the download names another version, size or SHA-256", ErrDisagrees)
	}
	// The confirmed version, bound through the presigned URL and the
	// storage's answer both (fetch.go), never the service's word alone.
	exp.VersionID = rec.VersionID
	got, err := newDownloads(r.Storage).Fetch(ctx, d.URL, exp, out)
	if err != nil {
		return Retrieved{}, err
	}
	return Retrieved{VersionID: d.VersionID, Size: got.Size, SHA256: got.SHA256}, nil
}

// RetrieveBare downloads archiveID on a bare machine into out, a new file.
func RetrieveBare(ctx context.Context, r Retrieval, archiveID string, out string) (Retrieved, error) {
	if !uuidPattern.MatchString(archiveID) {
		return Retrieved{}, errors.New("hosted: an invalid archive ID")
	}
	if r.Credential.Key != nil {
		p, err := r.provider()
		if err != nil {
			return Retrieved{}, err
		}
		v, err := p.LockedVersion(ctx, archiveID)
		if err != nil {
			return Retrieved{}, err
		}
		got, err := p.Fetch(ctx, v, Expect{Size: v.Size}, out)
		if err != nil {
			return Retrieved{}, err
		}
		return Retrieved{VersionID: v.VersionID, Size: got.Size, SHA256: got.SHA256}, nil
	}
	if r.Control == nil || len(r.Credential.Token) == 0 {
		return Retrieved{}, errors.New("hosted: no read credential")
	}
	var entry *Listed
	err := r.Control.ListPages(ctx, string(r.Credential.Token), func(page []Listed) bool {
		for i := range page {
			if page[i].ArchiveID == archiveID {
				entry = &page[i]
				return false
			}
		}
		return true
	})
	if err != nil {
		return Retrieved{}, ReadFailure(err)
	}
	if entry == nil {
		return Retrieved{}, errors.New("the service lists no archive " + archiveID + " for this Download Token: it may be for another installation, or the archive expired or is held")
	}
	return RetrieveListed(ctx, r, *entry, out)
}

// RetrieveListed fetches the exact recorded archive described by a previously
// read Download Token listing, without performing another list operation.
func RetrieveListed(ctx context.Context, r Retrieval, entry Listed, out string) (Retrieved, error) {
	if r.Control == nil || len(r.Credential.Token) == 0 {
		return Retrieved{}, errors.New("hosted: no read credential")
	}
	if entry.Size > backup.MaxFileBytes {
		return Retrieved{}, malformed(RouteListing, 200, "the listed size is larger than an archive can be")
	}
	d, err := r.Control.DownloadURL(ctx, string(r.Credential.Token), entry.ArchiveID)
	if err != nil {
		return Retrieved{}, ReadFailure(err)
	}
	if d.VersionID != entry.VersionID || d.Size != entry.Size || d.SHA256 != entry.SHA256 {
		return Retrieved{}, fmt.Errorf("%w: the download names another version, size or SHA-256 than the listing", ErrDisagrees)
	}
	got, err := newDownloads(r.Storage).Fetch(ctx, d.URL, Expect{Size: entry.Size, SHA256: entry.SHA256, VersionID: entry.VersionID}, out)
	if err != nil {
		return Retrieved{}, err
	}
	return Retrieved{VersionID: d.VersionID, Size: got.Size, SHA256: got.SHA256}, nil
}

// ReadFailure says what a Download Token's refusal means (E1): a token
// refused, expired or revoked is "get a new Download Token in the
// portal", never "pair again"; an unknown archive is "not available".
func ReadFailure(err error) error {
	switch {
	case Is(err, InvalidCredential), Is(err, CredentialRevoked):
		return fmt.Errorf("the Download Token was refused (expired, revoked or not this installation's): get a new Download Token in the portal (%w)", err)
	case Is(err, ArchiveUnknown):
		return fmt.Errorf("this archive is not available at the service: expired, held or never delivered (%w)", err)
	}
	return err
}
