// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
)

// archiveClockSlack allows for the host's and the service's clocks differing.
// It only costs downloads: with daily archives, none.
const archiveClockSlack = 12 * time.Hour

// remoteArchive is a listed archive, not downloaded yet. delivered is the
// listing's time for it, zero when unknown.
type remoteArchive struct {
	id        string
	size      int64
	delivered time.Time
	fetch     func(ctx context.Context, path string) error
}

func tokenArchives(ctx context.Context, retrieval hosted.Retrieval) ([]remoteArchive, error) {
	var list []remoteArchive
	err := retrieval.Control.ListPages(ctx, string(retrieval.Credential.Token), func(page []hosted.Listed) bool {
		for _, entry := range page {
			delivered, _ := hosted.ParseTimestamp(entry.DeliveredAt)
			list = append(list, remoteArchive{entry.ArchiveID, entry.Size, delivered, func(ctx context.Context, path string) error {
				_, err := hosted.RetrieveListed(ctx, retrieval, entry, path)
				return err
			}})
		}
		return true
	})
	if err != nil {
		return nil, hosted.ReadFailure(err)
	}
	return list, nil
}

func providerArchives(ctx context.Context, provider *hosted.Provider) ([]remoteArchive, error) {
	versions, _, err := provider.List(ctx)
	if err != nil {
		return nil, err
	}
	var list []remoteArchive
	for _, version := range versions {
		list = append(list, remoteArchive{version.ArchiveID, version.Size, version.LastModified, func(ctx context.Context, path string) error {
			_, err := provider.Fetch(ctx, version, hosted.Expect{Size: version.Size}, path)
			return err
		}})
	}
	return list, nil
}

// archiveSupply downloads listed archives one at a time, the newest first,
// until the rest are known to be older than one that verified.
//
// The listing is only a hint. An archive is left out only when its listed
// delivery came before a verified archive was made, by that archive's own
// authenticated time: a copy can't be delivered before it exists. So an
// unordered listing, a late delivery, or a listing that overstates a time
// costs extra downloads but never hides a newer archive. A listing that
// understates one could as well have left it out, which is why report says
// what wasn't downloaded.
type archiveSupply struct {
	list    []remoteArchive
	work    string
	stdout  io.Writer
	budget  *restoreStageBudget
	at      int
	skipped []string
	newer   string
	failed  error
}

func newArchiveSupply(list []remoteArchive, work, pending string, stdout io.Writer, budget *restoreStageBudget) *archiveSupply {
	if pending != "" {
		list = slices.DeleteFunc(list, func(a remoteArchive) bool { return a.id != pending })
	}
	slices.SortStableFunc(list, func(a, b remoteArchive) int { return b.delivered.Compare(a.delivered) })
	return &archiveSupply{list: list, work: work, stdout: stdout, budget: budget}
}

func (s *archiveSupply) next(ctx context.Context, verified *backup.Manifest) (string, error) {
	var made time.Time
	if verified != nil {
		made, _ = hosted.ParseTimestamp(verified.CreatedAt)
	}
	for s.at < len(s.list) {
		i, entry := s.at, s.list[s.at]
		s.at++
		if !entry.delivered.IsZero() && entry.delivered.Add(archiveClockSlack).Before(made) {
			s.skipped = append(s.skipped, entry.id)
			s.newer = verified.ArchiveID
			continue
		}
		path, err := stageRestoreArchive(s.work, i, entry.id, entry.size, s.stdout, s.budget, func(path string) error {
			err := entry.fetch(ctx, path)
			if err != nil {
				_ = os.Remove(path)
			}
			return err
		})
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if !archiveUnavailable(err) {
				return "", err
			}
			s.failed = err
			fmt.Fprintf(s.stdout, "Archive %s could not be downloaded: %v.\n", entry.id, err)
			continue
		}
		if path != "" {
			return path, nil
		}
	}
	return "", nil
}

// archiveUnavailable is a failure that is about this one archive: it is gone,
// or what came is not it. Anything else, such as a network failure, a refusal,
// a busy service or this host's own disk, stops the restore: an older copy
// must not win because the newest could not be fetched just now.
func archiveUnavailable(err error) bool {
	var failure *hosted.Failure
	if errors.As(err, &failure) {
		return hosted.Is(failure, hosted.ArchiveUnknown) ||
			failure.Kind == hosted.KindMalformed || failure.Route == hosted.RouteFetch && failure.Status == http.StatusNotFound
	}
	var store *hosted.ProviderError
	if errors.As(err, &store) {
		// A bare ReasonMalformed is also any server error; a detailed one is
		// about this answer.
		return store.Reason == hosted.ReasonNotFound || strings.HasPrefix(store.Reason, hosted.ReasonMalformed+" (")
	}
	return errors.Is(err, hosted.ErrDisagrees)
}

func (s *archiveSupply) report() {
	if s == nil || len(s.skipped) == 0 {
		return
	}
	what := fmt.Sprintf("%d archives. They were", len(s.skipped))
	if len(s.skipped) == 1 {
		what = "1 archive (" + s.skipped[0] + "). It was"
	}
	fmt.Fprintf(s.stdout, "Did not download %s delivered before archive %s, which verified, was made.\n", what, s.newer)
}
