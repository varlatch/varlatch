// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"context"
	"errors"
	"fmt"
)

const (
	restorePageSize = 100
	maxRestorePages = 1000
)

// RestoreInventory collects the recorded chains in one bounded listing.
// The listing claims which objects are available; it does not verify a copy.
type RestoreInventory struct {
	Chains    []ListedChain
	ForkState bool
}

// ListRestoreInventory gathers all pages for a Download Token. If pagination
// overlaps or a chain's metadata changes mid-read, the caller can retry the
// listing instead of using an ambiguous inventory to select a restore point.
func (c *Client) ListRestoreInventory(ctx context.Context, token string) (RestoreInventory, error) {
	var out RestoreInventory
	index := map[ChainID]int{}
	seenCursors := map[string]bool{}
	cursor := ""
	for range maxRestorePages {
		page, err := c.List(ctx, token, restorePageSize, cursor)
		if err != nil {
			return RestoreInventory{}, err
		}
		out.ForkState = out.ForkState || page.ForkState
		objectCount := 0
		for _, chain := range page.Chains {
			objectCount += len(chain.Objects)
			if objectCount > restorePageSize || len(page.Chains) > restorePageSize {
				return RestoreInventory{}, errors.New("replica: restore listing page exceeds its requested limit")
			}
			i, exists := index[chain.ChainID]
			if !exists {
				i = len(out.Chains)
				index[chain.ChainID] = i
				head := chain
				head.Objects = nil
				out.Chains = append(out.Chains, head)
			}
			head := &out.Chains[i]
			if !sameListedChain(*head, chain) {
				return RestoreInventory{}, errors.New("replica: chain metadata changed during restore listing")
			}
			for _, object := range chain.Objects {
				if object.Seq > head.HighestSeq || (len(head.Objects) != 0 && head.Objects[len(head.Objects)-1].Seq >= object.Seq) {
					return RestoreInventory{}, errors.New("replica: restore listing returned overlapping or unordered objects")
				}
				head.Objects = append(head.Objects, object)
			}
		}
		if page.NextCursor == "" {
			return out, nil
		}
		if objectCount == 0 || seenCursors[page.NextCursor] {
			return RestoreInventory{}, errors.New("replica: restore listing did not advance")
		}
		cursor = page.NextCursor
		seenCursors[cursor] = true
	}
	return RestoreInventory{}, errors.New("replica: restore listing exceeds page limit")
}

// RequestListedDownload asks for the exact object version described by the
// listing. A changed listing must be read again; a new download envelope
// cannot replace the expected size or digests.
func (c *Client) RequestListedDownload(ctx context.Context, token string, chain ChainID, object ListedObject) (DownloadObjectResponse, error) {
	if chain.IsZero() || object.PaddedBytes < 1 || object.PaddedBytes > MaxObjectBytes ||
		(object.Seq > 0 && object.PaddedBytes > MaxSegmentObjectBytes) ||
		!validVersionIDString(object.VersionID) || object.SHA256.IsZero() || !wireMD5Re.MatchString(object.ContentMD5) {
		return DownloadObjectResponse{}, fmt.Errorf("%w: invalid listed replica object", ErrFormat)
	}
	download, err := c.DownloadObject(ctx, token, DownloadObjectRequest{ChainID: chain, Seq: object.Seq, VersionID: object.VersionID})
	if err != nil {
		return DownloadObjectResponse{}, err
	}
	if download.VersionID != object.VersionID || download.PaddedBytes != object.PaddedBytes ||
		download.SHA256 != object.SHA256 || download.ContentMD5 != object.ContentMD5 {
		return DownloadObjectResponse{}, fmt.Errorf("%w: download metadata differs from the listed object", ErrIntegrity)
	}
	return download, nil
}

func sameListedChain(a, b ListedChain) bool {
	if a.Status != b.Status || a.HighestSeq != b.HighestSeq || a.RetentionEndsAt != b.RetentionEndsAt {
		return false
	}
	if a.SupersededBy == nil || b.SupersededBy == nil {
		return a.SupersededBy == b.SupersededBy
	}
	return *a.SupersededBy == *b.SupersededBy
}
