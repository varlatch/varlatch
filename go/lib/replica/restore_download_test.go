// SPDX-License-Identifier: Apache-2.0

package replica_test

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
)

func TestDownloadRestorePrefix(t *testing.T) {
	const payload = "encrypted object fixture"
	sum := replica.Digest(sha256.Sum256([]byte(payload)))
	md := md5.Sum([]byte(payload))
	checksum := base64.StdEncoding.EncodeToString(md[:])
	chainID, _ := replica.ParseChainID(testChainA)
	chain := replica.ListedChain{ChainID: chainID, HighestSeq: 5}
	for seq := range 6 {
		kind := "segment"
		if seq == 0 {
			kind = "base"
		}
		chain.Objects = append(chain.Objects, replica.ListedObject{
			Seq: uint64(seq), Kind: kind, PaddedBytes: int64(len(payload)), SHA256: sum, ContentMD5: checksum, VersionID: "listed",
		})
	}
	for _, tc := range []struct {
		name        string
		budget      int64
		badVersion  bool
		badQuery    bool
		cancelBatch bool
		wantObjects int
	}{
		{name: "four concurrent transfers", budget: 6 * int64(len(payload)), wantObjects: 6},
		{name: "bad storage version keeps only the prefix", budget: 6 * int64(len(payload)), badVersion: true, wantObjects: 2},
		{name: "duplicate version query blocks the request", budget: 6 * int64(len(payload)), badQuery: true},
		{name: "cancellation discards the interrupted batch", budget: 6 * int64(len(payload)), cancelBatch: true, wantObjects: 4},
		{name: "budget refuses before issuing requests", budget: 6*int64(len(payload)) - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var controlRequests, storageRequests, active atomic.Int32
			ready := make(chan struct{})
			control := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				controlRequests.Add(1)
				var request replica.DownloadObjectRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.VersionID != "listed" {
					return nil, fmt.Errorf("invalid download request: %w", err)
				}
				query := "?versionId=listed&signature=private"
				if tc.badQuery {
					query += "&versionId=other"
				}
				answer, _ := json.Marshal(replica.DownloadObjectResponse{
					DownloadURL: fmt.Sprintf("https://storage.example.test/%d%s", request.Seq, query), ExpiresAt: testTS,
					VersionID: request.VersionID, PaddedBytes: int64(len(payload)), SHA256: sum, ContentMD5: checksum,
				})
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(answer)))}, nil
			})
			client, err := replica.NewClient(replica.Client{Endpoint: "https://cloud.example.test", Control: control})
			if err != nil {
				t.Fatal(err)
			}
			storage := func(host string) (replica.HTTPDoer, error) {
				if host != "storage.example.test" {
					return nil, fmt.Errorf("unexpected storage host")
				}
				return roundTripFunc(func(r *http.Request) (*http.Response, error) {
					count := storageRequests.Add(1)
					if n := active.Add(1); n > 4 {
						return nil, fmt.Errorf("exceeded parallelism limit")
					}
					defer active.Add(-1)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						return nil, fmt.Errorf("storage request carried authentication")
					}
					if count == 4 {
						close(ready)
					}
					select {
					case <-ready:
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
					version := "listed"
					if tc.cancelBatch && r.URL.Path == "/4" {
						// Let sequence 5 reach the final path before canceling
						// sequence 4, leaving a gap if cleanup is skipped.
						tick := time.NewTicker(5 * time.Millisecond)
						defer tick.Stop()
						for {
							if _, err := os.Stat(filepath.Join(dir, "0000000005.vltrep")); err == nil {
								cancel()
								return nil, context.Canceled
							}
							select {
							case <-tick.C:
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
					}
					if tc.badVersion && r.URL.Path == "/2" {
						version = "wrong"
					}
					return &http.Response{
						StatusCode: 200, ContentLength: int64(len(payload)),
						Header: http.Header{"X-Amz-Version-Id": {version}},
						Body:   io.NopCloser(strings.NewReader(payload)),
					}, nil
				}), nil
			}
			src, stop, err := client.DownloadRestorePrefix(ctx, testCred, chain, 5, dir, tc.budget, storage)
			files, lsErr := os.ReadDir(dir)
			if lsErr != nil || len(files) != tc.wantObjects {
				t.Fatalf("staged files = %v, %v, want %d", files, lsErr, tc.wantObjects)
			}
			switch {
			case tc.cancelBatch:
				if src != nil || stop != nil || !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled download returned %v, %v, %v", src, stop, err)
				}
			case tc.badQuery:
				if src != nil || err == nil || storageRequests.Load() != 0 || !strings.Contains(err.Error(), "listed version") {
					t.Fatalf("duplicate URL version reached storage: %v, %v", stop, err)
				}
			case tc.wantObjects == 0:
				if src != nil || err == nil || controlRequests.Load() != 0 {
					t.Fatalf("low-space request returned %v, %v", src, err)
				}
			default:
				if err != nil || src == nil || src.MaxAvailableSeq() != uint64(tc.wantObjects-1) {
					t.Fatalf("downloaded source = %v, %v, stop %v", src, err, stop)
				}
				if tc.badVersion {
					if stop == nil || stop.Seq != 2 || !strings.Contains(stop.Err.Error(), "listed version") || storageRequests.Load() != 4 {
						t.Fatalf("wrong version did not stop at the prefix: %v", stop)
					}
				} else if stop != nil || storageRequests.Load() != int32(tc.wantObjects) {
					t.Fatalf("stopped with %v after %s requests", stop, strconv.Itoa(int(storageRequests.Load())))
				}
			}
		})
	}
}
