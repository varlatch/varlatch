// SPDX-License-Identifier: Apache-2.0

package replica_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/varlatch/varlatch/go/lib/replica"
)

func TestListRestoreInventory(t *testing.T) {
	listed := func(chain string, tip, seq uint64, kind string) string {
		return fmt.Sprintf(`{"chainId":%q,"status":"open","highestSeq":%d,"objects":[{"seq":%d,"kind":%q,"paddedBytes":1024,"sha256":%q,"contentMd5":%q,"versionId":"version","recordedAt":%q}]}`,
			chain, tip, seq, kind, testSHA, testMD5, testTS)
	}
	page := func(fork bool, cursor, chains string) string {
		if cursor == "" {
			return fmt.Sprintf(`{"forkState":%t,"chains":[%s]}`, fork, chains)
		}
		return fmt.Sprintf(`{"forkState":%t,"chains":[%s],"nextCursor":%q}`, fork, chains, cursor)
	}
	const token = "download-token-fixture"
	for _, tc := range []struct {
		name    string
		pages   []string
		wantErr string
	}{
		{"multi_page", []string{
			page(true, "second", listed(testChainA, 2, 0, "base")),
			page(false, "third", listed(testChainA, 2, 1, "segment")),
			page(false, "", listed(testChainA, 2, 2, "segment")+","+listed(testChainB, 0, 0, "base")),
		}, ""},
		{"duplicate", []string{
			page(false, "second", listed(testChainA, 0, 0, "base")),
			page(false, "", listed(testChainA, 0, 0, "base")),
		}, "overlapping or unordered"},
		{"changed_chain", []string{
			page(false, "second", listed(testChainA, 1, 0, "base")),
			page(false, "", listed(testChainA, 2, 1, "segment")),
		}, "metadata changed"},
		{"cursor_cycle", []string{
			page(false, "second", listed(testChainA, 1, 0, "base")),
			page(false, "second", listed(testChainA, 1, 1, "segment")),
		}, "did not advance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := 0
			c, err := replica.NewClient(replica.Client{Endpoint: "https://cloud.example.test", Control: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				cursors := []string{"", "second", "third"}
				if i >= len(tc.pages) || r.URL.Query().Get("cursor") != cursors[i] || r.URL.Query().Get("limit") != "100" ||
					r.Header.Get("Authorization") != "Bearer "+token {
					t.Fatal("unexpected listing request")
				}
				body := tc.pages[i]
				i++
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.ListRestoreInventory(t.Context(), token)
			if i != len(tc.pages) {
				t.Fatalf("read %d pages, want %d", i, len(tc.pages))
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || len(got.Chains) != 0 {
					t.Fatalf("inventory = %+v, %v", got, err)
				}
				return
			}
			if err != nil || !got.ForkState || len(got.Chains) != 2 || len(got.Chains[0].Objects) != 3 || got.Chains[0].Objects[2].Seq != 2 {
				t.Fatalf("inventory = %+v, %v", got, err)
			}
		})
	}
}

func TestRequestListedDownloadPinsVersionAndDigests(t *testing.T) {
	chain, _ := replica.ParseChainID(testChainA)
	var digest replica.Digest
	if err := digest.UnmarshalText([]byte(testSHA)); err != nil {
		t.Fatal(err)
	}
	object := replica.ListedObject{Kind: "base", PaddedBytes: 1024, SHA256: digest, ContentMD5: testMD5, VersionID: "listed"}
	for _, version := range []string{"listed", "changed"} {
		t.Run(version, func(t *testing.T) {
			c, err := replica.NewClient(replica.Client{Endpoint: "https://cloud.example.test", Control: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(r.Body)
				if err != nil || !strings.Contains(string(body), `"versionId":"listed"`) || !strings.Contains(string(body), testChainA) {
					t.Fatal("download did not request the listed point")
				}
				raw := fmt.Sprintf(`{"downloadUrl":%q,"expiresAt":%q,"versionId":%q,"paddedBytes":1024,"sha256":%q,"contentMd5":%q}`,
					testGetURL, testTS, version, testSHA, testMD5)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.RequestListedDownload(t.Context(), testCred, chain, object)
			if version == "listed" {
				if err != nil || got.VersionID != version {
					t.Fatalf("pinned download = %+v, %v", got, err)
				}
			} else if !errors.Is(err, replica.ErrIntegrity) || got.DownloadURL != "" || strings.Contains(err.Error(), testGetURL) {
				t.Fatalf("changed metadata did not fail safely: %v", err)
			}
		})
	}
}
