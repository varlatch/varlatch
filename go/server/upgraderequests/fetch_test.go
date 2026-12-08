// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
	"github.com/varlatch/varlatch/go/server/outbound"
)

type mapReleaseSource struct {
	files map[string][]byte // "<version>/<asset>" -> bytes
}

func (m mapReleaseSource) Get(_ context.Context, version, asset string, maxBytes int64) ([]byte, error) {
	b, ok := m.files[version+"/"+asset]
	if !ok {
		return nil, release.ErrNotFound
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("release: %s is larger than %d bytes", asset, maxBytes)
	}
	return append([]byte(nil), b...), nil
}

func makeFakeReleaseFiles(t *testing.T, version, prevVersion string, prevSchema, schema, compatFrom int64, rollbackSafe bool, arch string, unsigned bool) map[string][]byte {
	t.Helper()
	var prev *release.Previous
	if prevVersion != "" {
		prev = &release.Previous{Version: prevVersion, SchemaVersion: prevSchema}
	}
	m, err := release.NewManifest(version, release.Declaration{
		SchemaVersion:      schema,
		CompatibleFrom:     compatFrom,
		RollbackSafe:       rollbackSafe,
		Previous:           prev,
		EndsRollbackWindow: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cliName := "varlatch-" + version + "-linux-" + arch
	srvName := "varlatchd-" + version + "-linux-" + arch
	cliBytes := []byte("#!/bin/sh\necho varlatch " + version + "\n")
	srvBytes := []byte("#!/bin/sh\necho varlatchd " + version + "\n")
	imgName := "varlatchd-image.txt"
	imgBytes := []byte("ghcr.io/varlatch/varlatchd:" + version + "@sha256:" + strings.Repeat("0123456789abcdef", 4) + "\n")

	sumLine := func(name string, data []byte) string {
		h := sha256.Sum256(data)
		return fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	sums := sumLine(release.ManifestAsset, manifestBytes) +
		sumLine(cliName, cliBytes) +
		sumLine(srvName, srvBytes) +
		sumLine(imgName, imgBytes)

	out := map[string][]byte{
		version + "/SHA256SUMS":               []byte(sums),
		version + "/" + release.ManifestAsset: manifestBytes,
		version + "/" + cliName:               cliBytes,
		version + "/" + srvName:               srvBytes,
		version + "/" + imgName:               imgBytes,
	}
	if unsigned {
		out[version+"/UNSIGNED"] = []byte("unsigned dev build\n")
	} else {
		out[version+"/SHA256SUMS.sigstore.json"] = []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}`)
	}
	return out
}

func TestStageReleaseSuccessAndStaleCleanup(t *testing.T) {
	dataDir := t.TempDir()
	files := makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 10, 10, true, "amd64", true)
	sid := "stg_0123456789abcdef0123456789abcdef"

	man, err := StageRelease(context.Background(), StageOptions{
		DataDir:        dataDir,
		StagingID:      sid,
		Version:        "0.60.0",
		RunningVersion: "0.59.0",
		RunningSchema:  10,
		Arch:           "amd64",
		AllowUnsigned:  true,
		Source:         mapReleaseSource{files: files},
	})
	if err != nil {
		t.Fatalf("StageRelease: %v", err)
	}
	if man.Version != "0.60.0" {
		t.Fatalf("manifest version = %q, want 0.60.0", man.Version)
	}

	dir := filepath.Join(dataDir, upgraderequest.StagingDir, sid)
	for _, name := range []string{"SHA256SUMS", "UNSIGNED", release.ManifestAsset, "varlatch-0.60.0-linux-amd64", "varlatchd-0.60.0-linux-amd64"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing staged file %s: %v", name, err)
		}
	}

	// Create an old stale staging dir and verify CleanupStaleStaging removes
	// only the stale one while keeping the active sid.
	staleID := "stg_fedcba9876543210fedcba9876543210"
	staleDir := filepath.Join(dataDir, upgraderequest.StagingDir, staleID)
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(staleDir, old, old); err != nil {
		t.Fatal(err)
	}
	CleanupStaleStaging(dataDir, sid, time.Now())
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Errorf("stale staging dir not removed: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("active staging dir removed: %v", err)
	}
}

func TestStageReleaseHashMismatchOversizeIrreversibleAndOutboundRefusal(t *testing.T) {
	t.Run("hash mismatch fails early with hash-mismatch and no staging dir left", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 10, 10, true, "amd64", true)
		files["0.60.0/varlatchd-0.60.0-linux-amd64"] = []byte("tampered binary bytes")
		sid := "stg_11111111111111111111111111111111"

		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:        dataDir,
			StagingID:      sid,
			Version:        "0.60.0",
			RunningVersion: "0.59.0",
			RunningSchema:  10,
			Arch:           "amd64",
			AllowUnsigned:  true,
			Source:         mapReleaseSource{files: files},
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "hash-mismatch" {
			t.Fatalf("got err=%v, want FetchError(hash-mismatch)", err)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, upgraderequest.StagingDir, sid)); !os.IsNotExist(statErr) {
			t.Errorf("partial staging dir left behind: %v", statErr)
		}
	})

	t.Run("oversize file fails early with oversize", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 10, 10, true, "amd64", true)
		files["0.60.0/SHA256SUMS"] = make([]byte, upgraderequest.MaxSumsBytes+10)
		sid := "stg_22222222222222222222222222222222"

		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:        dataDir,
			StagingID:      sid,
			Version:        "0.60.0",
			RunningVersion: "0.59.0",
			RunningSchema:  10,
			Arch:           "amd64",
			AllowUnsigned:  true,
			Source:         mapReleaseSource{files: files},
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "oversize" {
			t.Fatalf("got err=%v, want FetchError(oversize)", err)
		}
	})

	t.Run("irreversible release fails early with irreversible", func(t *testing.T) {
		dataDir := t.TempDir()
		// Running schema 10, release declares schema 11 compatibleFrom 11 -> NOT rollback-safe.
		files := makeFakeReleaseFiles(t, "0.60.0", "0.59.0", 10, 11, 11, false, "amd64", true)
		sid := "stg_33333333333333333333333333333333"

		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:        dataDir,
			StagingID:      sid,
			Version:        "0.60.0",
			RunningVersion: "0.59.0",
			RunningSchema:  10,
			Arch:           "amd64",
			AllowUnsigned:  true,
			Source:         mapReleaseSource{files: files},
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "irreversible" {
			t.Fatalf("got err=%v, want FetchError(irreversible)", err)
		}
	})

	t.Run("outbound policy refuses loopback without allowlist", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("should not be reached"))
		}))
		defer srv.Close()

		dataDir := t.TempDir()
		sid := "stg_44444444444444444444444444444444"
		// Empty policy blocks 127.0.0.1!
		pol := outbound.New(nil, outbound.Options{})
		src := DevBaseURLSource{BaseURL: srv.URL, Transport: pol.Transport(outbound.GitHub)}

		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:        dataDir,
			StagingID:      sid,
			Version:        "0.60.0",
			RunningVersion: "0.59.0",
			RunningSchema:  10,
			Arch:           "amd64",
			AllowUnsigned:  true,
			Source:         src,
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "outbound-refused" || outbound.RefusalOf(err) == nil {
			t.Fatalf("got err=%v, want FetchError(outbound-refused) wrapping outbound refusal", err)
		}
	})
}
