// SPDX-License-Identifier: AGPL-3.0-or-later

package upgraderequests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
	"github.com/varlatch/varlatch/go/lib/release/releasetest"
	"github.com/varlatch/varlatch/go/lib/upgraderequest"
)

type staticTUFSource struct {
	files map[string][]byte
	err   error
}

func (s staticTUFSource) Fetch(_ context.Context) (map[string][]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.files, nil
}

func makeFakeV3ReleaseFiles(t *testing.T, version, prevVersion string, schema, compatFrom int64, rollbackSafe bool, secFloor, minLauncher string, arch string, unsigned bool) map[string][]byte {
	t.Helper()
	decl := release.Declaration{
		SchemaVersion:      schema,
		CompatibleFrom:     compatFrom,
		RollbackSafe:       rollbackSafe,
		Previous:           &release.Previous{Version: prevVersion, SchemaVersion: compatFrom},
		EndsRollbackWindow: true,
	}
	if secFloor != "" {
		sf := secFloor
		decl.SecurityFloor = &sf
	}
	if minLauncher != "" {
		ml := minLauncher
		decl.MinimumLauncher = &ml
	}
	m, err := release.NewManifestV3(version, decl)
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
	sumLine := func(name string, data []byte) string {
		h := sha256.Sum256(data)
		return fmt.Sprintf("%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	sums := sumLine(release.ManifestAsset, manifestBytes) + sumLine(cliName, cliBytes) + sumLine(srvName, srvBytes)
	out := map[string][]byte{
		version + "/SHA256SUMS":               []byte(sums),
		version + "/" + release.ManifestAsset: manifestBytes,
		version + "/" + cliName:               cliBytes,
		version + "/" + srvName:               srvBytes,
	}
	if unsigned {
		out[version+"/UNSIGNED"] = []byte("unsigned dev build\n")
	} else {
		out[version+"/SHA256SUMS.sigstore.json"] = []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}`)
	}
	return out
}

func buildUploadMultipart(t *testing.T, parts map[string][]byte) *multipart.Reader {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, data := range parts {
		fw, err := mw.CreateFormFile(name, filepath.Base(name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return multipart.NewReader(&buf, mw.Boundary())
}

func TestStageReleaseL5TUFAndFormat3Fields(t *testing.T) {
	now := time.Now().UTC()
	sig := releasetest.New()
	repo := releasetest.NewTUF(sig.TrustedRootJSON(), now)
	repo.RotateRoot(now)

	t.Run("stages_tuf_dir_atomically", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "0.60.0", "0.60.0", "amd64", true)
		sid := "stg_l5tuf00000000000000000000001"
		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:         dataDir,
			StagingID:       sid,
			Version:         "0.61.0",
			Arch:            "amd64",
			RunningVersion:  "0.60.0",
			RunningSchema:   18,
			RunningLauncher: "0.60.0",
			AllowUnsigned:   true,
			Source:          mapReleaseSource{files: files},
			TUFSource:       staticTUFSource{files: repo.Files()},
		})
		if err != nil {
			t.Fatalf("StageRelease with TUFSource: %v", err)
		}
		tufDir := filepath.Join(dataDir, upgraderequest.StagingDir, sid, upgraderequest.StagedTUFDir)
		for _, want := range []string{"2.root.json", "timestamp.json"} {
			if _, err := os.Stat(filepath.Join(tufDir, want)); err != nil {
				t.Errorf("missing staged tuf/%s: %v", want, err)
			}
		}
	})

	t.Run("refuses_minimum_launcher_too_new", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "", "0.61.0", "amd64", true)
		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:         dataDir,
			StagingID:       "stg_l5minl0000000000000000000001",
			Version:         "0.61.0",
			Arch:            "amd64",
			RunningVersion:  "0.60.0",
			RunningSchema:   18,
			RunningLauncher: "0.60.0",
			AllowUnsigned:   true,
			Source:          mapReleaseSource{files: files},
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "minimum-launcher" || !strings.Contains(fe.Message, "update the image") {
			t.Fatalf("expected minimum-launcher FetchError, got %v", err)
		}
	})

	t.Run("refuses_security_floor_above_running_without_accept", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "0.61.0", "", "amd64", true)
		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:         dataDir,
			StagingID:       "stg_l5flr00000000000000000000001",
			Version:         "0.61.0",
			Arch:            "amd64",
			RunningVersion:  "0.60.0",
			RunningSchema:   18,
			RunningLauncher: "0.60.0",
			AllowUnsigned:   true,
			Source:          mapReleaseSource{files: files},
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "irreversible" || !strings.Contains(fe.Message, "security floor") {
			t.Fatalf("expected irreversible FetchError for securityFloor > running, got %v", err)
		}
	})

	t.Run("refuses_disallowed_tuf_filename", func(t *testing.T) {
		dataDir := t.TempDir()
		files := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "", "", "amd64", true)
		_, err := StageRelease(context.Background(), StageOptions{
			DataDir:        dataDir,
			StagingID:      "stg_l5badtuf00000000000000000001",
			Version:        "0.61.0",
			Arch:           "amd64",
			RunningVersion: "0.60.0",
			RunningSchema:  18,
			AllowUnsigned:  true,
			Source:         mapReleaseSource{files: files},
			TUFSource:      staticTUFSource{files: map[string][]byte{"../evil.json": []byte("{}")}},
		})
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "invalid-release" {
			t.Fatalf("expected invalid-release FetchError for bad TUF name, got %v", err)
		}
	})
}

func TestStreamAndStageUpload(t *testing.T) {
	now := time.Now().UTC()
	sig := releasetest.New()
	repo := releasetest.NewTUF(sig.TrustedRootJSON(), now)
	repo.RotateRoot(now)

	buildParts := func(version string, files map[string][]byte, tufFiles map[string][]byte) (map[string][]byte, string) {
		parts := map[string][]byte{}
		prefix := version + "/"
		for k, v := range files {
			parts[strings.TrimPrefix(k, prefix)] = v
		}
		for k, v := range tufFiles {
			parts[upgraderequest.StagedTUFDir+"/"+k] = v
		}
		h := sha256.Sum256(parts["SHA256SUMS"])
		return parts, hex.EncodeToString(h[:])
	}

	t.Run("valid_offline_upload_with_tuf", func(t *testing.T) {
		dataDir := t.TempDir()
		raw := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "0.60.0", "0.60.0", "amd64", true)
		parts, sumsHex := buildParts("0.61.0", raw, repo.Files())
		sid := "stg_up00000000000000000000000001"
		res, err := streamAndStageUpload(context.Background(), uploadStageOpts{
			DataDir:         dataDir,
			StagingID:       sid,
			Version:         "0.61.0",
			Arch:            "amd64",
			SumsSHA256:      sumsHex,
			RunningVersion:  "0.60.0",
			RunningSchema:   18,
			RunningLauncher: "0.60.0",
			AllowUnsigned:   true,
		}, buildUploadMultipart(t, parts))
		if err != nil {
			t.Fatalf("streamAndStageUpload: %v", err)
		}
		if res.manifest.Version != "0.61.0" || res.tufFiles < 4 {
			t.Fatalf("unexpected upload result: %+v", res)
		}
		dir := filepath.Join(dataDir, upgraderequest.StagingDir, sid)
		for _, rel := range []string{"SHA256SUMS", "UNSIGNED", "release.json", "varlatchd-0.61.0-linux-amd64", "varlatch-0.61.0-linux-amd64", "tuf/2.root.json", "tuf/timestamp.json"} {
			if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
				t.Errorf("missing staged upload file %s: %v", rel, err)
			}
		}
	})

	t.Run("refuses_sums_digest_mismatch", func(t *testing.T) {
		dataDir := t.TempDir()
		raw := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "", "", "amd64", true)
		parts, _ := buildParts("0.61.0", raw, nil)
		_, err := streamAndStageUpload(context.Background(), uploadStageOpts{
			DataDir:       dataDir,
			StagingID:     "stg_upbadsum00000000000000000001",
			Version:       "0.61.0",
			Arch:          "amd64",
			SumsSHA256:    strings.Repeat("a", 64),
			AllowUnsigned: true,
		}, buildUploadMultipart(t, parts))
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "hash-mismatch" {
			t.Fatalf("expected hash-mismatch FetchError, got %v", err)
		}
	})

	t.Run("refuses_planted_trusted_root_and_traversal", func(t *testing.T) {
		dataDir := t.TempDir()
		raw := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "", "", "amd64", true)
		parts, sumsHex := buildParts("0.61.0", raw, nil)
		parts["trusted_root.json"] = []byte(`{}`)
		_, err := streamAndStageUpload(context.Background(), uploadStageOpts{
			DataDir:       dataDir,
			StagingID:     "stg_uprogue000000000000000000001",
			Version:       "0.61.0",
			Arch:          "amd64",
			SumsSHA256:    sumsHex,
			AllowUnsigned: true,
		}, buildUploadMultipart(t, parts))
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "invalid-release" {
			t.Fatalf("expected invalid-release for planted trusted_root.json, got %v", err)
		}
	})

	t.Run("refuses_unsigned_on_signed_image", func(t *testing.T) {
		dataDir := t.TempDir()
		raw := makeFakeV3ReleaseFiles(t, "0.61.0", "0.60.0", 18, 18, true, "", "", "amd64", true)
		parts, sumsHex := buildParts("0.61.0", raw, nil)
		_, err := streamAndStageUpload(context.Background(), uploadStageOpts{
			DataDir:       dataDir,
			StagingID:     "stg_upunsign00000000000000000001",
			Version:       "0.61.0",
			Arch:          "amd64",
			SumsSHA256:    sumsHex,
			AllowUnsigned: false,
		}, buildUploadMultipart(t, parts))
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Reason != "invalid-release" {
			t.Fatalf("expected invalid-release for unsigned upload on signed image, got %v", err)
		}
	})
}
