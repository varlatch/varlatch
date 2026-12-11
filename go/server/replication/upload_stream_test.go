// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/server/outbound"
)

// streamShipper is a Shipper whose upload is the test's.
type streamShipper struct {
	*FakeShipper
	upload func(ctx context.Context, body io.Reader, size int64, sum [16]byte) (UploadResponse, error)
}

func (s *streamShipper) Upload(ctx context.Context, _ string, body io.ReadSeeker, size int64, sum [16]byte) (UploadResponse, error) {
	return s.upload(ctx, body, size, sum)
}

// sparseBase spools one base object that is all holes, with its real hashes.
func sparseBase(t *testing.T, size int64) (*Spool, *ChainState, SpoolEntry) {
	t.Helper()
	store := NewLeafStore(t.TempDir())
	sp, err := NewSpool(store, SpoolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := replica.NewChainID()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(sp.ObjectPath(cid, 0), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	sh, mh := sha256.New(), md5.New()
	if _, err := io.Copy(io.MultiWriter(sh, mh), f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	e := SpoolEntry{ObjectMeta: ObjectMeta{ChainID: cid, Kind: "base", PaddedBytes: size, BaseGeneration: 1}, RequiredKeyVersions: []int{1}}
	sh.Sum(e.SHA256[:0])
	mh.Sum(e.MD5[:0])
	if err := sp.Add(e); err != nil {
		t.Fatal(err)
	}
	return sp, &ChainState{FormatVersion: stateFormatVersion, ChainID: cid, PageSize: 4096, PageCount: 1, BasePaddedBytes: size, BaseGeneration: 1}, e
}

// allocatedBy is how much heap fn allocated in all, freed or not.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestBaseUploadAllocatesNothingLikeItsSize ships a base four times larger
// than everything the upload may allocate.
func TestBaseUploadAllocatesNothingLikeItsSize(t *testing.T) {
	const size, limit = 256 << 20, 64 << 20
	t.Run("through the spool", func(t *testing.T) {
		sp, _, e := sparseBase(t, size)
		shipper := &streamShipper{FakeShipper: NewFakeShipper(), upload: func(_ context.Context, body io.Reader, size int64, _ [16]byte) (UploadResponse, error) {
			if n, err := io.Copy(io.Discard, body); err != nil || n != size {
				t.Errorf("upload read %d of %d bytes: %v", n, size, err)
			}
			return UploadResponse{VersionID: "v1"}, nil
		}}
		if got := allocatedBy(func() { _, _ = uploadIfNeeded(context.Background(), sp, shipper, e, "token") }); got > limit {
			t.Fatalf("uploading %d MiB allocated %d MiB", size>>20, got>>20)
		}
		if p := sp.Pending(); len(p) != 1 || !p[0].Uploaded {
			t.Fatalf("the base was not uploaded: %+v", p)
		}
	})
	t.Run("through the HTTP shipper", func(t *testing.T) {
		sp, st, e := sparseBase(t, size)
		h, received := streamingCloud(t)
		if got := allocatedBy(func() { _, _ = drainSpool(context.Background(), sp, h, st, nil) }); got > limit {
			t.Fatalf("uploading %d MiB over HTTPS allocated %d MiB", size>>20, got>>20)
		}
		if len(*received) != 1 || (*received)[0] != e.SHA256 {
			t.Fatalf("the storage did not receive the base once: %v", *received)
		}
		if len(sp.Pending()) != 0 {
			t.Fatal("the base was not recorded")
		}
	})
}

// streamingCloud is a control plane and storage that keeps no object, only
// the hash of each one it received whole.
func streamingCloud(t *testing.T) (*HTTPShipper, *[]replica.Digest) {
	t.Helper()
	var received []replica.Digest
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/replica/objects", func(w http.ResponseWriter, r *http.Request) {
		var req replica.IssueObjectRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"outcome": "put", "uploadUrl": srv.URL + "/storage/object",
			"uploadHeaders": map[string]string{"content-length": strconv.FormatInt(req.PaddedBytes, 10), "content-md5": req.ContentMD5},
			"expiresAt":     time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"),
		})
	})
	mux.HandleFunc("PUT /storage/object", func(w http.ResponseWriter, r *http.Request) {
		sh, mh := sha256.New(), md5.New()
		n, err := io.Copy(io.MultiWriter(sh, mh), r.Body)
		if err != nil || n != r.ContentLength || base64.StdEncoding.EncodeToString(mh.Sum(nil)) != r.Header.Get("Content-MD5") {
			http.Error(w, "bad object", http.StatusBadRequest)
			return
		}
		received = append(received, replica.Digest(sh.Sum(nil)))
		w.Header().Set("x-amz-version-id", "v1")
	})
	mux.HandleFunc("POST /v1/replica/objects/record", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": "recorded", "versionId": "v1", "recordedAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")})
	})
	srv = httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return NewHTTPShipper(HTTPShipperOptions{
		InstallationID: "ins_test", UserAgent: "varlatchd/test",
		CredProvider: func() (ReplicaCredentialFile, bool) {
			return ReplicaCredentialFile{ReplicationCredential: "test", Endpoint: srv.URL}, true
		},
		ControlClient: func(string) (replica.HTTPDoer, error) {
			return outbound.ReplicaControlClient(outbound.ReplicaOptions{RootCAs: roots, Timeout: time.Minute}), nil
		},
		StorageClient: func(host string) (replica.HTTPDoer, error) {
			return outbound.ReplicaStorageClient(outbound.ReplicaOptions{RootCAs: roots, AllowedHost: host, Timeout: 2 * time.Minute,
				Check: func(string, int, netip.Addr) error { return nil }})
		},
	}), &received
}

// payloadBase spools one base object with these bytes.
func payloadBase(t *testing.T, payload []byte) (*Spool, *ChainState, SpoolEntry) {
	t.Helper()
	sp, st, e := sparseBase(t, int64(len(payload)))
	if err := os.WriteFile(sp.ObjectPath(e.ChainID, 0), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	e.SHA256, e.MD5 = sha256.Sum256(payload), md5.Sum(payload)
	if err := sp.Add(e); err != nil {
		t.Fatal(err)
	}
	return sp, st, e
}

func testPayload(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i * 7 / 3)
	}
	return p
}

// wantNotUploaded checks that a refused object is still queued, unuploaded.
func wantNotUploaded(t *testing.T, sp *Spool, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("a wrong object was accepted as uploaded")
	}
	if p := sp.Pending(); len(p) != 1 || p[0].Uploaded || p[0].VersionID != "" {
		t.Fatalf("a wrong object was marked uploaded: %+v", p)
	}
}

// TestUploadRefusesAChangedSpoolObject changes the object on disk before it
// is opened, and after the upload already read it once. The storage takes
// whatever it is sent: only the host can notice.
func TestUploadRefusesAChangedSpoolObject(t *testing.T) {
	payload := testPayload(3 << 20)
	altered := bytes.Clone(payload)
	altered[2<<20] ^= 1
	put := func(t *testing.T, data []byte) func(path string) {
		return func(path string) {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, change := range map[string]func(t *testing.T) func(string){
		"truncated": func(t *testing.T) func(string) { return put(t, payload[:len(payload)-1]) },
		"grown":     func(t *testing.T) func(string) { return put(t, append(bytes.Clone(payload), 0)) },
		"altered":   func(t *testing.T) func(string) { return put(t, altered) },
		"replaced by another file": func(t *testing.T) func(string) {
			return func(path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				put(t, altered)(path)
			}
		},
		"replaced by a symlink to the same bytes": func(t *testing.T) func(string) {
			return func(path string) {
				other := filepath.Join(t.TempDir(), "elsewhere")
				put(t, payload)(other)
				if err := errors.Join(os.Remove(path), os.Symlink(other, path)); err != nil {
					t.Fatal(err)
				}
			}
		},
		"missing": func(t *testing.T) func(string) {
			return func(path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sp, st, e := payloadBase(t, payload)
			change(t)(sp.ObjectPath(e.ChainID, 0))
			shipper := &streamShipper{FakeShipper: NewFakeShipper(), upload: func(_ context.Context, body io.Reader, _ int64, _ [16]byte) (UploadResponse, error) {
				_, _ = io.Copy(io.Discard, body)
				return UploadResponse{VersionID: "v1"}, nil
			}}
			_, err := drainSpool(context.Background(), sp, shipper, st, nil)
			wantNotUploaded(t, sp, err)
		})
	}

	t.Run("altered between the check and the send", func(t *testing.T) {
		sp, st, e := payloadBase(t, payload)
		shipper := &streamShipper{FakeShipper: NewFakeShipper(), upload: func(_ context.Context, body io.Reader, _ int64, sum [16]byte) (UploadResponse, error) {
			h := md5.New()
			if _, err := io.Copy(h, body); err != nil || !bytes.Equal(h.Sum(nil), sum[:]) {
				t.Errorf("the object was already wrong: %v", err)
			}
			put(t, altered)(sp.ObjectPath(e.ChainID, 0))
			if _, err := body.(io.Seeker).Seek(0, io.SeekStart); err != nil {
				t.Error(err)
			}
			_, _ = io.Copy(io.Discard, body)
			return UploadResponse{VersionID: "v1"}, nil
		}}
		_, err := drainSpool(context.Background(), sp, shipper, st, nil)
		wantNotUploaded(t, sp, err)
	})

	t.Run("answered before the whole object was read", func(t *testing.T) {
		sp, st, _ := payloadBase(t, payload)
		shipper := &streamShipper{FakeShipper: NewFakeShipper(), upload: func(_ context.Context, body io.Reader, size int64, _ [16]byte) (UploadResponse, error) {
			_, _ = io.CopyN(io.Discard, body, size/2)
			return UploadResponse{VersionID: "v1"}, nil
		}}
		_, err := drainSpool(context.Background(), sp, shipper, st, nil)
		wantNotUploaded(t, sp, err)
	})
}

func TestUploadRetryReadsTheObjectFromItsStart(t *testing.T) {
	payload := testPayload(3 << 20)
	sp, st, _ := payloadBase(t, payload)
	fake := NewFakeShipper()
	failed := errors.New("the connection broke")
	tries := 0
	shipper := &streamShipper{FakeShipper: fake, upload: func(ctx context.Context, body io.Reader, size int64, sum [16]byte) (UploadResponse, error) {
		if tries++; tries == 1 {
			_, _ = io.CopyN(io.Discard, body, size/2)
			return UploadResponse{}, failed
		}
		return fake.Upload(ctx, "", body.(io.ReadSeeker), size, sum) // checks size and MD5
	}}
	if _, err := drainSpool(context.Background(), sp, shipper, st, nil); !errors.Is(err, failed) {
		t.Fatalf("first try: %v", err)
	}
	if _, err := drainSpool(context.Background(), sp, shipper, st, nil); err != nil {
		t.Fatalf("second try: %v", err)
	}
	if tries != 2 || len(sp.Pending()) != 0 {
		t.Fatalf("tries=%d pending=%d", tries, len(sp.Pending()))
	}
}

// TestUploadClosesTheSpoolFile checks the object is closed after a success,
// a failure, and a cancellation, also for a reader the transport kept.
func TestUploadClosesTheSpoolFile(t *testing.T) {
	for name, upload := range map[string]func(cancel func(), ctx context.Context, body io.Reader) (UploadResponse, error){
		"success": func(_ func(), _ context.Context, body io.Reader) (UploadResponse, error) {
			_, err := io.Copy(io.Discard, body)
			return UploadResponse{VersionID: "v1"}, err
		},
		"failure": func(func(), context.Context, io.Reader) (UploadResponse, error) {
			return UploadResponse{}, errors.New("refused")
		},
		"cancellation": func(cancel func(), ctx context.Context, body io.Reader) (UploadResponse, error) {
			buf := make([]byte, 1<<10)
			if _, err := io.ReadFull(body, buf); err != nil {
				return UploadResponse{}, err
			}
			cancel()
			if _, err := io.Copy(io.Discard, body); !errors.Is(err, context.Canceled) {
				return UploadResponse{}, errors.New("the read went on after the cancellation")
			}
			return UploadResponse{}, ctx.Err()
		},
	} {
		t.Run(name, func(t *testing.T) {
			sp, st, _ := payloadBase(t, testPayload(1<<20))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var kept io.Reader
			shipper := &streamShipper{FakeShipper: NewFakeShipper(), upload: func(ctx context.Context, body io.Reader, _ int64, _ [16]byte) (UploadResponse, error) {
				kept = body
				return upload(cancel, ctx, body)
			}}
			_, err := drainSpool(ctx, sp, shipper, st, nil)
			if name == "cancellation" && !errors.Is(err, context.Canceled) {
				t.Fatalf("drain: %v", err)
			}
			o, ok := kept.(*spoolObject)
			if !ok {
				t.Fatalf("the body is a %T", kept)
			}
			if _, err := o.f.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("the spool file is still open: %v", err)
			}
		})
	}
}
