// SPDX-License-Identifier: AGPL-3.0-or-later

package outbound

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/varlatch/varlatch/go/lib/replica"
	"github.com/varlatch/varlatch/go/lib/replica/test/fakecloud"
)

func TestReplicaTransportsGuards(t *testing.T) {
	payload := []byte("replica-transport-test-payload")
	md5Sum := md5.Sum(payload)
	md5B64 := base64.StdEncoding.EncodeToString(md5Sum[:])

	hits := 0
	var gotAuth, gotCookie string
	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
		case "/put":
			if r.Header.Get("Content-MD5") != md5B64 {
				http.Error(w, "bad md5", http.StatusBadRequest)
				return
			}
			w.Header().Set("x-amz-version-id", "v-ok-1")
			w.WriteHeader(http.StatusOK)
		case "/get":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer storageSrv.Close()

	u, err := url.Parse(storageSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	allowExact := "127.0.0.1/32:" + u.Port()
	roots := storageSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	// 1. Redirect refused on BOTH control and storage clients.
	ctrl := ReplicaControlClient(ReplicaOptions{RootCAs: roots, Timeout: 5 * time.Second})
	resp, err := ctrl.Get(storageSrv.URL + "/redirect")
	if err != nil {
		t.Fatalf("control GET /redirect: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("control followed redirect: status=%d, want 307", resp.StatusCode)
	}

	stAllowed, err := ReplicaStorageClient(ReplicaOptions{StorageAllow: allowExact, AllowedHost: u.Hostname(), RootCAs: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ReplicaStorageClient: %v", err)
	}
	resp, err = stAllowed.Get(storageSrv.URL + "/redirect")
	if err != nil {
		t.Fatalf("storage GET /redirect: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("storage followed redirect: status=%d, want 307", resp.StatusCode)
	}

	// 2. Empty AllowedHost refused, and wrong host / disallowed loopback refused.
	if _, err := ReplicaStorageClient(ReplicaOptions{StorageAllow: allowExact, RootCAs: roots}); err == nil {
		t.Fatal("ReplicaStorageClient with empty AllowedHost unexpectedly succeeded")
	}
	if _, err := ReplicaStorageClient(ReplicaOptions{Check: func(string, int, netip.Addr) error { return nil }, RootCAs: roots}); err == nil {
		t.Fatal("ReplicaStorageClient with empty AllowedHost and custom Check unexpectedly succeeded")
	}
	hitsBefore := hits
	stNoAllow, err := ReplicaStorageClient(ReplicaOptions{StorageAllow: "", AllowedHost: u.Hostname(), RootCAs: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ReplicaStorageClient empty allow: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPut, storageSrv.URL+"/put", bytes.NewReader(payload))
	req.Header.Set("Content-MD5", md5B64)
	if r, err := stNoAllow.Do(req); err == nil {
		r.Body.Close()
		t.Fatal("storage PUT to disallowed loopback IP unexpectedly succeeded")
	}
	if hits != hitsBefore {
		t.Fatalf("disallowed IP reached server (%d hits)", hits-hitsBefore)
	}

	stWrongHost, err := ReplicaStorageClient(ReplicaOptions{StorageAllow: allowExact, AllowedHost: "other.storage.test", RootCAs: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("ReplicaStorageClient wrong host: %v", err)
	}
	req, _ = http.NewRequest(http.MethodPut, storageSrv.URL+"/put", bytes.NewReader(payload))
	req.Header.Set("Content-MD5", md5B64)
	if r, err := stWrongHost.Do(req); err == nil {
		r.Body.Close()
		t.Fatal("storage PUT to wrong AllowedHost unexpectedly succeeded")
	}
	// Public non-pinned host is refused before any dial.
	reqPub, _ := http.NewRequest(http.MethodPut, "https://evil.example/obj?X-Amz-Signature=secret", bytes.NewReader(payload))
	reqPub.Header.Set("Content-MD5", md5B64)
	if r, err := stWrongHost.Do(reqPub); err == nil {
		r.Body.Close()
		t.Fatal("storage PUT to non-pinned public host unexpectedly succeeded")
	}
	if hits != hitsBefore {
		t.Fatalf("wrong AllowedHost reached server (%d hits)", hits-hitsBefore)
	}

	// Custom dialer Check callback also blocks disallowed IPs.
	stCustomCheck, err := ReplicaStorageClient(ReplicaOptions{
		AllowedHost: u.Hostname(),
		Check:       func(string, int, netip.Addr) error { return errors.New("denied") },
		RootCAs:     roots, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ReplicaStorageClient custom check: %v", err)
	}
	if r, err := stCustomCheck.Get(storageSrv.URL + "/get"); err == nil {
		r.Body.Close()
		t.Fatal("storage GET with failing Check unexpectedly succeeded")
	}

	// 3. Authorization and Cookie headers forbidden on storage PUT and GET.
	hitsBefore = hits
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		for _, hdr := range [][2]string{{"Authorization", "Bearer vlrc_secret"}, {"Cookie", "sid=secret"}} {
			var body *bytes.Reader
			if method == http.MethodPut {
				body = bytes.NewReader(payload)
			} else {
				body = bytes.NewReader(nil)
			}
			r, _ := http.NewRequest(method, storageSrv.URL+"/put", body)
			if method == http.MethodPut {
				r.Header.Set("Content-MD5", md5B64)
			}
			r.Header.Set(hdr[0], hdr[1])
			if res, err := stAllowed.Do(r); err == nil {
				res.Body.Close()
				t.Fatalf("storage %s with %s unexpectedly succeeded", method, hdr[0])
			}
		}
	}
	if hits != hitsBefore {
		t.Fatalf("auth/cookie storage request reached server (%d hits)", hits-hitsBefore)
	}

	// 4. Storage PUT requires valid Content-MD5.
	hitsBefore = hits
	for _, bad := range []string{"", "not-base64", "short=="} {
		r, _ := http.NewRequest(http.MethodPut, storageSrv.URL+"/put", bytes.NewReader(payload))
		if bad != "" {
			r.Header.Set("Content-MD5", bad)
		}
		if res, err := stAllowed.Do(r); err == nil {
			res.Body.Close()
			t.Fatalf("storage PUT with Content-MD5=%q unexpectedly succeeded", bad)
		}
	}
	if hits != hitsBefore {
		t.Fatalf("missing/bad Content-MD5 PUT reached server (%d hits)", hits-hitsBefore)
	}

	// 5. Non-HTTPS and userinfo refused on both control and storage.
	for _, badURL := range []string{"http://127.0.0.1:" + u.Port() + "/get", "https://user:pass@127.0.0.1:" + u.Port() + "/get"} {
		if res, err := ctrl.Get(badURL); err == nil {
			res.Body.Close()
			t.Fatalf("control accepted %q", badURL)
		}
		if res, err := stAllowed.Get(badURL); err == nil {
			res.Body.Close()
			t.Fatalf("storage accepted %q", badURL)
		}
	}

	// 6. Valid storage PUT & GET succeed with zero auth/cookie headers.
	r, _ := http.NewRequest(http.MethodPut, storageSrv.URL+"/put", bytes.NewReader(payload))
	r.Header.Set("Content-MD5", md5B64)
	res, err := stAllowed.Do(r)
	if err != nil {
		t.Fatalf("valid storage PUT failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || gotAuth != "" || gotCookie != "" {
		t.Fatalf("valid storage PUT: status=%d auth=%q cookie=%q", res.StatusCode, gotAuth, gotCookie)
	}
}

func TestReplicaClientWithOutboundTransportsEndToEnd(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	fc := fakecloud.New(t0)
	srv := httptest.NewTLSServer(fc)
	defer srv.Close()
	fc.SetBaseURL(srv.URL)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	ctrl := ReplicaControlClient(ReplicaOptions{RootCAs: roots, Timeout: 5 * time.Second})
	stor, err := ReplicaStorageClient(ReplicaOptions{
		StorageAllow: "127.0.0.1/32:" + u.Port(),
		AllowedHost:  u.Hostname(),
		RootCAs:      roots,
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ReplicaStorageClient: %v", err)
	}

	cl, err := replica.NewClient(replica.Client{
		Endpoint: srv.URL,
		Control:  ctrl,
		Storage:  stor,
		Now:      func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	enr, err := cl.Enrol(ctx, fc.DeliveryCred(), fc.InstallationID())
	if err != nil {
		t.Fatalf("Enrol: %v", err)
	}
	cid := fakecloud.DeterministicChainID("E2E")
	body := fakecloud.DeterministicPayload("sha256:E2E0")
	sz, sha, md5B64 := fakecloud.PayloadMeta(body)

	iss, err := cl.IssueObject(ctx, enr.ReplicationCredential, replica.IssueObjectRequest{
		InstallationID: fc.InstallationID(), ChainID: cid, Kind: "base", Seq: 0,
		PaddedBytes: sz, SHA256: sha, ContentMD5: md5B64,
	})
	if err != nil {
		t.Fatalf("IssueObject: %v", err)
	}
	vid, err := cl.UploadObject(ctx, iss.UploadURL, iss.UploadHeaders, bytes.NewReader(body), sz, md5B64)
	if err != nil {
		t.Fatalf("UploadObject: %v", err)
	}
	if _, err := cl.RecordObject(ctx, enr.ReplicationCredential, replica.RecordObjectRequest{
		InstallationID: fc.InstallationID(),
		EmbeddedRecord: replica.EmbeddedRecord{ChainID: cid, Seq: 0, SHA256: sha, VersionID: vid},
	}); err != nil {
		t.Fatalf("RecordObject: %v", err)
	}
	list, err := cl.List(ctx, enr.ReplicationCredential, 10, "")
	if err != nil || len(list.Chains) != 1 || len(list.Chains[0].Objects) != 1 {
		t.Fatalf("List: %+v err=%v", list, err)
	}
	dl, err := cl.DownloadObject(ctx, fc.DownloadToken(), replica.DownloadObjectRequest{ChainID: cid, Seq: 0})
	if err != nil {
		t.Fatalf("DownloadObject: %v", err)
	}
	var out bytes.Buffer
	if err := cl.DownloadTo(ctx, dl.DownloadURL, &out, dl.PaddedBytes, dl.SHA256, dl.ContentMD5); err != nil {
		t.Fatalf("DownloadTo: %v", err)
	}
	if !bytes.Equal(out.Bytes(), body) {
		t.Fatal("downloaded payload mismatch")
	}
	if fc.StorageAuthRejections() != 0 {
		t.Fatalf("storage saw %d auth header rejections", fc.StorageAuthRejections())
	}

	// Redirect from storage URL refused end-to-end by UploadObject.
	fc.BeforeHandle = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/storage/") {
			http.Redirect(w, r, srv.URL+"/elsewhere", http.StatusFound)
			return true
		}
		return false
	}
	_, err = cl.UploadObject(ctx, iss.UploadURL, iss.UploadHeaders, bytes.NewReader(body), sz, md5B64)
	var we *replica.WireError
	if !errors.As(err, &we) || we.Status != http.StatusFound || we.Reason != "redirect refused" {
		t.Fatalf("UploadObject on redirect: got err=%v, want 302 redirect refused", err)
	}
}
