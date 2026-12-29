// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"context"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Installation release and remote upgrade request operations (ADR-0065,
// ADR-0076).

// InstallationRelease is GET /v1/installation/release.
func (c *Client) InstallationRelease(ctx context.Context) (any, error) {
	return c.Request(ctx, "GET", "/v1/installation/release", NoBody, nil)
}

// GetInstallationUpgradeRequest is GET /v1/installation/upgrade-request.
func (c *Client) GetInstallationUpgradeRequest(ctx context.Context) (any, error) {
	return c.Request(ctx, "GET", "/v1/installation/upgrade-request", NoBody, nil)
}

// RequestInstallationUpgrade is POST /v1/installation/upgrade-request.
// Filing an upgrade or rollback request answers STEP_UP_REQUIRED when no
// approval header is supplied, which the client's OnStepUp handles.
func (c *Client) RequestInstallationUpgrade(ctx context.Context, body jsjson.Object) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-request", body, nil)
}

// UploadPart identifies one local file to stream in a multipart offline
// release upload (`varlatch upgrade --remote --from-dir`).
type UploadPart struct {
	Name string // exact staged part name, e.g. "SHA256SUMS" or "tuf/2.root.json"
	Path string // local filesystem path
}

// UploadInstallationUpgradeRequest is POST /v1/installation/upgrade-request/upload.
// To avoid uploading release binaries twice across passkey step-up approval,
// it first sends an empty multipart request to obtain the approval (invoking
// OnStepUp), and only after approval streams parts from disk over an io.Pipe.
func (c *Client) UploadInstallationUpgradeRequest(ctx context.Context, version, requestID, sumsSHA256 string, parts []UploadPart) (any, error) {
	path := "/v1/installation/upgrade-request/upload?version=" + EncodeURIComponent(version) +
		"&requestId=" + EncodeURIComponent(requestID) +
		"&sumsSha256=" + EncodeURIComponent(sumsSHA256)

	var extra []Header
	if c.opts.Approval != "" {
		extra = append(extra, Header{ApprovalHeader, c.opts.Approval})
	}

	if hasHeader(extra, ApprovalHeader) {
		return c.sendMultipartUpload(ctx, path, parts, extra)
	}

	// Step 1: empty multipart request triggers STEP_UP_REQUIRED without sending binaries.
	v, err := c.sendMultipartUpload(ctx, path, nil, extra)
	if err == nil {
		return v, nil
	}
	approval := StepUpApproval(err)
	if approval == nil || c.opts.OnStepUp == nil {
		return nil, err
	}
	approved, hErr := c.opts.OnStepUp(approval)
	if hErr != nil {
		return nil, hErr
	}
	if !approved {
		return nil, err
	}
	id, _ := jsval.Get(approval, "id")
	extra = append(extra, Header{ApprovalHeader, id.(string)})

	// Step 2: stream the local release files with the approved Varlatch-Approval header.
	return c.sendMultipartUpload(ctx, path, parts, extra)
}

func (c *Client) sendMultipartUpload(ctx context.Context, path string, parts []UploadPart, headers []Header) (any, error) {
	if c.opts.Ready != nil {
		if err := c.opts.Ready("POST"); err != nil {
			return nil, err
		}
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	go func() {
		for _, p := range parts {
			f, err := os.Open(p.Path)
			if err != nil {
				_ = mw.Close()
				_ = pw.CloseWithError(err)
				return
			}
			fw, err := mw.CreateFormFile(p.Name, filepath.Base(p.Name))
			if err != nil {
				_ = f.Close()
				_ = mw.Close()
				_ = pw.CloseWithError(err)
				return
			}
			_, copyErr := io.Copy(fw, f)
			_ = f.Close()
			if copyErr != nil {
				_ = mw.Close()
				_ = pw.CloseWithError(copyErr)
				return
			}
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()

	var list [][2]string
	if token := c.token(); token != "" {
		list = append(list, [2]string{"Authorization", "Bearer " + token})
	}
	if c.opts.UserAgent != "" {
		list = append(list, [2]string{"User-Agent", c.opts.UserAgent})
	}
	list = append(list, [2]string{"Content-Type", contentType})
	for _, h := range headers {
		list = append(list, [2]string{h.Name, h.Value})
	}
	for i, h := range list {
		value, err := headerValue(h[0], h[1])
		if err != nil {
			_ = pr.Close()
			return nil, err
		}
		list[i][1] = value
	}
	res, err := c.transport.Do(ctx, Request{
		Method:     "POST",
		URL:        c.server + path,
		Headers:    list,
		BodyReader: pr,
	})
	_ = pr.Close()
	if err != nil {
		return nil, err
	}
	if c.opts.OnCredentialExpires != nil {
		if expiresAt, ok := res.Header(CredentialExpiresHeader); ok && expiresAt != "" {
			c.opts.OnCredentialExpires(expiresAt)
		}
	}
	return finish(res)
}

// RequestInstallationUpgradePlan is POST /v1/installation/upgrade-plan:
// several upgrades with one approval.
func (c *Client) RequestInstallationUpgradePlan(ctx context.Context, body jsjson.Object) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-plan", body, nil)
}

// CancelInstallationUpgradeRequest is POST
// /v1/installation/upgrade-request/<id>/cancel.
func (c *Client) CancelInstallationUpgradeRequest(ctx context.Context, requestID string) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-request/"+EncodeURIComponent(requestID)+"/cancel", jsjson.Object{}, nil)
}

// ConfirmInstallationUpgradeRequest is POST
// /v1/installation/upgrade-request/<id>/confirm. Submits the second passkey
// step-up approval for an irreversible container upgrade once its pre-flight
// backup has succeeded (ADR-0076 Decisions 4 & 6).
func (c *Client) ConfirmInstallationUpgradeRequest(ctx context.Context, requestID string) (any, error) {
	return c.Request(ctx, "POST", "/v1/installation/upgrade-request/"+EncodeURIComponent(requestID)+"/confirm", jsjson.Object{}, nil)
}
