// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/replica"
)

var errSelfCheckChainMissing = errors.New("replication: cloud did not list the confirmed chain through its local tip")

// VerifyRemoteReplica rebuilds the exact locally confirmed tip in a private
// directory. The caller owns the directory and checks available space first.
func (h *HTTPShipper) VerifyRemoteReplica(ctx context.Context, tip ChainState, bek backup.BEK, workDir string) error {
	control, cred, err := h.clientAndCred("")
	if err != nil {
		return err
	}
	if idle, ok := control.Control.(interface{ CloseIdleConnections() }); ok {
		defer idle.CloseIdleConnections()
	}
	rb, err := replica.NewRebuilder(bek, filepath.Join(workDir, "selfcheck.db"), workDir, replica.RebuildOptions{
		Inspector: SQLiteTipInspector{Context: ctx, InstallationID: h.opts.InstallationID},
	})
	if err != nil {
		return err
	}
	defer rb.Close()

	var next uint64
	remaining := tip.ChainSegPaddedBytes
	for cursor := ""; next <= tip.LastSeq; {
		list, err := control.List(ctx, cred.ReplicationCredential, 100, cursor)
		if err != nil {
			return err
		}
		before := next
		for _, chain := range list.Chains {
			if chain.ChainID != tip.ChainID || chain.Status != "open" {
				continue
			}
			for _, object := range chain.Objects {
				if next > tip.LastSeq {
					break
				}
				if object.Seq != next {
					return errSelfCheckChainMissing
				}
				if next == 0 {
					if object.PaddedBytes != tip.BasePaddedBytes {
						return fmt.Errorf("%w: listed base size differs from the local base", replica.ErrIntegrity)
					}
				} else {
					if object.PaddedBytes > remaining || object.PaddedBytes > replica.MaxSegmentObjectBytes {
						return fmt.Errorf("%w: listed segment exceeds the local chain budget", replica.ErrIntegrity)
					}
					remaining -= object.PaddedBytes
				}
				if err := h.applyRemoteReplicaObject(ctx, control, cred, tip.ChainID, object, workDir, rb); err != nil {
					return err
				}
				next++
			}
		}
		if next <= tip.LastSeq && (next == before || list.NextCursor == "" || list.NextCursor == cursor) {
			return errSelfCheckChainMissing
		}
		cursor = list.NextCursor
	}
	result, err := rb.Finalize()
	if err != nil {
		return err
	}
	if remaining != 0 || !result.Published || result.Stopped != nil || result.Tip.ChainID != tip.ChainID ||
		result.Tip.LastSeq != tip.LastSeq || result.Tip.StateDigest != tip.LastStateDigest ||
		result.Tip.WireSHA256 != tip.LastWireSHA256 || result.Tip.AuditPosition != tip.LastAuditPosition {
		return fmt.Errorf("%w: rebuilt replica tip differs from the confirmed local tip", replica.ErrIntegrity)
	}
	return nil
}

func (h *HTTPShipper) applyRemoteReplicaObject(ctx context.Context, control *replica.Client, cred ReplicaCredentialFile, chain replica.ChainID, object replica.ListedObject, workDir string, rb *replica.Rebuilder) error {
	response, err := control.RequestListedDownload(ctx, cred.ReplicationCredential, chain, object)
	if err != nil {
		return err
	}
	target, err := url.Parse(response.DownloadURL)
	if err != nil || target.Hostname() == "" {
		return fmt.Errorf("%w: invalid replica download target", replica.ErrIntegrity)
	}
	client, active, err := h.clientAndCred(target.Hostname())
	if err != nil {
		return err
	}
	if idle, ok := client.Storage.(interface{ CloseIdleConnections() }); ok {
		defer idle.CloseIdleConnections()
	}
	if active.BoundTo(cred.Endpoint, cred.InstallationRef, cred.BackupGeneration) != nil {
		return errors.New("replication: pairing changed during the self-check")
	}
	file, err := os.CreateTemp(workDir, "object-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := client.DownloadTo(ctx, response.DownloadURL, file, object.PaddedBytes, object.SHA256, object.ContentMD5); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if object.Seq == 0 {
		_, err := rb.ApplyBase(file, object.PaddedBytes)
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, object.PaddedBytes))
	if err != nil {
		return err
	}
	_, err = rb.ApplySegment(raw)
	return err
}
