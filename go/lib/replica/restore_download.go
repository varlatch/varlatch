// SPDX-License-Identifier: Apache-2.0

package replica

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
)

const restoreParallelDownloads = 4

// ErrRestoreDownloadSpace means the caller's ciphertext budget was exhausted.
var ErrRestoreDownloadSpace = errors.New("replica: insufficient scratch space for the listed copy")

// RestoreStorage supplies a storage transport restricted to the given host.
// The factory is called concurrently. Transports must apply the caller's
// outbound address policy and reject redirects.
type RestoreStorage func(host string) (HTTPDoer, error)

// DownloadRestorePrefix stages a contiguous prefix in a new private directory
// owned by the caller. budget is the bytes available for ciphertext after the
// caller has reserved space for the rebuild. Objects are staged in order in
// batches, with at most four requests in flight. A later bad object leaves
// only the successfully downloaded prefix for verification.
func (c *Client) DownloadRestorePrefix(ctx context.Context, token string, chain ListedChain, through uint64, dir string, budget int64, storage RestoreStorage) (*DirObjectSource, *PrefixStop, error) {
	if storage == nil {
		return nil, nil, fmt.Errorf("%w: missing restore storage transport", ErrFormat)
	}
	control := *c
	control.OnDate = nil
	return StageRestorePrefix(ctx, chain, through, dir, budget, func(ctx context.Context, object ListedObject, path string) error {
		return control.stageRestoreObject(ctx, token, chain.ChainID, object, path, storage)
	})
}

// StageRestorePrefix downloads a bounded, contiguous prefix. Fetch must
// publish the requested ciphertext as a new file at path only on success.
// It may be called concurrently. The caller still authenticates the staged
// objects during rebuild and owns the private directory's cleanup.
func StageRestorePrefix(ctx context.Context, chain ListedChain, through uint64, dir string, budget int64, fetch func(ctx context.Context, object ListedObject, path string) error) (*DirObjectSource, *PrefixStop, error) {
	if fetch == nil || chain.ChainID.IsZero() {
		return nil, nil, fmt.Errorf("%w: missing restore chain or downloader", ErrFormat)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) != 0 {
		return nil, nil, errors.New("replica: restore download directory is not empty")
	}
	objects := chain.Objects
	var stopped *PrefixStop
	for index, object := range objects {
		seq := uint64(index)
		if seq > through {
			objects = objects[:index]
			break
		}
		if object.Seq != seq {
			stopped = &PrefixStop{Seq: seq, Err: ErrSequenceOrder}
			objects = objects[:index]
			break
		}
		if object.PaddedBytes < 1 || object.PaddedBytes > MaxObjectBytes ||
			(seq > 0 && object.PaddedBytes > MaxSegmentObjectBytes) {
			stopped = &PrefixStop{Seq: seq, Err: ErrSize}
			objects = objects[:index]
			break
		}
		if object.PaddedBytes > budget {
			return nil, nil, ErrRestoreDownloadSpace
		}
		budget -= object.PaddedBytes
	}
	if len(objects) == 0 {
		if stopped == nil {
			stopped = &PrefixStop{Seq: 0, Err: ErrSequenceOrder}
		}
		return nil, stopped, fmt.Errorf("replica: restore listing has no usable base: %w", stopped.Err)
	}
	if next := uint64(len(objects)); stopped == nil && next <= through {
		stopped = &PrefixStop{Seq: next, Err: ErrSequenceOrder}
	}
	for start := 0; start < len(objects); start += restoreParallelDownloads {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		batch := objects[start:min(start+restoreParallelDownloads, len(objects))]
		var failures [restoreParallelDownloads]error
		var jobs sync.WaitGroup
		for i, object := range batch {
			jobs.Go(func() {
				failures[i] = fetch(ctx, object, restoreObjectPath(dir, object.Seq))
			})
		}
		jobs.Wait()
		if err := ctx.Err(); err != nil {
			return nil, nil, errors.Join(err, discardRestoreBatch(dir, batch))
		}
		for i, err := range failures[:len(batch)] {
			if err == nil {
				continue
			}
			if cleanupErr := discardRestoreBatch(dir, batch[i:]); cleanupErr != nil {
				return nil, nil, errors.Join(err, cleanupErr)
			}
			stop := &PrefixStop{Seq: batch[i].Seq, Err: err}
			if stop.Seq == 0 {
				return nil, stop, err
			}
			prefix, sourceErr := NewDirObjectSource(dir)
			return prefix, stop, sourceErr
		}
	}
	prefix, err := NewDirObjectSource(dir)
	return prefix, stopped, err
}

func discardRestoreBatch(dir string, batch []ListedObject) error {
	var cleanupErr error
	for _, object := range batch {
		if err := os.Remove(restoreObjectPath(dir, object.Seq)); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	return cleanupErr
}

func restoreObjectPath(dir string, seq uint64) string {
	if seq == 0 {
		return filepath.Join(dir, "b.vltrep")
	}
	return filepath.Join(dir, fmt.Sprintf("%010d.vltrep", seq))
}

func (c *Client) stageRestoreObject(ctx context.Context, token string, chain ChainID, object ListedObject, path string, storage RestoreStorage) error {
	download, err := c.RequestListedDownload(ctx, token, chain, object)
	if err != nil {
		return err
	}
	endpoint, err := url.Parse(download.DownloadURL)
	if err != nil {
		return fmt.Errorf("%w: invalid replica storage endpoint", ErrFormat)
	}
	transport, err := storage(endpoint.Hostname())
	if err != nil {
		return errors.New("replica: storage endpoint was refused")
	}
	if idle, ok := transport.(interface{ CloseIdleConnections() }); ok {
		defer idle.CloseIdleConnections()
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".replica-download-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	copy := *c
	copy.Storage = transport
	err = copy.downloadTo(ctx, download.DownloadURL, file, object.PaddedBytes, object.SHA256, object.ContentMD5, object.VersionID)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Link(file.Name(), path)
}
