// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/buildinfo"
)

// pairCredentialOut is `varlatch admin backup pair --installation-id <id>
// --credential-out <file>` (ADR-0040, "In the image"): the image's key mount
// is read-only, so the operator pairs anywhere the CLI runs, writes the
// credential to a new file (0600, never over another; the pending record goes
// beside it), mounts it, adds the entry this prints to the mounted
// destinations file, and redeploys.
func pairCredentialOut(r *Run, args []string, config string) error {
	const what = "varlatch admin backup pair"
	if config != "" {
		return UsageError(what + ": --credential-out pairs without an installation on this host; --config does not apply")
	}
	opts := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		opts[args[i]] = args[i+1]
	}
	id, out := opts["--installation-id"], opts["--credential-out"]
	if id == "" || out == "" {
		return UsageError(what + ": --installation-id and --credential-out go together")
	}
	endpoint := backup.DefaultHostedEndpoint
	if v, ok := opts["--endpoint"]; ok {
		o, err := backup.HTTPSOrigin(v)
		if err != nil {
			return UsageError(what + ": --endpoint is " + err.Error())
		}
		endpoint = o
	}
	name := "hosted"
	if v, ok := opts["--name"]; ok {
		name = v
	}
	store := backup.DefaultArchiveStore(endpoint)
	if v, ok := opts["--archive-store"]; ok {
		parts := strings.Split(v, ",")
		if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
			return UsageError(what + ": --archive-store is <https origin>,<region>,<bucket>")
		}
		o, err := backup.HTTPSOrigin(parts[0])
		if err != nil {
			return UsageError(what + ": --archive-store's origin is " + err.Error())
		}
		store = &backup.ArchiveStore{Endpoint: o, Region: parts[1], Bucket: parts[2]}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return Fail(what+": "+err.Error(), ExitFailure)
	}
	control, err := newHostedControl(endpoint)
	if err != nil {
		return Fail(what+": "+err.Error(), ExitFailure)
	}
	defer control.CloseIdle()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := hosted.Pair(ctx, hosted.PairOptions{
		StateDir: filepath.Dir(abs), Name: name, Endpoint: endpoint, InstallationID: id, Release: buildinfo.Version, ArchiveStore: store,
		Code: func() ([]byte, error) {
			raw, err := io.ReadAll(io.LimitReader(r.Stdin, 4<<10))
			defer clear(raw)
			if err != nil {
				return nil, err
			}
			return hosted.ReadCode(raw)
		},
		Control: control, CredentialOut: abs, Mode: 0o600, GID: -1,
	})
	if err != nil {
		return Fail(what+": "+err.Error(), ExitFailure)
	}
	entry := res.Entry
	entry.DeliveryCredentialFile = "<the mounted path of " + filepath.Base(abs) + ">"
	b, _ := json.MarshalIndent(json.RawMessage(entry.Marshal()), "", "  ")
	return r.out(fmt.Sprintf("Paired: the Delivery Credential is in %s (generation %d).\n"+
		"Mount it read-only in the container (mode 0400, owned by uid 65532), add this entry to the mounted destinations file\n"+
		"(\"additional\": true beside a bucket destination, or name it in backup_destination), and redeploy:\n\n  %q: %s\n\n"+
		"Remove the previous credential file only after the redeploy. Keep the Archive Read Key off the host.\n",
		abs, res.Generation, name, strings.ReplaceAll(string(b), "\n", "\n  ")))
}

// newHostedControl makes the hosted service's client (tests replace it).
var newHostedControl = func(endpoint string) (*hosted.Control, error) {
	return hosted.NewControl(endpoint, hosted.Options{})
}
