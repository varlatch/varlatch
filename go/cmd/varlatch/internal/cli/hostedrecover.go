// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// Recovery from the hosted backup service on a bare machine (ADR-0040,
// "Restore on a bare machine"): no installation, no destination and no
// credential on the host, only what the operator gives:
//
//	varlatch admin backup list (--download-token-file <f> | --read-key-file <f>) [--endpoint <https origin>] [--archive-store <origin>,<region>,<bucket>] [--storage-allow <cidr>,...] [--json]
//	varlatch admin backup download --archive <id> --out <file> (--download-token-file <f> | --read-key-file <f>) [--endpoint ...] [--archive-store ...] [--storage-allow ...]
//
// The credential's file is a regular file, or "-" for standard input.
//
// then `varlatch setup --restore <file> --root-kek-file <f> --backup-key-file
// <f>` as for any archive. With a Download Token, the service's listing is
// followed page by page (byte-bounded pages) and the download is checked
// against the listing's size and SHA-256; with the Archive Read Key, the one
// locked version is taken, in the archive store the operator pins
// (--archive-store; the release's built-in one, if any, for the default
// endpoint), and the key must be for it. Every download is
// bounded (lib/backup/hosted/fetch.go) and written to a new file. Storage and
// provider connections go to public addresses only, by varlatchd's address
// classes; --storage-allow opens CIDR prefixes for a lab service as
// outbound_allow's CIDR entries do (a loopback or other host-only address
// only by a prefix inside its own range, never an unspecified, multicast or
// reserved one).

// defaultArchiveStore is the archive store the release carries for
// backup.DefaultHostedEndpoint (as varlatchd's): nil in a release
// that carries none, and --archive-store is then needed with an Archive Read
// Key.
var defaultArchiveStore *backup.ArchiveStore

// recoverTune adjusts a retrieval's transports (tests: their TLS roots).
var recoverTune = func(*hosted.Retrieval) {}

// recoverOptions are list's and download's options.
type recoverOptions struct {
	endpoint     string
	tokenFile    string
	keyFile      string
	archiveStore *backup.ArchiveStore
	allow        string
	json         bool
	archive      string
	out          string
}

const recoverUsage = `Usage:
  varlatch admin backup list (--download-token-file <file> | --read-key-file <file>) [--endpoint <https origin>]
                             [--archive-store <origin>,<region>,<bucket>] [--storage-allow <cidr>,...] [--json]
  varlatch admin backup download --archive <id> --out <file> (--download-token-file <file> | --read-key-file <file>)
                             [--endpoint <https origin>] [--archive-store <origin>,<region>,<bucket>] [--storage-allow <cidr>,...]
               (recovery on a bare machine from the hosted backup service; then varlatch setup --restore <file> ...;
                the credential's <file> is a regular file, or - for standard input)`

func parseRecover(verb string, args []string) (recoverOptions, error) {
	o := recoverOptions{endpoint: backup.DefaultHostedEndpoint}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if seen[a] {
			return o, fmt.Errorf("%s given twice", a)
		}
		seen[a] = true
		if a == "--json" && verb == "list" {
			o.json = true
			continue
		}
		if i+1 >= len(args) || args[i+1] == "" {
			return o, fmt.Errorf("%s needs a value", shownArgument(a))
		}
		v := args[i+1]
		i++
		switch a {
		case "--endpoint":
			origin, err := backup.HTTPSOrigin(v)
			if err != nil {
				return o, fmt.Errorf("--endpoint is %v", err)
			}
			o.endpoint = origin
		case "--download-token-file":
			o.tokenFile = v
		case "--read-key-file":
			o.keyFile = v
		case "--archive-store":
			parts := strings.Split(v, ",")
			if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
				return o, fmt.Errorf("--archive-store is <https origin>,<region>,<bucket>")
			}
			origin, err := backup.HTTPSOrigin(parts[0])
			if err != nil {
				return o, fmt.Errorf("--archive-store's origin is %v", err)
			}
			o.archiveStore = &backup.ArchiveStore{Endpoint: origin, Region: parts[1], Bucket: parts[2]}
		case "--storage-allow":
			if _, err := hosted.ParseAllowPrefixes(v); err != nil {
				return o, fmt.Errorf("--storage-allow: %v", err)
			}
			o.allow = v
		case "--archive":
			if verb != "download" {
				return o, fmt.Errorf("unknown option %s", shownArgument(a))
			}
			o.archive = v
		case "--out":
			if verb != "download" {
				return o, fmt.Errorf("unknown option %s", shownArgument(a))
			}
			o.out = v
		default:
			return o, fmt.Errorf("unknown option %s", shownArgument(a))
		}
	}
	switch {
	case (o.tokenFile == "") == (o.keyFile == ""):
		return o, fmt.Errorf("give one of --download-token-file and --read-key-file")
	case o.tokenFile != "" && o.archiveStore != nil:
		return o, fmt.Errorf("--archive-store goes with --read-key-file")
	case verb == "download" && (o.archive == "" || o.out == ""):
		return o, fmt.Errorf("download needs --archive <id> and --out <file>")
	}
	return o, nil
}

// recoverCommand is `varlatch admin backup list|download`.
func recoverCommand(r *Run, verb string, args []string) error {
	what := "varlatch admin backup " + verb
	o, err := parseRecover(verb, args)
	if err != nil {
		return UsageErrorWithUsage(what+": "+err.Error(), "\n"+recoverUsage)
	}
	allow, _ := hosted.ParseAllowPrefixes(o.allow)
	ret := hosted.Retrieval{Storage: hosted.StorageOptions{Check: hosted.PublicCheck(allow)}}
	file, kind := o.tokenFile, "token"
	if o.keyFile != "" {
		file, kind = o.keyFile, "key"
	}
	raw, err := readRecoverSecret(r, file)
	if file == "-" {
		file = "standard input"
	}
	if err != nil {
		return Fail(what+": cannot read "+file+": "+err.Error(), ExitFailure)
	}
	cred, err := hosted.ParseReadCredential(kind, raw)
	clear(raw)
	if err != nil {
		return Fail(what+": "+file+": "+err.Error(), ExitUsage)
	}
	ret.Credential = cred
	recoverTune(&ret)
	if cred.Key != nil {
		store := o.archiveStore
		if store == nil && o.endpoint == backup.DefaultHostedEndpoint {
			store = defaultArchiveStore
		}
		if store == nil {
			return UsageErrorWithUsage(what+": an Archive Read Key needs the archive store it reads: give --archive-store <origin>,<region>,<bucket> (the portal shows it)", "\n"+recoverUsage)
		}
		if err := cred.Key.Match(*store, cred.Key.Slot, ""); err != nil {
			return Fail(what+": "+err.Error()+"; no call was made", ExitFailure)
		}
		ret.Store, ret.InstallationRef = store, cred.Key.Slot
	} else {
		ctl, err := newHostedControl(o.endpoint)
		if err != nil {
			return Fail(what+": "+err.Error(), ExitFailure)
		}
		defer ctl.CloseIdle()
		ret.Control = ctl
	}
	ctx := context.Background()
	if verb == "list" {
		return recoverList(r, what, ret, o)
	}
	out, err := filepath.Abs(o.out)
	if err != nil {
		return Fail(what+": "+err.Error(), ExitFailure)
	}
	got, err := hosted.RetrieveBare(ctx, ret, o.archive, out)
	if err != nil {
		return Fail(what+": "+err.Error(), ExitFailure)
	}
	check := "its SHA-256 is the one the service listed"
	if cred.Key != nil {
		check = "the one locked version; its seal is checked when it is opened"
	}
	return r.out(fmt.Sprintf("Downloaded the archive %s (version %s, %d bytes, SHA-256 %s) to %s: %s.\n"+
		"Restore it with: sudo varlatch setup --restore %s --root-kek-file <file> --backup-key-file <file>\n",
		o.archive, hosted.Display(got.VersionID, 400), got.Size, got.SHA256, out, check, out))
}

// readRecoverSecret reads the read credential: "-" is standard input, read
// once and bounded as a file is (piped input, such as a process substitution,
// is given that way); any other name is a regular file
// (hosted.ReadSecretFile).
func readRecoverSecret(r *Run, file string) ([]byte, error) {
	if file != "-" {
		return hosted.ReadSecretFile(file)
	}
	if r.Stdin == nil {
		return nil, errors.New("there is no standard input")
	}
	return hosted.ReadSecret(r.Stdin)
}

// listedArchive is one line of the listing.
type listedArchive struct {
	ArchiveID   string `json:"archiveId"`
	VersionID   string `json:"versionId"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256,omitempty"`
	DeliveredAt string `json:"deliveredAt,omitempty"`
	RetainUntil string `json:"retainUntil"`
	// Reported is the installation's own claim (display only, D1).
	CreatedAt string `json:"reportedCreatedAt,omitempty"`
	Release   string `json:"reportedRelease,omitempty"`
}

func recoverList(r *Run, what string, ret hosted.Retrieval, o recoverOptions) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var list []listedArchive
	skipped := 0
	if ret.Credential.Key != nil {
		p, err := hosted.NewProvider(*ret.Store, ret.Credential.Key, ret.InstallationRef, "", hosted.ProviderOptions{Storage: ret.Storage})
		if err != nil {
			return Fail(what+": "+err.Error(), ExitFailure)
		}
		versions, n, err := p.List(ctx)
		if err != nil {
			return Fail(what+": "+err.Error(), ExitFailure)
		}
		skipped = n
		for _, v := range versions {
			list = append(list, listedArchive{ArchiveID: v.ArchiveID, VersionID: hosted.Display(v.VersionID, 400), Size: v.Size, RetainUntil: hosted.FormatTimestamp(v.RetainUntil)})
		}
	} else {
		entries, err := ret.Control.List(ctx, string(ret.Credential.Token))
		if err != nil {
			return Fail(what+": "+hosted.ReadFailure(err).Error(), ExitFailure)
		}
		for _, e := range entries {
			l := listedArchive{ArchiveID: e.ArchiveID, VersionID: hosted.Display(e.VersionID, 400), Size: e.Size, SHA256: e.SHA256, DeliveredAt: e.DeliveredAt, RetainUntil: e.RetainUntil}
			if e.Reported != nil {
				l.CreatedAt, l.Release = e.Reported.CreatedAt, e.Reported.Release
			}
			list = append(list, l)
		}
	}
	if o.json {
		items := []any{}
		for _, l := range list {
			o := jsjson.Object{}.Set("archiveId", l.ArchiveID).Set("versionId", l.VersionID).Set("size", float64(l.Size))
			if l.SHA256 != "" {
				o = o.Set("sha256", l.SHA256)
			}
			if l.DeliveredAt != "" {
				o = o.Set("deliveredAt", l.DeliveredAt)
			}
			o = o.Set("retainUntil", l.RetainUntil)
			if l.Release != "" {
				o = o.Set("reportedCreatedAt", l.CreatedAt).Set("reportedRelease", l.Release)
			}
			items = append(items, o)
		}
		if err := r.printJSON(jsjson.Object{}.Set("archives", items).Set("skipped", float64(skipped))); err != nil {
			return Fail(what+": "+err.Error(), ExitFailure)
		}
		return nil
	}
	var b strings.Builder
	if len(list) == 0 {
		b.WriteString("No archive is listed: this credential may be for another installation, or its archives expired or are held.\n")
	}
	for _, l := range list {
		b.WriteString(l.ArchiveID + "  " + strconv.FormatInt(l.Size, 10) + " bytes  locked until " + l.RetainUntil)
		if l.DeliveredAt != "" {
			b.WriteString("  delivered " + l.DeliveredAt)
		}
		if l.Release != "" {
			b.WriteString("  (reported: " + l.Release + ", made " + l.CreatedAt + ")")
		}
		b.WriteString("\n")
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "%d archives have no single locked version and are not listed.\n", skipped)
	}
	return r.out(b.String())
}
