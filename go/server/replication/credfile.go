// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
)

const (
	CredentialFileName = "replica-credential.json"
	maxCredFileBytes   = 4 << 10
)

var (
	ErrCredentialMissing   = errors.New("the Replication Credential file is missing: run sudo varlatch admin replication enable")
	ErrCredentialFile      = errors.New("the Replication Credential file is not valid: run sudo varlatch admin replication enable")
	ErrCredentialMismatch  = errors.New("the Replication Credential file is for another destination or generation: run sudo varlatch admin replication enable")
	ErrCredentialMode      = errors.New("the Replication Credential file has unsafe permissions")
	ErrCredentialInDataDir = errors.New("the Replication Credential file must not be inside the data directory")
	TrustedUID             = clouddir.OwnerUID
	replicaCredRe          = regexp.MustCompile(`^vlrc_[A-Za-z0-9_-]{43}$`)
	credFileKeys           = map[string]bool{"replicationCredential": true, "endpoint": true, "installationRef": true, "backupGeneration": true, "enrolledAt": true}
)

func rootOwned(uid int) bool { return uid == 0 || uid == TrustedUID() }

type ReplicaCredentialFile struct {
	ReplicationCredential string `json:"replicationCredential"`
	Endpoint              string `json:"endpoint"`
	InstallationRef       string `json:"installationRef"`
	BackupGeneration      int64  `json:"backupGeneration"`
	EnrolledAt            string `json:"enrolledAt"`
}

func ParseCredentialFile(raw []byte) (c ReplicaCredentialFile, err error) {
	td, seen := json.NewDecoder(bytes.NewReader(raw)), map[string]bool{}
	if tok, e := td.Token(); !utf8.Valid(raw) || len(raw) == 0 || len(raw) > maxCredFileBytes || e != nil || tok != json.Delim('{') {
		return c, ErrCredentialFile
	}
	for td.More() {
		kt, e1 := td.Token()
		vt, e2 := td.Token()
		k, ok := kt.(string)
		if _, d := vt.(json.Delim); e1 != nil || e2 != nil || !ok || !credFileKeys[k] || seen[k] || vt == nil || d {
			return c, ErrCredentialFile
		}
		seen[k] = true
	}
	end, e1 := td.Token()
	_, e2 := td.Token()
	if e1 != nil || end != json.Delim('}') || e2 != io.EOF || len(seen) != 5 || backup.DecodeExact(raw, &c) != nil {
		return ReplicaCredentialFile{}, ErrCredentialFile
	}
	_, e3 := backup.HTTPSOrigin(c.Endpoint)
	_, e4 := time.Parse(time.RFC3339Nano, c.EnrolledAt)
	if e3 != nil || e4 != nil || c.BackupGeneration < 1 || !replicaCredRe.MatchString(c.ReplicationCredential) || !backup.ValidInstallationRef(c.InstallationRef) || !strings.HasSuffix(c.EnrolledAt, "Z") {
		return ReplicaCredentialFile{}, ErrCredentialFile
	}
	return c, nil
}
func (c ReplicaCredentialFile) BoundToOriginRef(endpoint, installationRef string) bool {
	w, e1 := backup.HTTPSOrigin(endpoint)
	g, e2 := backup.HTTPSOrigin(c.Endpoint)
	return e1 == nil && e2 == nil && w == g && c.InstallationRef == installationRef
}
func (c ReplicaCredentialFile) BoundTo(endpoint, installationRef string, backupGeneration int64) error {
	if !c.BoundToOriginRef(endpoint, installationRef) || backupGeneration < 1 || c.BackupGeneration != backupGeneration {
		return ErrCredentialMismatch
	}
	return nil
}
func WithinDir(dir, path string) bool {
	a, e1 := filepath.Abs(dir)
	b, e2 := filepath.Abs(path)
	rel, e3 := filepath.Rel(a, b)
	return dir != "" && path != "" && e1 == nil && e2 == nil && e3 == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
func CredentialModeProblem(path string, info fs.FileInfo, serviceGID int) string {
	return strings.Replace(backup.CredentialsModeProblem(path, info, serviceGID), "the bucket key file", "the Replication Credential file", 1)
}
func ReadCredentialFile(path, dataDir string, serviceGID int) (c ReplicaCredentialFile, modeProb string, err error) {
	if WithinDir(dataDir, path) {
		return c, "", ErrCredentialInDataDir
	}
	raw, info, err := readRootFile(path, maxCredFileBytes)
	defer clear(raw)
	if err != nil || raw == nil {
		return c, "", cmp.Or(err, ErrCredentialMissing)
	}
	c, err = ParseCredentialFile(raw)
	return c, CredentialModeProblem(path, info, serviceGID), err
}
func InstallCredentialFile(configDir, dataDir string, c ReplicaCredentialFile, mode fs.FileMode, uid, gid int) (string, error) {
	if configDir == "" || WithinDir(dataDir, filepath.Join(configDir, CredentialFileName)) {
		return "", ErrCredentialInDataDir
	}
	b, err := json.Marshal(c)
	defer clear(b)
	if err != nil || func() bool { _, e := ParseCredentialFile(b); return e != nil }() {
		return "", ErrCredentialFile
	}
	d, err := backup.OpenTrusted(configDir)
	if err != nil {
		return "", fmt.Errorf("replication: config directory is not trusted: %w", err)
	}
	defer d.Close()
	if dst := filepath.Join(d.Path(), CredentialFileName); WithinDir(dataDir, dst) {
		return "", ErrCredentialInDataDir
	} else {
		return dst, d.Write(CredentialFileName, append(b, '\n'), cmp.Or(mode, fs.FileMode(0o640)), uid, gid)
	}
}
func RemoveCredentialFile(configDir string, match func(ReplicaCredentialFile) bool) (bool, error) {
	d, err := backup.OpenTrusted(configDir)
	if configDir == "" || errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer d.Close()
	// RemoveIf leaves a file it cannot read: the caller must know of it.
	raw, _, err := d.Read(CredentialFileName, maxCredFileBytes)
	clear(raw)
	if err != nil {
		return false, err
	}
	return d.RemoveIf(CredentialFileName, maxCredFileBytes, func(_ fs.FileInfo, raw []byte) bool {
		defer clear(raw)
		c, e := ParseCredentialFile(raw)
		return e == nil && (match == nil || match(c))
	})
}
