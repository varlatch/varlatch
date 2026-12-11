// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ConfiguredHostedOnly reads varlatchd.conf at configPath, as varlatchd
// reads it, for the backup selection: whether backup_destination names a
// hosted entry of backup_destinations_file (the hosted-only layout), and
// that entry's identity key. Both files are root's.
func ConfiguredHostedOnly(configPath string) (identityKey string, hostedOnly bool, err error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return "", false, err
	}
	values := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if n == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if ok {
			values[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	file, named := values["backup_destinations_file"], values["backup_destination"]
	if file == "" {
		return "", false, nil
	}
	if !filepath.IsAbs(file) {
		return "", false, fmt.Errorf("backup_destinations_file %q is not an absolute path", file)
	}
	if named == "" {
		named = "offsite" // varlatchd's default
	}
	d, err := ReadDestinations(filepath.Clean(file))
	if err != nil {
		return "", false, err
	}
	if !d.IsHosted(named) {
		return "", false, nil
	}
	h, err := d.Hosted(named)
	if err != nil {
		return "", false, err
	}
	return h.IdentityKey(), true, nil
}
