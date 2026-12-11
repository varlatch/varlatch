// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
)

// cloudGroups are the only settings cloud.conf can make (lib/clouddir).
var cloudGroups = [][]string{
	{"backup_destinations_file", "backup_destination"},
	{"watcher", "watcher_endpoint", "watcher_credential_file"},
}

const maxConfBytes = 1 << 20

// ReadFile is the configuration file at path as varlatchd reads it: in a
// managed container, with the settings pairing made in cloud.conf. An
// unusable cloud.conf is an error (Load goes on without it).
func ReadFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return addCloud(raw)
}

// addCloud is raw with cloud.conf's settings.
func addCloud(raw []byte) ([]byte, error) {
	if !clouddir.Managed() {
		return raw, nil
	}
	unusable := func(err error) error {
		return fmt.Errorf("the Cloud settings %s cannot be used: %w", clouddir.ConfPath(""), err)
	}
	d, err := backup.OpenCloud()
	if err != nil {
		return nil, unusable(err)
	}
	if d == nil {
		return raw, nil
	}
	defer d.Close()
	cloud, _, err := d.Read(clouddir.ConfFile, maxConfBytes)
	if err == nil {
		// Judged alone, as a configuration of its own. It names no Root KEK,
		// so one is said to be among the unit's credentials: nothing reads it.
		_, err = parse(bytes.NewReader(cloud), func(name string) string {
			if name == "CREDENTIALS_DIRECTORY" {
				return clouddir.ConfPath("")
			}
			return ""
		}, true)
	}
	if err != nil {
		return nil, unusable(err)
	}
	return WithCloud(raw, cloud), nil
}

// load parses the file at path with cloud.conf's settings. When those are
// what cannot be used, it parses the file alone: an unusable cloud.conf,
// which the running server can make by changing its mode, never stops
// varlatchd or a host command. CloudError says why.
func load(path string, parse func(io.Reader) (*Config, error)) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	whole, cloudErr := addCloud(raw)
	if cloudErr == nil {
		c, err := parse(bytes.NewReader(whole))
		if err == nil || len(whole) == len(raw) {
			return c, err
		}
		cloudErr = fmt.Errorf("the Cloud settings %s cannot be used: %w", clouddir.ConfPath(""), err)
	}
	c, err := parse(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c.CloudError = cloudErr
	return c, nil
}

// WithCloud is the configuration raw with cloud.conf's settings. Only
// cloudGroups' are taken, and a group varlatchd.conf sets anything of is
// varlatchd.conf's: what the operator wrote there wins.
func WithCloud(raw, cloud []byte) []byte {
	var add []string
	for _, group := range cloudGroups {
		if SetsAny(raw, group...) == "" {
			for _, line := range strings.Split(string(cloud), "\n") {
				if slices.Contains(group, settingName(line)) {
					add = append(add, line)
				}
			}
		}
	}
	if len(add) == 0 {
		return raw
	}
	return append(append(bytes.Clone(raw), '\n'), strings.Join(add, "\n")+"\n"...)
}

// SetsAny is the first of names that the configuration raw sets, or "".
func SetsAny(raw []byte, names ...string) string {
	for _, line := range strings.Split(string(raw), "\n") {
		if name := settingName(line); name != "" && slices.Contains(names, name) {
			return name
		}
	}
	return ""
}

// settingName is the setting a line makes, "" for a comment or none.
func settingName(line string) string {
	name, _, ok := strings.Cut(line, "=")
	name = strings.TrimSpace(name)
	if !ok || strings.HasPrefix(name, "#") {
		return ""
	}
	return name
}
