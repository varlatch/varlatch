// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/clouddir"
)

const (
	ConfigFileName      = "replication.json"
	ConfigFormatVersion = 1
	maxConfigFileBytes  = 16 << 10
)

var ErrCorruptConfig = errors.New("replication: corrupt replication.json")

// Config holds local replication settings in <configDir>/replication.json.
// Absent file or Enabled == false keeps replication completely inactive.
type Config struct {
	FormatVersion int    `json:"formatVersion"`
	Enabled       bool   `json:"enabled"`
	Capture       bool   `json:"capture"`
	Destination   string `json:"destination,omitempty"`
}

// LoadConfig strictly parses <configDir>/replication.json through os.Root
// without creating any directories or files.
func LoadConfig(configDir string) (Config, bool, error) {
	if configDir == "" {
		return Config{}, false, nil
	}
	if clouddir.Managed() && configDir == clouddir.Dir("") {
		d, err := backup.OpenCloud()
		if err != nil {
			return Config{}, false, err
		}
		if d == nil {
			return Config{}, false, nil
		}
		d.Close()
	}
	root, err := os.OpenRoot(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, false, nil
		}
		return Config{}, false, err
	}
	defer root.Close()
	f, fi, err := openRegularInRoot(root, ConfigFileName, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, false, nil
		}
		return Config{}, false, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return Config{}, false, err
	}
	var rc struct {
		FormatVersion int    `json:"formatVersion"`
		Enabled       bool   `json:"enabled"`
		Capture       *bool  `json:"capture"`
		Destination   string `json:"destination"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if fi.Size() > maxConfigFileBytes || len(raw) > maxConfigFileBytes ||
		dec.Decode(&rc) != nil || dec.Decode(&struct{}{}) != io.EOF || rc.FormatVersion != ConfigFormatVersion ||
		(rc.Destination != "" && !backup.HostedNamePattern.MatchString(rc.Destination)) {
		return Config{}, true, ErrCorruptConfig
	}
	cfg := Config{FormatVersion: rc.FormatVersion, Enabled: rc.Enabled, Capture: rc.Enabled, Destination: rc.Destination}
	if rc.Capture != nil {
		cfg.Capture = *rc.Capture
	}
	return cfg, true, nil
}

// SaveConfig atomically writes <configDir>/replication.json (0600, fsynced) via os.Root.
func SaveConfig(configDir string, cfg Config) error {
	if configDir == "" {
		return errors.New("replication: SaveConfig requires configDir")
	}
	cfg.FormatVersion = ConfigFormatVersion
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(configDir)
	if err != nil {
		return err
	}
	defer root.Close()
	return atomicWriteInRoot(root, ConfigFileName, append(raw, '\n'))
}

// SetCaptureConfig updates only the capture switch in <configDir>/replication.json.
func SetCaptureConfig(configDir string, on bool) (Config, error) {
	cfg, exists, err := LoadConfig(configDir)
	if err != nil {
		return Config{}, err
	}
	if !exists || !cfg.Enabled {
		return Config{}, fmt.Errorf("replication is not enabled (%s absent or disabled)", ConfigFileName)
	}
	cfg.Capture = on
	return cfg, SaveConfig(configDir, cfg)
}
