// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/server/config"
)

// cloudReady makes the directory pair, unpair, replication and the watcher
// keep their files in (lib/clouddir) ready, and returns cfg as it is then:
// nothing to do on a host; in a managed container, the runtime volume's
// cloud directory, for the container's own user. The server's sandbox keeps
// it from writing there, not from changing modes, so the operator's command
// sets them again.
func cloudReady(cfg *config.Config, configPath string) (*config.Config, error) {
	dir := clouddir.Dir(filepath.Dir(configPath))
	if !clouddir.Managed() {
		if !clouddir.InImage() {
			return cfg, nil
		}
		f, err := os.CreateTemp(dir, ".varlatch-probe.*")
		if err != nil {
			return nil, fmt.Errorf("%s cannot be written, and this container is not managed: it needs releases = managed and a /var/lib/varlatch-runtime volume (docs/operations/upgrade.md, Moving an existing container to managed mode); nothing was changed", dir)
		}
		f.Close()
		return cfg, os.Remove(f.Name())
	}
	info, err := os.Stat(clouddir.RuntimeDir)
	if err != nil {
		return nil, err
	}
	if statOwner(info) != os.Geteuid() {
		return nil, fmt.Errorf("run it as the container's own user (docker exec without --user); nothing was changed")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("cannot make %s: %w", dir, err)
	}
	if err := resetCloudModes(dir, info); err != nil {
		return nil, err
	}
	next, err := config.LoadHost(configPath, config.HostEnv(os.Getenv, configPath, adminAsRoot()))
	if err == nil {
		err = next.CloudError
	}
	if err != nil {
		return nil, fmt.Errorf("%w; nothing was changed", err)
	}
	return next, nil
}

// resetCloudModes gives dir 0700 and its files 0600, where they are this
// user's own, and the volume above them its owner's access and no one else's
// write access.
func resetCloudModes(dir string, volume os.FileInfo) error {
	if perm := volume.Mode().Perm(); perm&0o722 != 0o700 {
		if err := os.Chmod(clouddir.RuntimeDir, perm&^0o022|0o700); err != nil {
			return err
		}
	}
	// Only the operator can put anything here (the server's sandbox), so
	// nothing is swapped for a link between the check and the change.
	set := func(path string, info os.FileInfo, mode os.FileMode) error {
		if statOwner(info) != os.Geteuid() || info.Mode()&^os.ModeDir == mode {
			return nil
		}
		return os.Chmod(path, mode)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory: remove it from the runtime volume, then run this again", dir)
	}
	if err := set(dir, info, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			if err := set(filepath.Join(dir, e.Name()), info, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// restartHint is how to restart varlatchd here.
func restartHint() string {
	if clouddir.InImage() {
		return "restart the container"
	}
	return "sudo systemctl restart varlatchd"
}
