// SPDX-License-Identifier: Apache-2.0

//go:build windows

package browsers

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// hostRegistry is the real registry.
type hostRegistry struct{}

func rootKey(root Root) registry.Key {
	if root == HKLM {
		return registry.LOCAL_MACHINE
	}
	return registry.CURRENT_USER
}

func notExist(err error) bool {
	return errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// String implements Registry.
func (hostRegistry) String(root Root, key, name string) (string, bool, error) {
	k, err := registry.OpenKey(rootKey(root), key, registry.QUERY_VALUE)
	if err != nil {
		if notExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	defer k.Close()
	value, kind, err := k.GetStringValue(name)
	if err != nil {
		if notExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	if kind == registry.EXPAND_SZ {
		if value, err = registry.ExpandString(value); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// Exists implements Registry.
func (hostRegistry) Exists(root Root, key, name string) (bool, error) {
	k, err := registry.OpenKey(rootKey(root), key, registry.QUERY_VALUE)
	if err != nil {
		if notExist(err) {
			return false, nil
		}
		return false, err
	}
	defer k.Close()
	_, _, err = k.GetValue(name, nil)
	if err != nil {
		if notExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
