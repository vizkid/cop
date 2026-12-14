// Package home finds cop's state directory.
//
// cop state belongs to the OS account, so the default location comes from
// the account's home in the user database, not from HOME. Agent harnesses
// such as Antigravity point HOME at a profile folder; following HOME there
// would look for a cop home that does not exist.
package home

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
)

// Dir returns COP_HOME when set, otherwise the default cop home under the
// account's configuration directory. The result is always absolute.
func Dir() (string, error) {
	return resolve(runtime.GOOS, os.Getenv, AccountHome)
}

// AccountHome returns the home directory from the user database. It falls
// back to HOME only when the lookup fails, which keeps cop usable in
// containers without a passwd entry.
func AccountHome() (string, error) {
	if u, err := user.Current(); err == nil && filepath.IsAbs(u.HomeDir) {
		return u.HomeDir, nil
	}
	return os.UserHomeDir()
}

func resolve(goos string, getenv func(string) string, accountHome func() (string, error)) (string, error) {
	if dir := getenv("COP_HOME"); dir != "" {
		if !filepath.IsAbs(dir) {
			return "", errors.New("COP_HOME must be absolute")
		}
		return dir, nil
	}
	base, err := configDir(goos, getenv, accountHome)
	if err != nil {
		return "", errors.New("user config directory unavailable; set COP_HOME")
	}
	return filepath.Join(base, "cop"), nil
}

// configDir mirrors os.UserConfigDir with the account home in place of HOME.
// XDG_CONFIG_HOME keeps precedence on Linux because it is an explicit choice.
func configDir(goos string, getenv func(string) string, accountHome func() (string, error)) (string, error) {
	if goos != "darwin" {
		if dir := getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
			return dir, nil
		}
	}
	dir, err := accountHome()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(dir) {
		return "", errors.New("account home is not absolute")
	}
	if goos == "darwin" {
		return filepath.Join(dir, "Library", "Application Support"), nil
	}
	return filepath.Join(dir, ".config"), nil
}
