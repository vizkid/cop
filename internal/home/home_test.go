package home

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func fixed(path string) func() (string, error) {
	return func() (string, error) { return path, nil }
}

func TestResolve(t *testing.T) {
	cases := []struct {
		name string
		goos string
		env  map[string]string
		want string
	}{
		{"macOS ignores HOME", "darwin", map[string]string{"HOME": "/Users/a/.antigravity-personal"}, "/Users/a/Library/Application Support/cop"},
		{"Linux ignores HOME", "linux", map[string]string{"HOME": "/home/a/.antigravity-second"}, "/home/a/.config/cop"},
		{"Linux uses absolute XDG_CONFIG_HOME", "linux", map[string]string{"XDG_CONFIG_HOME": "/srv/conf"}, "/srv/conf/cop"},
		{"Linux ignores relative XDG_CONFIG_HOME", "linux", map[string]string{"XDG_CONFIG_HOME": "conf"}, "/home/a/.config/cop"},
		{"macOS ignores XDG_CONFIG_HOME", "darwin", map[string]string{"XDG_CONFIG_HOME": "/srv/conf"}, "/Users/a/Library/Application Support/cop"},
		{"COP_HOME wins", "darwin", map[string]string{"COP_HOME": "/opt/cop", "HOME": "/elsewhere"}, "/opt/cop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			account := "/home/a"
			if tc.goos == "darwin" {
				account = "/Users/a"
			}
			got, err := resolve(tc.goos, env(tc.env), fixed(account))
			if err != nil || got != tc.want {
				t.Fatalf("resolve = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestResolveRejectsRelativeCOPHome(t *testing.T) {
	if _, err := resolve("linux", env(map[string]string{"COP_HOME": "cop"}), fixed("/home/a")); err == nil {
		t.Fatal("relative COP_HOME accepted")
	}
}

func TestResolveFailsWithoutAnyHome(t *testing.T) {
	missing := func() (string, error) { return "", errors.New("no home") }
	if _, err := resolve("linux", env(nil), missing); err == nil {
		t.Fatal("missing account home accepted")
	}
}

// Antigravity points HOME at its profile folder. The default cop home must
// still be the one under the account's real home directory.
func TestDirIgnoresHOME(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		t.Skip("no user database entry for this account")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COP_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	got, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(got) || filepath.Base(got) != "cop" {
		t.Fatalf("Dir = %q", got)
	}
	if !strings.HasPrefix(got, u.HomeDir+string(filepath.Separator)) {
		t.Fatalf("Dir = %q, not under account home %q", got, u.HomeDir)
	}
	if strings.HasPrefix(got, os.Getenv("HOME")+string(filepath.Separator)) {
		t.Fatalf("Dir = %q still follows HOME", got)
	}
}

func TestAccountHomeIgnoresHOME(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		t.Skip("no user database entry for this account")
	}
	t.Setenv("HOME", t.TempDir())
	got, err := AccountHome()
	if err != nil || got != u.HomeDir {
		t.Fatalf("AccountHome = %q, %v; want %q", got, err, u.HomeDir)
	}
}
