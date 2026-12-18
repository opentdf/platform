// Package testprofile isolates profile storage for test binaries.
// It is intended to be imported only by tests.
package testprofile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/zalando/go-keyring"
)

// Run initializes an isolated home and an in-memory keyring before running tests.
// Subprocesses of the test binary run the same setup. When they inherit the
// temporary directory environment, their homes live under this process's home
// and are removed even if a child exits without running its own cleanup.
func Run(m *testing.M) {
	keyring.MockInit()

	home, err := os.MkdirTemp("", "otdfctl-test-")
	if err != nil {
		panic(fmt.Errorf("create test home: %w", err))
	}
	defer func() {
		if err := os.RemoveAll(home); err != nil {
			panic(fmt.Errorf("remove test home: %w", err))
		}
	}()

	config := filepath.Join(home, ".config")
	data := filepath.Join(home, ".local", "share")
	temp := filepath.Join(home, "tmp")
	env := []struct{ name, path string }{
		{"HOME", home},
		{"USERPROFILE", home},
		{"APPDATA", filepath.Join(home, "AppData", "Roaming")},
		{"LOCALAPPDATA", filepath.Join(home, "AppData", "Local")},
		{"ALLUSERSPROFILE", filepath.Join(home, "ProgramData")},
		{"PROGRAMDATA", filepath.Join(home, "ProgramData")},
		{"PROGRAMFILES", filepath.Join(home, "ProgramFiles")},
		{"PROGRAMFILES(X86)", filepath.Join(home, "ProgramFiles-x86")},
		{"PROGRAMW6432", filepath.Join(home, "ProgramFiles")},
		{"XDG_CONFIG_HOME", config},
		{"XDG_CONFIG_DIRS", filepath.Join(home, "system-config")},
		{"XDG_DATA_HOME", data},
		{"XDG_DATA_DIRS", filepath.Join(home, "system-data")},
		{"XDG_CACHE_HOME", filepath.Join(home, ".cache")},
		{"XDG_STATE_HOME", filepath.Join(home, ".local", "state")},
		{"XDG_RUNTIME_DIR", filepath.Join(home, "runtime")},
		{"TMPDIR", temp},
		{"TMP", temp},
		{"TEMP", temp},
	}
	for _, entry := range env {
		if err := os.MkdirAll(entry.path, 0o700); err != nil {
			panic(fmt.Errorf("create %s directory: %w", entry.name, err))
		}
		if err := os.Setenv(entry.name, entry.path); err != nil {
			panic(fmt.Errorf("set %s: %w", entry.name, err))
		}
	}
	if runtime.GOOS == "windows" {
		volume := filepath.VolumeName(home)
		if volume == "" {
			panic("test home has no Windows volume")
		}
		if err := os.Setenv("HOMEDRIVE", volume); err != nil {
			panic(fmt.Errorf("set HOMEDRIVE: %w", err))
		}
		if err := os.Setenv("HOMEPATH", home[len(volume):]); err != nil {
			panic(fmt.Errorf("set HOMEPATH: %w", err))
		}
	}

	m.Run()
}
