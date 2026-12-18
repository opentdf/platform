package testprofile

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	Run(m)
}

func checkIsolatedEnvironment(t *testing.T) string {
	t.Helper()
	home := os.Getenv("HOME")
	if !filepath.IsAbs(home) {
		t.Fatalf("test home is not absolute: %q", home)
	}
	for _, name := range []string{
		"USERPROFILE", "APPDATA", "LOCALAPPDATA", "ALLUSERSPROFILE", "PROGRAMDATA",
		"PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
		"XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_HOME", "XDG_DATA_DIRS",
		"XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR", "TMP", "TEMP",
	} {
		value := os.Getenv(name)
		rel, err := filepath.Rel(home, value)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Errorf("%s is outside the test home: %q", name, value)
		}
	}
	return home
}

func TestIsolatedProfileAndSubprocess(t *testing.T) {
	home := checkIsolatedEnvironment(t)
	if os.Getenv("OTDFCTL_TESTPROFILE_CHILD") == "1" {
		if t.Failed() {
			return
		}
		if _, err := fmt.Fprintln(os.Stdout, "child-home:", home); err != nil {
			t.Fatal(err)
		}
		// Simulate a CLI error path that bypasses TestMain's deferred cleanup.
		os.Exit(37)
	}

	unsafeHome := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestIsolatedProfileAndSubprocess$")
	cmd.Env = append(os.Environ(),
		"OTDFCTL_TESTPROFILE_CHILD=1",
		"HOME="+unsafeHome,
		"USERPROFILE="+unsafeHome,
		"APPDATA="+unsafeHome,
		"LOCALAPPDATA="+unsafeHome,
		"XDG_CONFIG_HOME="+unsafeHome,
	)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 37 {
		t.Fatalf("child exit = %v, output: %s", err, output)
	}
	const prefix = "child-home: "
	childHome := strings.TrimSpace(strings.TrimPrefix(string(output), prefix))
	if !strings.HasPrefix(string(output), prefix) || childHome == unsafeHome {
		t.Fatalf("child did not use a fresh home: %s", output)
	}
	rel, err := filepath.Rel(os.Getenv("TMPDIR"), childHome)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		t.Fatalf("child home is not under the parent's temporary directory: %q", childHome)
	}
	if _, err := os.Stat(childHome); err != nil {
		t.Fatalf("child home missing before parent cleanup: %v", err)
	}
}
