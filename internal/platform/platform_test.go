package platform

import (
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCurrentMatchesRuntime(t *testing.T) {
	if got := Current(); got.String() != runtime.GOOS {
		t.Fatalf("Current() = %q, runtime.GOOS = %q", got, runtime.GOOS)
	}
	if Arch() != runtime.GOARCH {
		t.Fatalf("Arch() = %q, runtime.GOARCH = %q", Arch(), runtime.GOARCH)
	}
}

func TestOSPredicatesExclusive(t *testing.T) {
	os := Current()
	n := 0
	for _, b := range []bool{os.IsLinux(), os.IsDarwin(), os.IsWindows()} {
		if b {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("Current() = %q: exactly one of IsLinux/IsDarwin/IsWindows must hold, got %d", os, n)
	}
	if os.IsUnix() == os.IsWindows() {
		t.Fatalf("Current() = %q: IsUnix()=%v IsWindows()=%v must differ", os, os.IsUnix(), os.IsWindows())
	}
}

func TestDaemonHomeDir(t *testing.T) {
	dir, err := DaemonHomeDir()
	if err != nil {
		t.Fatalf("DaemonHomeDir() error: %v", err)
	}
	if !filepath.IsAbs(dir) {
		t.Fatalf("DaemonHomeDir() = %q, not absolute", dir)
	}
	if filepath.Base(dir) != ".nexus" {
		t.Fatalf("DaemonHomeDir() = %q, want base .nexus", dir)
	}
}

func TestServiceInstallerNotImplemented(t *testing.T) {
	// R146 landed in wave C3 (systemd on Linux, launchd on macOS,
	// Windows service in wave B): on those platforms the installer
	// must exist. Any other platform must still fail loudly, not
	// silently pretend to install a service.
	inst, err := NewServiceInstaller()
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
		if err != nil {
			t.Fatalf("NewServiceInstaller() on %s: %v", runtime.GOOS, err)
		}
		if inst == nil {
			t.Fatalf("NewServiceInstaller() on %s returned nil", runtime.GOOS)
		}
	default:
		if !errors.Is(err, ErrServiceNotSupported) {
			t.Fatalf("NewServiceInstaller() error = %v, want ErrServiceNotSupported", err)
		}
	}
}

func TestDetachForDaemon(t *testing.T) {
	cmd := exec.Command("true")
	DetachForDaemon(cmd)
	checkDetach(t, cmd)
}
