package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/platform"
)

// TestServiceCommandHelpAndUnsupported: --help prints the usage
// without touching the SCM, and on non-Windows every subcommand
// fails with ErrServiceNotSupported (R146 is Windows-only in this
// round). The Windows paths are verified live on SH-YF (install /
// start / cross-session survival / stop / uninstall), not here.
func TestServiceCommandHelpAndUnsupported(t *testing.T) {
	out := captureStdout(t, func() {
		if err := cmdService([]string{"--help"}); err != nil {
			t.Fatalf("cmdService --help: %v", err)
		}
	})
	if !strings.Contains(out, "install") || !strings.Contains(out, "status") {
		t.Fatalf("service usage missing subcommands: %q", out)
	}
	if err := cmdService([]string{"install"}); !errors.Is(err, platform.ErrServiceNotSupported) {
		t.Fatalf("cmdService install on non-Windows = %v, want ErrServiceNotSupported", err)
	}
	if err := cmdService([]string{"status"}); !errors.Is(err, platform.ErrServiceNotSupported) {
		t.Fatalf("cmdService status on non-Windows = %v, want ErrServiceNotSupported", err)
	}
	if err := cmdService([]string{"bogus"}); err == nil || !strings.Contains(err.Error(), "unknown service subcommand") {
		t.Fatalf("cmdService bogus = %v, want unknown-subcommand error", err)
	}
}
