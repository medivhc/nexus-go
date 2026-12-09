//go:build !linux

package tun

import (
	"errors"
	"net/netip"
	"testing"
)

// Non-Linux: Open validates the config first, then reports the
// platform as unsupported (see tun_darwin.go / tun_windows.go).
func TestOpenUnsupported(t *testing.T) {
	_, err := Open(Config{Name: "nexus0", Address: netip.MustParsePrefix("100.64.1.2/10")})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open = %v, want ErrUnsupported", err)
	}
	if _, err := Open(Config{Name: "nexus0"}); err == nil {
		t.Fatal("Open with no address accepted, want a validation error")
	}
}
