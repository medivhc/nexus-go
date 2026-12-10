package platform

import (
	"strings"
	"testing"
)

func TestServiceName(t *testing.T) {
	if ServiceName == "" || ServiceDisplayName == "" || ServiceDescription == "" {
		t.Fatalf("service names must not be empty: %q %q %q", ServiceName, ServiceDisplayName, ServiceDescription)
	}
}

func TestServiceEnvEntry(t *testing.T) {
	if got := serviceEnvEntry(`C:\Users\xiangcui\.nexus`); got != `NEXUS_HOME=C:\Users\xiangcui\.nexus` {
		t.Fatalf("serviceEnvEntry = %q", got)
	}
}

func TestServiceHomeDir(t *testing.T) {
	t.Setenv("NEXUS_HOME", `C:\Users\xiangcui\.nexus-test`)
	got, err := serviceHomeDir()
	if err != nil {
		t.Fatalf("serviceHomeDir: %v", err)
	}
	if got != `C:\Users\xiangcui\.nexus-test` {
		t.Fatalf("serviceHomeDir = %q, want the NEXUS_HOME override", got)
	}
	// Without the override it falls back to the platform
	// default, which must be a non-empty path ending in .nexus.
	t.Setenv("NEXUS_HOME", "")
	got, err = serviceHomeDir()
	if err != nil {
		t.Fatalf("serviceHomeDir default: %v", err)
	}
	if got == "" || !strings.HasSuffix(got, ".nexus") {
		t.Fatalf("serviceHomeDir default = %q, want a path ending in .nexus", got)
	}
}
