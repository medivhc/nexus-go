package main

import (
	"strings"
	"testing"
)

// cmdVault is exercised here without a daemon: help output and usage
// errors only. The RPC paths (put/get/list against a live daemon)
// are covered by the control-layer tests and the two-node live test.
func TestVaultHelp(t *testing.T) {
	if err := cmdVault([]string{"--help"}); err != nil {
		t.Fatalf("vault --help: %v", err)
	}
	if err := cmdVault([]string{"put", "--help"}); err != nil {
		t.Fatalf("vault put --help: %v", err)
	}
	if err := cmdVault([]string{"get", "--help"}); err != nil {
		t.Fatalf("vault get --help: %v", err)
	}
	if err := cmdVault([]string{"list", "--help"}); err != nil {
		t.Fatalf("vault list --help: %v", err)
	}
}

func TestVaultUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"put"},
		{"put", "a", "b", "c"},
		{"get"},
		{"get", "a", "b"},
		{"list", "extra"},
	} {
		if err := cmdVault(args); err == nil {
			t.Errorf("vault %v succeeded, want a usage error", args)
		}
	}
}

func TestVaultHelpNamesRecoveryRule(t *testing.T) {
	// R145 must be discoverable from --help alone (R21): an agent
	// that only reads help learns recovery codes never go in.
	if !strings.Contains(vaultUsage, "R145") || !strings.Contains(vaultUsage, "Recovery codes") {
		t.Fatal("vault --help does not state the R145 recovery-code rule")
	}
	if !strings.Contains(vaultUsage, "stdin") {
		t.Fatal("vault --help does not document the stdin secret form")
	}
}
