package main

import (
	"crypto/md5"
	"fmt"
	"os"
	"strings"
	"testing"
)

// devUsage is the contract for `nexus dev --help`: it must describe
// the real tier (the wave D work is done — the "wave D work" boundary
// paragraph is gone) and must not carry stale wording.
func TestDevUsageDescribesRealTier(t *testing.T) {
	if !strings.Contains(devUsage, "--real") {
		t.Fatalf("dev usage does not mention --real:\n%s", devUsage)
	}
	if !strings.Contains(devUsage, "real QUIC/relay stack") {
		t.Fatalf("dev usage does not describe the real tier:\n%s", devUsage)
	}
	if strings.Contains(devUsage, "wave D work") {
		t.Fatalf("dev usage still carries the stale \"wave D work\" boundary:\n%s", devUsage)
	}
	if strings.Contains(devUsage, "minimum tier") && !strings.Contains(devUsage, "Real tier") {
		t.Fatalf("dev usage mentions the minimum tier but not the real tier:\n%s", devUsage)
	}
}

func TestDevFlagValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"unknown scenario", []string{"--real", "--scenario", "nope"}},
		{"relay needs 3 nodes", []string{"--real", "--scenario", "relay", "--nodes", "2"}},
		{"ping needs 2 nodes", []string{"--real", "--scenario", "ping", "--nodes", "3"}},
		{"mesh nodes out of range", []string{"--real", "--scenario", "mesh", "--nodes", "9"}},
		{"min tier nodes out of range", []string{"--nodes", "4"}},
		{"min tier scenario needs real", []string{"--scenario", "mesh"}},
		{"loss out of range", []string{"--real", "--scenario", "lossy", "--loss", "1.5"}},
		{"count too small", []string{"--count", "0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := cmdDev(tc.args); err == nil {
				t.Fatalf("cmdDev(%v) = nil, want an error", tc.args)
			}
		})
	}
}

// TestDevMinTierMD5 pins the minimum-tier CLI output bytes: the
// --seed 42 --nodes 3 --count 3 run must keep its wave C md5.
func TestDevMinTierMD5(t *testing.T) {
	var err error
	out := captureStdout(t, func() { err = cmdDev([]string{"--seed", "42", "--nodes", "3", "--count", "3"}) })
	if err != nil {
		t.Fatalf("cmdDev min tier: %v", err)
	}
	got := fmt.Sprintf("%x", md5.Sum([]byte(out)))
	if got != "660525948fc7bcc5523eb48e0a625157" {
		t.Fatalf("min-tier CLI md5 = %s, want 660525948fc7bcc5523eb48e0a625157\noutput:\n%s", got, out)
	}
}

// TestDevRealTierByteIdentity pins the real-tier CLI output: the
// same seed twice prints byte-identical stdout.
func TestDevRealTierByteIdentity(t *testing.T) {
	args := []string{"--real", "--seed", "42", "--scenario", "ping"}
	var err error
	a := captureStdout(t, func() { err = cmdDev(args) })
	if err != nil {
		t.Fatalf("cmdDev real ping (run 1): %v", err)
	}
	b := captureStdout(t, func() { err = cmdDev(args) })
	if err != nil {
		t.Fatalf("cmdDev real ping (run 2): %v", err)
	}
	if a != b {
		t.Fatalf("real-tier CLI output differs run to run:\n--- run 1 ---\n%s\n--- run 2 ---\n%s", a, b)
	}
	if !strings.Contains(a, "stack=real-quic") {
		t.Fatalf("real-tier CLI output lacks the stack marker:\n%s", a)
	}
}

// TestDevTranscriptFile checks --transcript writes the transcript
// bytes to the file (and still prints them).
func TestDevTranscriptFile(t *testing.T) {
	path := t.TempDir() + "/transcript.txt"
	var err error
	out := captureStdout(t, func() {
		err = cmdDev([]string{"--real", "--seed", "42", "--scenario", "ping", "--transcript", path})
	})
	if err != nil {
		t.Fatalf("cmdDev --transcript: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read transcript file: %v", err)
	}
	// The file holds the transcript (no CLI header line); stdout
	// holds the header line plus the same transcript.
	if !strings.HasSuffix(out, string(data)) {
		t.Fatalf("transcript file is not a suffix of stdout:\nfile:\n%s\nstdout:\n%s", string(data), out)
	}
	if !strings.HasPrefix(string(data), "scenario real-handshake") {
		t.Fatalf("transcript file does not start with the scenario header:\n%s", string(data))
	}
}
