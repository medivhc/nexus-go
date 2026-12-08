package main

import (
	"testing"
)

func TestParseMixedArgs(t *testing.T) {
	pos, flags, err := parseMixedArgs([]string{"ABCDEF-GHIJKL", "--via", "10.0.0.4:4433", "--name", "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(pos) != 1 || pos[0] != "ABCDEF-GHIJKL" {
		t.Fatalf("pos = %v", pos)
	}
	if flags["via"] != "10.0.0.4:4433" || flags["name"] != "laptop" {
		t.Fatalf("flags = %v", flags)
	}

	// --flag=value form, flags before the positional.
	pos, flags, err = parseMixedArgs([]string{"--via=10.0.0.4", "CODE"})
	if err != nil {
		t.Fatal(err)
	}
	if pos[0] != "CODE" || flags["via"] != "10.0.0.4" {
		t.Fatalf("pos = %v flags = %v", pos, flags)
	}

	// Missing flag value is an error.
	if _, _, err := parseMixedArgs([]string{"CODE", "--via"}); err == nil {
		t.Fatal("expected error for flag without a value")
	}
}

func TestCheckFlags(t *testing.T) {
	if err := checkFlags(map[string]string{"via": "x"}, "via", "name"); err != nil {
		t.Fatal(err)
	}
	if err := checkFlags(map[string]string{"bogus": "x"}, "via", "name"); err == nil {
		t.Fatal("expected unknown flag to be rejected")
	}
}

func TestNormalizeListenAddr(t *testing.T) {
	a, err := normalizeListenAddr(":4433")
	if err != nil {
		t.Fatal(err)
	}
	if a.Port() != 4433 {
		t.Fatalf("port = %d, want 4433", a.Port())
	}
	if _, err := normalizeListenAddr("not an addr"); err == nil {
		t.Fatal("expected bad listen address to be rejected")
	}
	if _, err := parseManagerAddr("10.0.0.4"); err != nil {
		t.Fatal(err)
	} else if a2, _ := parseManagerAddr("10.0.0.4"); a2.Port() != 4433 {
		t.Fatalf("bare host port = %d, want 4433", a2.Port())
	}
}
