package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDownloadTarget (I5 fix waveC, M3): --download means different
// things for the two file-share shapes, and illegal values fail
// locally before any byte is fetched.
func TestDownloadTarget(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("out", 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		download   string
		singleFile bool
		rel, out   string
		wantErr    bool
	}{
		// Directory share: value is the path inside the share.
		{"hello.txt", false, "hello.txt", "hello.txt", false},
		{"sub/hello.txt", false, "sub/hello.txt", "hello.txt", false},
		{".", false, "", "", true},
		{"..", false, "", "", true},
		{"sub/", false, "", "", true},
		{"/abs/hello.txt", false, "", "", true},
		{"", false, "", "", true},
		// Single-file share: value is the local destination.
		{"copy.bin", true, "", "copy.bin", false},
		{"sub/copy.bin", true, "", "sub/copy.bin", false},
		{"/tmp/copy.bin", true, "", "/tmp/copy.bin", false},
		{".", true, "", "", true},
		{"..", true, "", "", true},
		{"out/", true, "", "", true},
		{"out", true, "", "", true}, // existing directory
		{"", true, "", "", true},
	}
	for _, tc := range cases {
		rel, out, err := downloadTarget(tc.download, tc.singleFile)
		if tc.wantErr && err == nil {
			t.Errorf("downloadTarget(%q, single=%v) = (%q, %q, nil), want error", tc.download, tc.singleFile, rel, out)
		}
		if !tc.wantErr {
			if err != nil {
				t.Errorf("downloadTarget(%q, single=%v) error: %v", tc.download, tc.singleFile, err)
			} else if rel != tc.rel || out != tc.out {
				t.Errorf("downloadTarget(%q, single=%v) = (%q, %q), want (%q, %q)", tc.download, tc.singleFile, rel, out, tc.rel, tc.out)
			}
		}
	}
	// A directory share whose base name collides with a local
	// directory is rejected too.
	if _, _, err := downloadTarget("sub/out", false); err == nil {
		t.Errorf("downloadTarget(%q, dir-share) = nil error, want rejection (local dir %q exists)", "sub/out", filepath.Join(dir, "out"))
	}
}
