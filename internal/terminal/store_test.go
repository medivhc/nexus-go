package terminal

import (
	"os"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestSessionsRoundTrip: records survive a save/load cycle, including
// scrollback bytes and the remote flag.
func TestSessionsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	recs := []SessionRecord{
		{
			ID: "sess-aaa", Device: "alpha", Command: "sh", State: core.SessionDetached,
			Cols: 80, Rows: 24, Owner: "00",
			Scrollback: []scrollbackChunk{{Stream: "stdout", Data: []byte("hi\n")}},
		},
		{ID: "sess-bbb", Device: "beta", Command: "", State: core.SessionAttached, Remote: true, Owner: "11"},
	}
	if err := saveSessions(dir, recs); err != nil {
		t.Fatal(err)
	}
	got, err := loadSessions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("loaded %d records, want 2", len(got))
	}
	if string(got[0].Scrollback[0].Data) != "hi\n" {
		t.Fatalf("scrollback = %q, want %q", got[0].Scrollback[0].Data, "hi\n")
	}
	if !got[1].Remote {
		t.Fatal("remote flag lost")
	}
}

// TestSessionsMissingFile: no file yet is not an error.
func TestSessionsMissingFile(t *testing.T) {
	got, err := loadSessions(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no records, got %d", len(got))
	}
}

// TestSessionsCorruptFile: a corrupt file is an error, not a silent
// empty session list — dropping history silently would hide data loss.
func TestSessionsCorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := saveSessions(dir, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeBadSessions(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSessions(dir); err == nil {
		t.Fatal("expected an error for a corrupt sessions file")
	}
}

// TestLoadFailedRefusesSave: after a failed Load, Save refuses to
// write — persisting the empty in-memory state would overwrite the
// corrupt file and destroy whatever is recoverable in it. The file
// bytes must be unchanged after the refused Save.
func TestLoadFailedRefusesSave(t *testing.T) {
	dir := t.TempDir()
	if err := writeBadSessions(dir); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(sessionsPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	self[0] = 1
	m := NewManager(dir, "alpha", self, newFakeRoster(), NewLocalExecutor(), nil)
	if err := m.Load(); err == nil {
		t.Fatal("expected Load to fail on a corrupt file")
	}
	if err := m.Save(); err == nil {
		t.Fatal("expected Save to refuse after a failed Load")
	}
	after, err := os.ReadFile(sessionsPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("sessions file changed after refused save: %q -> %q", before, after)
	}
}

func writeBadSessions(dir string) error {
	return os.WriteFile(sessionsPath(dir), []byte("{not json"), 0o600)
}
