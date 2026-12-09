package terminal

import (
	"fmt"
	"testing"
)

// TestExecJournalCap: journals are capped at MaxExecJournals — the
// 65th distinct exec id is refused instead of growing the map —
// while an existing id is still returned (a resume must never be
// refused for being over the cap).
func TestExecJournalCap(t *testing.T) {
	m := &Manager{}
	for i := 0; i < MaxExecJournals; i++ {
		if _, created, err := m.execJournalFor(fmt.Sprintf("exec-%d", i)); err != nil {
			t.Fatalf("execJournalFor(exec-%d): %v", i, err)
		} else if !created {
			t.Fatalf("execJournalFor(exec-%d) created=false, want true", i)
		}
	}
	if _, _, err := m.execJournalFor("exec-over"); err == nil {
		t.Fatal("execJournalFor past the cap succeeded, want an error")
	}
	// An existing id still resolves (resume path).
	if j, created, err := m.execJournalFor("exec-0"); err != nil {
		t.Fatalf("execJournalFor(existing): %v", err)
	} else if created || j == nil {
		t.Fatalf("execJournalFor(existing) = (%v, created=%v), want the journal, created=false", j, created)
	}
	// Dropping one frees a slot for a new id.
	m.dropExecJournal("exec-0")
	if _, created, err := m.execJournalFor("exec-over"); err != nil {
		t.Fatalf("execJournalFor after a drop: %v", err)
	} else if !created {
		t.Fatal("execJournalFor after a drop created=false, want true")
	}
}
