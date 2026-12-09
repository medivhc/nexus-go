package terminal

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Scrollback journal (I4 M4 polish): the crash-loss fix.
//
// sessions.json is a snapshot, rewritten at most once per
// persistThrottle (2s) while a session produces output — so a daemon
// killed at the wrong moment used to lose up to 2s of scrollback.
// The journal closes that window for process crashes: every appended
// chunk is also written, synchronously, as one line of
// <dir>/scroll-<session-id>.journal (0600, O_APPEND). A process crash
// (kill -9, panic) loses nothing the kernel already accepted — the
// write is a single write(2) to the kernel, no userspace buffering —
// and Load replays the journal on top of the snapshot. A machine
// crash or power loss can still lose the OS-buffered tail: there is
// deliberately no fsync per chunk (fsyncing terminal output on disk
// latency would stall every attach). The snapshot still exists and
// still caps the journal: Save truncates journal entries already in
// the snapshot.
//
// A journal line is {"s":stream,"seq":absolute offset,"d":base64
// data}. Entries are replayed in file order, skipping any with Seq
// below the snapshot end (already snapshotted). Journal I/O is
// best-effort: a failure is logged once per session and journaling
// for that session stops — the session keeps running on the snapshot
// path, and the crash window for it returns to <= persistThrottle.

type journalEntry struct {
	Stream string `json:"s"`
	Seq    int64  `json:"seq"`
	Data   []byte `json:"d"`
}

// journalPath is <dir>/scroll-<id>.journal.
func journalPath(dir, id string) string {
	return filepath.Join(dir, "scroll-"+id+".journal")
}

// appendJournal appends one chunk to the session's journal: open,
// one write, close. Opening per append keeps truncation simple (no
// long-lived handle to go stale across an atomic rewrite) and the
// cost is one open/write/close per chunk — terminal output rates
// make that negligible, and the pty pump's bounded channel
// back-pressures a flooding producer before this becomes a problem.
func appendJournal(path string, c chunk) error {
	e := journalEntry{Stream: c.Stream, Seq: c.Seq, Data: c.Data}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("terminal: marshal journal entry: %w", err)
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("terminal: open journal: %w", err)
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return fmt.Errorf("terminal: write journal: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("terminal: close journal: %w", err)
	}
	return nil
}

// readJournal returns the entries of a journal file in order. A
// missing file means "no journal yet". A corrupt line is an error —
// silently dropping scrollback would hide the loss the journal
// exists to prevent.
func readJournal(path string) ([]journalEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("terminal: read journal: %w", err)
	}
	defer f.Close()
	var out []journalEntry
	sc := bufio.NewScanner(f)
	// A journal line holds one chunk: at most OutputChunkBytes of
	// data, base64-inflated, plus framing — 1 MiB is headroom.
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e journalEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("terminal: corrupt journal %s: %w", path, err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("terminal: scan journal: %w", err)
	}
	return out, nil
}

// truncateJournal drops every entry with Seq < keepFrom: those bytes
// are already in the sessions.json snapshot, so the journal no
// longer needs them. The rewrite is atomic (temp + rename) and runs
// under the session lock, so no append can slip between the read and
// the commit and be lost.
func truncateJournal(path string, keepFrom int64) error {
	entries, err := readJournal(path)
	if err != nil {
		return err
	}
	kept := entries[:0]
	for _, e := range entries {
		if e.Seq >= keepFrom {
			kept = append(kept, e)
		}
	}
	if len(kept) == len(entries) {
		return nil
	}
	// The temp file sits next to the journal, so the rename cannot
	// cross filesystems.
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("terminal: write journal temp file: %w", err)
	}
	for _, e := range kept {
		line, err := json.Marshal(e)
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("terminal: marshal journal entry: %w", err)
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			_ = f.Close()
			return fmt.Errorf("terminal: write journal temp file: %w", err)
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("terminal: close journal temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("terminal: commit journal: %w", err)
	}
	return nil
}

// removeJournal deletes a session's journal file. Best-effort: a
// missing file is fine, other errors are returned for the caller to
// log (eviction must not fail the open that triggered it).
func removeJournal(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("terminal: remove journal: %w", err)
	}
	return nil
}
