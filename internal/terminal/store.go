package terminal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// sessions.json layout: {"version":1,"sessions":[...]}. Same file-store
// style as identity's FileStore (atomic rename, 0600 — scrollback may
// contain command output the user would not want world-readable).
// Remote refs (sessions owned by another daemon) are stored alongside
// local sessions so `nexus attach <id>` can find them after a daemon
// restart; their scrollback is not stored here, it lives on the owner.

const sessionsFileVersion = 1

type sessionsFile struct {
	Version  int             `json:"version"`
	Sessions []SessionRecord `json:"sessions"`
}

// sessionsPath is <dir>/sessions.json.
func sessionsPath(dir string) string { return filepath.Join(dir, "sessions.json") }

// loadSessions reads sessions.json. A missing file means "no sessions
// yet", not an error. A corrupt file is an error — silently dropping
// sessions would lose the user's screen history without a trace.
func loadSessions(dir string) ([]SessionRecord, error) {
	raw, err := os.ReadFile(sessionsPath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("terminal: read sessions file: %w", err)
	}
	var f sessionsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("terminal: corrupt sessions file: %w", err)
	}
	if f.Version != sessionsFileVersion {
		return nil, fmt.Errorf("terminal: sessions file version %d (want %d)", f.Version, sessionsFileVersion)
	}
	return f.Sessions, nil
}

// saveSessions writes sessions.json atomically (temp file + rename, in
// the same directory so the rename cannot cross filesystems).
func saveSessions(dir string, recs []SessionRecord) error {
	f := sessionsFile{Version: sessionsFileVersion, Sessions: recs}
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("terminal: marshal sessions: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("terminal: create state dir: %w", err)
	}
	tmp := filepath.Join(dir, "sessions.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("terminal: write sessions temp file: %w", err)
	}
	if err := os.Rename(tmp, sessionsPath(dir)); err != nil {
		return fmt.Errorf("terminal: commit sessions file: %w", err)
	}
	return nil
}
