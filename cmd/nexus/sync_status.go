package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// syncStatusFile is the daemon's roster-sync status file
// (~/.nexus/sync.json), written by the daemon's syncer after every
// attempt (via OnStatus) and by `nexus devices --refresh` after a
// manual pull, read by `nexus devices` to show roster freshness. There
// is no IPC channel to the daemon yet (the M3 control plane is I2
// Phase 2), so a file is the honest channel. The format is
// relay.SyncStatus; a missing or corrupt file means "unknown", never a
// failure of the devices listing itself.
const syncStatusFile = "sync.json"

// writeSyncStatus persists st to dir/sync.json (best-effort for the
// caller: the sync itself already happened, this is only the record).
func writeSyncStatus(dir string, st relay.SyncStatus) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, syncStatusFile), data, 0o644)
}

// readSyncStatus reads dir/sync.json. A missing file returns the zero
// status and nil error (never synced); a corrupt file returns an error
// so the caller can say so instead of showing stale data as fresh.
func readSyncStatus(dir string) (relay.SyncStatus, error) {
	var st relay.SyncStatus
	data, err := os.ReadFile(filepath.Join(dir, syncStatusFile))
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("sync status file is corrupt: %w", err)
	}
	return st, nil
}

// freshnessLine renders the roster-freshness line for `nexus devices`:
// whether the roster shown is the local cache or a just-pulled copy,
// and when the last sync ran (or that it failed / never ran).
//
// A zero LastSyncUnix must never be rendered as an age: time zero is
// 1970, which used to print as "last sync 499100h ago" — a 57-year
// false alarm on the managing device, whose syncer is idle by design
// (legacy 21). isManager reports that this device holds the root
// private key: its roster is authoritative, there is nothing to sync.
func freshnessLine(st relay.SyncStatus, justRefreshed bool, isManager bool) string {
	if isManager {
		return "freshness: local roster is authoritative (this device is the manager; no sync needed)"
	}
	if justRefreshed {
		return "freshness: just pulled from the manager"
	}
	if st.LastSyncUnix == 0 {
		if st.LastError != "" {
			return fmt.Sprintf("freshness: local cache (never synced; last attempt failed: %s)", st.LastError)
		}
		return "freshness: local cache (never synced; run `nexus devices --refresh`)"
	}
	ago := time.Since(time.Unix(st.LastSyncUnix, 0)).Round(time.Second)
	if st.LastError != "" {
		return fmt.Sprintf("freshness: local cache (last sync %s ago failed: %s)", ago, st.LastError)
	}
	return fmt.Sprintf("freshness: local cache (last sync %s ago, version %d)", ago, st.Version)
}

// isManagingDevice reports whether the store holds the root private
// key — i.e. this device is the network manager and its roster is
// authoritative (no manager to sync from).
func isManagingDevice(s *identity.FileStore) bool {
	root, err := s.Root()
	return err == nil && len(root.Private) > 0
}
