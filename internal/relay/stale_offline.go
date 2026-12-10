package relay

import (
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// OfflineAfter bounds how long a roster entry may go without any
// sign of life before the manager marks it offline (I5-E, F1).
// The only periodic contact a member makes is the roster sync: it
// queries the manager's versions at least every RosterSyncInterval
// (5 minutes), and the manager records each such contact as liveness
// (TouchDevice, called from the sync handler and the announce
// handlers). Ten minutes is two consecutive sync ticks: a live
// member cannot miss two ticks to ordinary jitter (relay RTT is
// ~300ms; a single tick failing already needs a minutes-long
// outage), while a device that really died is shown offline within
// ten minutes plus one watcher tick.
//
// Deliberately NOT a read-time derivation: members only refresh
// their local roster on version-bumped pulls (RefreshOnce is
// version-gated), so deriving offline from a frozen LastSeen on a
// member's copy would false-positive every quiet-but-live member.
// The manager is the only node that observes all liveness, so the
// sweep lives here and propagates through the roster version —
// exactly like the address pruning next to it.
const OfflineAfter = 10 * time.Minute

// MarkStaleOffline flips the Online flag of roster entries that
// have gone silent past OfflineAfter — and revives entries heard
// from again (I5-E, F1). It is the manager-side sweep that makes
// "lost contact -> offline" real: before it, nothing anywhere in
// the tree ever wrote Online=false, so a stopped device showed
// online forever and the console's offline branch (greyed row,
// "last seen X hours ago", Remove button) was unreachable with live
// data.
//
// Division of labour with the address pruning (I5-E2, m4): the
// pruning drops ADDRESSES un-re-announced past StaleAddrTTL (30
// days, hygiene for dead members); this sweep flips the Online FLAG
// after 10 minutes of silence (liveness). Different thresholds,
// different effects, no conflict — an offline-marked entry keeps
// its addresses (still dialable for diagnosis; doctor skips offline
// peers for peer-dial), and a revived device flips back online on
// its next contact.
//
// Writes are transition-only and version-bumped: an entry is
// re-signed and re-added (AddDevice, version++) only when its flag
// actually changes, so a steady roster costs no churn and a flip
// reaches members promptly through the watcher's version notice.
// On a non-managing device (no root private key) it is a no-op. It
// returns the number of entries flipped.
func MarkStaleOffline(store identity.Store, self core.PeerID, now time.Time) (int, error) {
	root, err := store.Root()
	if err != nil || len(root.Private) == 0 {
		return 0, nil // not the manager: nothing to sweep
	}
	roster, err := store.Roster()
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, d := range roster {
		if d.PeerID == self {
			continue // the manager is online while its daemon runs the sweep
		}
		// A zero LastSeen (admitted by an older binary, never
		// heard from) ages as infinitely silent: offline, until
		// the device contacts the manager and the touch revives it.
		wantOnline := now.Sub(d.LastSeen) <= OfflineAfter
		if wantOnline == d.Online {
			continue
		}
		updated := d
		updated.Online = wantOnline
		// LastSeen/Online live outside the root signature (see
		// DeviceSigningBytes), so the re-sign covers the same
		// signed bytes — but AddDevice still requires a valid
		// signature, so sign the updated entry like the pruning does.
		sig, err := SignRosterEntry(root, updated)
		if err != nil {
			return changed, err
		}
		if err := store.AddDevice(updated, sig); err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}
