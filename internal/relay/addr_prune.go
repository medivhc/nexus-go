package relay

import (
	"net/netip"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// StaleAddrTTL bounds how long a roster address survives without
// being re-announced (I5-E2, m4). A member re-announces on daemon
// start and whenever its listen addresses change, so an address
// un-re-announced for 30 days belongs to a member that is gone —
// or to a member stable enough that the next roster pull (5 min)
// re-announces it back into place (maybeAnnounce fires when the
// pulled roster no longer matches the daemon's own addresses). The
// TTL is deliberately long: pruning is hygiene for dead members,
// not a liveness probe, and the self-heal window is one sync
// interval.
const StaleAddrTTL = 30 * 24 * time.Hour

// PruneStaleAddrs removes, from every roster entry except self's,
// the addresses that have not been re-announced within StaleAddrTTL
// (I5-E2, m4). A member is only pruned when it has not re-announced
// in TTL either (its entry LastSeen is older than TTL): a live
// member that re-announced recently had its stamps refreshed by
// the announce, so its addresses cannot be stale. An address with
// no stamp is treated as last seen with the entry (its device
// LastSeen) — entries written by older binaries have no stamps, and
// without this rule the first prune after the upgrade would drop
// every address of every quiet member at once.
//
// Pruned entries are re-signed with the root key and written back
// through AddDevice, so the roster version bumps and members
// re-pull: pruning is a membership change, not a silent edit. On a
// non-managing device (no root private key) it is a no-op. It
// returns the number of addresses pruned.
func PruneStaleAddrs(store identity.Store, self core.PeerID, now time.Time) (int, error) {
	root, err := store.Root()
	if err != nil || len(root.Private) == 0 {
		return 0, nil // not the manager: nothing to prune
	}
	roster, err := store.Roster()
	if err != nil {
		return 0, err
	}
	cutoff := now.Add(-StaleAddrTTL)
	pruned := 0
	for _, d := range roster {
		if d.PeerID == self || len(d.Addrs) == 0 {
			continue
		}
		// Recently re-announced: its stamps were refreshed by
		// the announce, so nothing here can be stale.
		if d.LastSeen.After(cutoff) {
			continue
		}
		kept := make([]netip.AddrPort, 0, len(d.Addrs))
		keptStamps := make(map[netip.AddrPort]core.AddrStamp, len(d.Addrs))
		for _, a := range d.Addrs {
			lastSeen := d.LastSeen
			if stamp, ok := d.AddrStamps[a]; ok && !stamp.LastSeen.IsZero() {
				lastSeen = stamp.LastSeen
			}
			if lastSeen.After(cutoff) {
				kept = append(kept, a)
				if stamp, ok := d.AddrStamps[a]; ok {
					keptStamps[a] = stamp
				}
				continue
			}
			pruned++
		}
		if len(kept) == len(d.Addrs) {
			continue
		}
		updated := d
		updated.Addrs = kept
		updated.AddrStamps = keptStamps
		sig, err := SignRosterEntry(root, updated)
		if err != nil {
			return pruned, err
		}
		if err := store.AddDevice(updated, sig); err != nil {
			return pruned, err
		}
	}
	return pruned, nil
}
