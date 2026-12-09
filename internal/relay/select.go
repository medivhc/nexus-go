package relay

import (
	"github.com/medivhc/nexus-go/internal/core"
)

// SelectRelay picks the manager-recommended relay for a first join
// through the relay (I4, legacy 7): the first relay-capable roster
// member other than self, with at least one candidate address. With
// no such member it reports false and the join stays direct-only.
// The CLI invite bundle and the Invite RPC share this function, so
// both recommend the same relay.
func SelectRelay(roster []core.Device, self core.PeerID) (core.Device, bool) {
	for _, d := range roster {
		if d.PeerID == self {
			continue
		}
		if d.Caps["relay"] != "1" {
			continue
		}
		if len(d.Addrs) == 0 {
			continue
		}
		return d, true
	}
	return core.Device{}, false
}
