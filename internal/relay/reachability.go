// Reachability advertisement (I4, legacy 16; R133).
//
// A member tells the manager how it can be reached: its candidate
// addresses and which path (direct / relay / transit) each was last seen
// on. The manager records adverts in a ReachabilityStore; other members
// learn reachability from the roster (addresses) plus these adverts
// (freshness). An advert is a hint, not an admission: it never adds a
// peer to the roster and never changes membership.
//
// Clock: the store takes its clock from the Now field (default time.Now)
// so a clock jump can be injected in tests and in fault injection —
// adverts expire by TTL measured on that clock.
package relay

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
)

// ReachabilityTTL bounds how long one advert is trusted. Basis: roster
// sync pulls every 5 minutes, so an advert older than two pull cycles is
// stale; 10 minutes keeps a dead peer's addresses from lingering while
// tolerating one missed pull.
const ReachabilityTTL = 10 * time.Minute

// ReachabilityAdvert is one member's "how to reach me" (R133).
type ReachabilityAdvert struct {
	Peer core.PeerID `json:"peer"`
	// Addrs are the candidate addresses, in preference order.
	Addrs []netip.AddrPort `json:"addrs"`
	// Via names the path the advertiser last reached the manager on:
	// "direct", "relay" or "transit".
	Via string `json:"via"`
	// At is wall-clock time of the advert (set by the sender).
	At time.Time `json:"at"`
}

// MarshalJSON encodes Addrs as strings (netip.AddrPort has no JSON form
// that round-trips through encoding/json by default in this shape).
func (a ReachabilityAdvert) MarshalJSON() ([]byte, error) {
	type advert struct {
		Peer  string    `json:"peer"`
		Addrs []string  `json:"addrs"`
		Via   string    `json:"via"`
		At    time.Time `json:"at"`
	}
	addrs := make([]string, len(a.Addrs))
	for i, ap := range a.Addrs {
		addrs[i] = ap.String()
	}
	return json.Marshal(advert{Peer: fmt.Sprintf("%x", a.Peer), Addrs: addrs, Via: a.Via, At: a.At})
}

// UnmarshalJSON decodes the MarshalJSON form.
func (a *ReachabilityAdvert) UnmarshalJSON(b []byte) error {
	type advert struct {
		Peer  string    `json:"peer"`
		Addrs []string  `json:"addrs"`
		Via   string    `json:"via"`
		At    time.Time `json:"at"`
	}
	var v advert
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	var peer core.PeerID
	raw, derr := hex.DecodeString(v.Peer)
	if derr != nil || len(raw) != 32 {
		return fmt.Errorf("relay: bad reachability peer %q", v.Peer)
	}
	copy(peer[:], raw)
	a.Peer = peer
	a.Addrs = nil
	for _, s := range v.Addrs {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("relay: bad reachability addr %q: %w", s, err)
		}
		a.Addrs = append(a.Addrs, ap)
	}
	a.Via = v.Via
	a.At = v.At
	return nil
}

// ReachabilityStore records the latest advert per peer, expiring by TTL
// on the injected clock. It is safe for concurrent use.
type ReachabilityStore struct {
	// Now is the clock (default time.Now). Tests and fault injection
	// replace it to jump time.
	Now func() time.Time
	TTL time.Duration

	mu     sync.Mutex
	byPeer map[core.PeerID]ReachabilityAdvert
}

// NewReachabilityStore returns an empty store with the real clock.
func NewReachabilityStore() *ReachabilityStore {
	return &ReachabilityStore{Now: time.Now, TTL: ReachabilityTTL, byPeer: map[core.PeerID]ReachabilityAdvert{}}
}

func (s *ReachabilityStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *ReachabilityStore) ttl() time.Duration {
	if s.TTL > 0 {
		return s.TTL
	}
	return ReachabilityTTL
}

// Record stores advert, replacing any older advert from the same peer.
// An advert from the future (clock skew) is still stored but expires
// TTL after its own At, so a jumped clock cannot resurrect it.
func (s *ReachabilityStore) Record(a ReachabilityAdvert) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byPeer == nil {
		s.byPeer = map[core.PeerID]ReachabilityAdvert{}
	}
	s.byPeer[a.Peer] = a
}

// Get returns the latest unexpired advert for peer. A missing or
// expired advert reports ok=false — callers must treat that as
// "reachability unknown", never as "unreachable".
func (s *ReachabilityStore) Get(peer core.PeerID) (ReachabilityAdvert, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.byPeer[peer]
	if !ok {
		return ReachabilityAdvert{}, false
	}
	now := s.now()
	// Expire on the advert's own timestamp, not arrival time: a peer
	// whose clock jumped forward cannot keep an old advert alive, and
	// a peer whose clock jumped back does not poison the store — its
	// advert simply expires TTL after At.
	if now.After(a.At.Add(s.ttl())) {
		delete(s.byPeer, peer)
		return ReachabilityAdvert{}, false
	}
	return a, true
}

// All returns every unexpired advert (for diagnostics / doctor).
func (s *ReachabilityStore) All() []ReachabilityAdvert {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]ReachabilityAdvert, 0, len(s.byPeer))
	for p, a := range s.byPeer {
		if now.After(a.At.Add(s.ttl())) {
			delete(s.byPeer, p)
			continue
		}
		out = append(out, a)
	}
	return out
}

// handleReachability records a reachability advert (op 0x08, R133).
// Only roster members may advertise; the advert never affects
// membership — it is a hint for dialing, recorded with the sender's
// identity from the authenticated connection, never from the payload.
func (s *Server) handleReachability(peer core.PeerID, stream Stream) error {
	s.init()
	if !isAdmittedMember(s.Store, peer) {
		s.logf("reachability advert from non-member/revoked peer %x: refusing", peer)
		return fmt.Errorf("relay: reachability advert from non-member peer %x", peer)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	var fr nexusv1.RelayFrame
	if err := ReadFrame(stream, &fr); err != nil {
		clearReadDeadline(stream)
		return fmt.Errorf("relay: reachability read advert: %w", err)
	}
	clearReadDeadline(stream)
	var adv ReachabilityAdvert
	if err := json.Unmarshal(fr.GetPayload(), &adv); err != nil {
		return fmt.Errorf("relay: reachability bad advert: %w", err)
	}
	if adv.Peer != peer {
		return fmt.Errorf("relay: reachability advert peer %x != connection peer %x", adv.Peer, peer)
	}
	s.Reachability.Record(adv)
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err := WriteStatusFrame(stream, true, nil)
	clearWriteDeadline(stream)
	return err
}

// PublishReachability sends advert to the manager (direct dial) over op
// 0x06 and waits for the ack. The advert's Peer must be the caller's
// own PeerID; At should be time.Now at the call site.
func PublishReachability(ctx context.Context, tr Transport, manager core.PeerID, managerAddrs []netip.AddrPort, adv ReachabilityAdvert) error {
	conn, err := tr.Dial(ctx, manager, managerAddrs)
	if err != nil {
		return fmt.Errorf("relay: reachability dial manager: %w", err)
	}
	defer conn.Close()
	st, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return fmt.Errorf("relay: reachability open stream: %w", err)
	}
	defer st.Close()
	if err := WriteKind(st, byte(transport.StreamControl)); err != nil {
		return fmt.Errorf("relay: reachability write kind: %w", err)
	}
	if err := writeControlOp(st, controlOpReachability); err != nil {
		return fmt.Errorf("relay: reachability write op: %w", err)
	}
	body, err := json.Marshal(adv)
	if err != nil {
		return err
	}
	if err := WriteFrame(st, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), adv.Peer[:]...), Payload: body}); err != nil {
		return fmt.Errorf("relay: reachability write advert: %w", err)
	}
	setReadDeadline(st, time.Now().Add(joinReadTimeout))
	_, err = ReadStatusFrame(st)
	clearReadDeadline(st)
	if err != nil {
		return fmt.Errorf("relay: reachability read ack: %w", err)
	}
	return nil
}
