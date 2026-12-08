// Package relay implements M6 (relay pool, join protocol, relay forwarding)
// for iteration I1, the minimal set from DESIGN M6.
//
// Wire conventions (DESIGN §4, M6 stream kinds):
//
//   - Every QUIC stream starts with one kind byte: 0x01 control, 0x05 relay.
//     The caller writes the kind byte; OpenStream(kind) does NOT write it,
//     and AcceptStream returns the stream with the kind byte still to read.
//     The daemon reads the first byte to dispatch.
//   - After the kind byte, a stream carries uvarint-length-prefixed protobuf
//     frames (see frame.go). Join uses wire.Handshake then node.JoinRequest
//     on a 0x01 stream; the manager answers with one status frame (join.go).
//   - A 0x05 relay stream carries RelayFrames. The first frame establishes
//     the session (target_peer_id); the relay answers with one status frame
//     (ack/refuse) and then pumps RelayFrames both ways (forward.go).
//
// Trust model (SCOPE §2): a join code opens the door; inside the network
// there are no gates. Relay admission only checks roster membership (R129).
// No roles, no approvals, no per-action authorization anywhere in this
// package.
//
// Frozen-interface notes (Step 0 contract; integration history):
//
//   - transport.Conn used to return quic.Stream by value. In quic-go
//     v0.54.0 quic.Stream is a concrete struct with unexported fields and
//     an embedded sync.Mutex, so it could neither be fabricated by a fake
//     transport nor returned by any implementation without tripping
//     `go vet` ("copies lock value"). M6 first worked around it with the
//     narrow relay-local interfaces in stream.go; the I1 integration then
//     fixed the contract itself (main ed3f1eb: the Stream interface, which
//     *quic.Stream satisfies) and added transport_adapter.go, the single
//     place where relay.Transport meets transport.Transport. The
//     relay-local interfaces stay: they keep relay tests fakeable and
//     relay code free of quic-go types.
//   - identity.Store now exposes RosterVersion() and ApplyJoinResult, and
//     FileStore.IssueJoinCode/VerifyJoinCode implement the root-bound code
//     registry the join handler needs. The JoinCodeVerifier interface
//     (join.go) is CheckCode/ConsumeCode — check first, consume only after
//     the response is sent, so a lost response does not burn the code —
//     satisfied by a small adapter in cmd/nexus, not by the store itself
//     (method names differ: Check/ConsumeJoinCode). RosterVersioner
//     matches FileStore.RosterVersion's (uint64, error) signature.
//   - Join dials with a zero PeerID: the joiner does not know the
//     manager's PeerID yet. A zero PeerID means "accept any ed25519
//     certificate and learn the peer from it" (M1 supports it;
//     Conn.RemotePeerID, added to the frozen interface at integration).
//   - Roster-entry signatures use identity.DeviceSigningBytes (sign.go
//     delegates). M6's earlier duplicate canonical form did NOT match
//     M2's and is gone; there is exactly one form now.
//
// I1 simplifications (documented, not hidden):
//
//   - Manager address: `nexus join` takes --via <addr> or NEXUS_MANAGER.
//     No rendezvous / LAN discovery in I1 (later iteration).
//   - A relayed Conn carries exactly one logical stream (RelayConn). The
//     relay stream itself is the channel; multiplexed relayed streams and
//     datagrams over relay are post-I1.
//   - Peer Transit (R132) beyond one hop is structurally the same forward
//     path but untested in I1; local delivery on the target (target == self)
//     goes to an Endpoint hook. The Server installs a built-in join
//     endpoint by default (relayed 0x01 streams terminate at JoinHandler,
//     which is what makes joining via a relay possible); an explicit
//     Endpoint still wins, and M4/M5 plug theirs in later.
//   - Joining via a relay (JoinWithOptions): direct first, then
//     Pool.DialViaAny over the local roster's relay candidates, or forced
//     via --via-relay (dial the relay by address, identity from its
//     certificate). Both need the manager's PeerID from the local roster;
//     a first-time joiner with no roster dials direct only.
//   - SPK-1: quic-go v0.54.0 has no native multipath; relay paths are
//     Path.Via=relay over application-level aggregation (DESIGN D1).
package relay
