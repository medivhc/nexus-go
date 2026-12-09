// Package relay implements M6 (relay pool, join protocol, relay forwarding)
// for iteration I1, the minimal set from DESIGN M6.
//
// Wire conventions (DESIGN §4, M6 stream kinds):
//
//   - Every QUIC stream starts with one kind byte: 0x01 control, 0x05 relay.
//     The caller writes the kind byte; OpenStream(kind) does NOT write it,
//     and AcceptStream returns the stream with the kind byte still to read.
//     The daemon reads the first byte to dispatch.
//   - A 0x01 control stream carries one op byte after the kind byte (see
//     roster_sync.go for the op table): 0x01 join, 0x02 roster-sync,
//     0x03 roster-notice. The join handler's own layout is unchanged
//     after the op byte.
//   - After the kind byte (and op byte, on 0x01), a stream carries
//     uvarint-length-prefixed protobuf frames (see frame.go). Join uses
//     wire.Handshake then node.JoinRequest on a 0x01 stream; the manager
//     answers with one status frame (join.go). Roster-sync uses a 9-byte
//     request frame and a status frame carrying the version or the full
//     roster + revocation list (roster_sync.go).
//   - A 0x05 relay stream carries RelayFrames. The first frame establishes
//     the session (target_peer_id); the relay answers with one status frame
//     (ack/refuse) and then pumps RelayFrames both ways (forward.go).
//     The establishment frame's payload carries the originator stamp
//     (32 bytes, set by the first relay hop) — or, for a first-join
//     attempt from a not-yet-member, the one-byte join marker (0x01),
//     consumed at the first hop (see Forwarder.Handle).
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
//     Endpoint still wins, and M4 plugs its terminal handler in through
//     Server.OnTerminalStream (direct 0x02 streams and relayed 0x02
//     streams both land there; admission is the handler's job).
//   - Joining via a relay (JoinWithOptions): direct first, then
//     Pool.DialViaAny over the local roster's relay candidates, or forced
//     via --via-relay (dial the relay by address, identity from its
//     certificate). Both need the manager's PeerID from the local roster;
//     a first-time joiner with no roster dials direct only — unless it
//     passes --via-relay with --expect-peer (the manager PeerID supplied
//     out of band): the relay admits the not-yet-member on the join
//     marker, and the manager still decides on the code (I2 Phase 1).
//   - Roster sync (I2 Phase 1, roster_sync.go): the manager is the
//     version authority; members pull via op 0x02 (version query, then a
//     pull only when the manager is newer), on daemon start, every 5
//     minutes, on trigger (manual refresh, roster notice, connection
//     from the manager). The manager best-effort notifies members with
//     op 0x03 after a roster change (RosterWatcher, dial-out). Revocation
//     rides with the roster (the pull carries the revoked list, which
//     JoinResponse cannot); newly revoked peers lose their live
//     connections (Server.TerminatePeers).
//   - SPK-1: quic-go v0.54.0 has no native multipath; relay paths are
//     Path.Via=relay over application-level aggregation (DESIGN D1).
//
// I4 (m6-multipath) additions, all inside this package unless noted:
//
//   - Connection migration (legacy 10): transport.Migrator — AddPath /
//     Probe / Switch inside internal/transport (migrate.go); the frozen
//     Conn/Path interfaces do not move.
//   - M6 full (legacy 16): NAT probing + rendezvous (nat.go, ops 0x04 /
//     0x05), LAN discovery with same-subnet gating (lan.go), Peer
//     Transit multi-hop (pool.DialTransit + endpoint kind 0x05),
//     root-signed connection config (connconfig.go, R126), reachability
//     adverts (reachability.go, op 0x08, R133).
//   - P1/P2 (legacy 17): probe cache in Pool (Probe/ProbeCached/
//     RelayStatus) + ListPaths/ListRelays (paths.go, local view
//     only). The proto RPCs are implemented, not proposed:
//     RoutingService.ListPaths/ListRelays (proto/nexus/v1/routing,
//     internal/control/routing_service.go) were approved in I4-TASK
//     §4 and landed with the I4 multipath track.
//   - HTTP-over-QUIC via relay (legacy 18): the relayed control endpoint
//     routes 0x01 through dispatchControl, so Connect/HTTP rides the
//     relayed stream like a direct one.
//   - Fault injection (I4-TASK §4): fault_test.go (relay death, roster
//     change, clock jump) + Aggregate failover after primary removal
//     (transport/aggregate_test.go); real-machine evidence is in the
//     track report.
package relay
