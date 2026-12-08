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
// Frozen-interface notes (Step 0 contract, NOT changed by this package):
//
//   - internal/transport.Conn returns quic.Stream by value. In quic-go
//     v0.54.0 quic.Stream is a concrete struct with unexported fields and
//     an embedded sync.Mutex, so it can neither be fabricated by a fake
//     transport nor returned by any implementation without tripping
//     `go vet` ("copies lock value"). M6 therefore works against the
//     narrow relay-local interfaces in stream.go (Stream/Conn/Transport),
//     which mirror the frozen shapes but carry an io.ReadWriteCloser
//     stream. The real QUIC wiring lives in cmd/nexus/quictransport.go,
//     which implements relay.Transport directly over quic-go (pointer
//     streams, no value copies). When M1 revises transport.Conn to use a
//     Stream interface, a ~20-line adapter can replace that file.
//   - identity.Store has no RosterVersion accessor and no Join import
//     method; JoinHandler uses the optional RosterVersioner interface when
//     the store implements it (falling back to len(roster)), and the CLI
//     persists Join results through the concrete file store in cmd/nexus.
//   - identity.NewJoinCode (scaffold) returns a random code with no root
//     binding; the manager therefore remembers issued codes itself
//     (JoinCodeVerifier, implemented by the CLI file store) and verifies
//     code/expiry/revocation against that registry. When M2 lands the
//     root-bound code, VerifyCode gains the signature check behind the
//     same interface.
//   - Join dials with a zero PeerID: the joiner does not know the manager's
//     PeerID yet. A zero PeerID means "accept any ed25519 certificate and
//     learn the peer from it" (see Join and quictransport.go). M1's Dial
//     must support this or provide an equivalent join path.
//   - Roster-entry signatures use the canonical bytes in sign.go. That
//     byte layout is the alignment point with M2: if M2 picks a different
//     canonical form, this one function changes.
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
//     goes to an Endpoint hook, which the I1 daemon leaves unset (M4/M5
//     plug it in later).
//   - SPK-1: quic-go v0.54.0 has no native multipath; relay paths are
//     Path.Via=relay over application-level aggregation (DESIGN D1).
package relay
