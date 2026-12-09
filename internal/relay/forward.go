package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// Endpoint is where a relay stream terminates when it is addressed to this
// node (target == self). The reader yields the concatenated payloads of
// the incoming RelayFrames; the writer wraps each Write as one RelayFrame
// back to the requester. The Server installs a built-in join endpoint by
// default (relayed 0x01 streams terminate at JoinHandler); a Forwarder
// used directly with Endpoint nil still refuses termination, and M4/M5
// plug in their handlers later. Tests use an echo endpoint.
type Endpoint interface {
	ServeRelay(ctx context.Context, from core.PeerID, r io.Reader, w io.Writer) error
}

// Forwarder serves 0x05 relay streams (DESIGN M6, R129/R132).
//
// Stream layout (after the kind byte, already consumed by the dispatcher):
//
//	requester -> RelayFrame{target_peer_id, payload}   (establishment)
//	relay     -> status frame: ok (ack) or error + reason
//	then RelayFrames flow both ways until either side closes.
//
// The establishment frame's payload names the originator: the requester
// sends a verifiable stamp (see stamp.go), and each relay verifies it
// and forwards it verbatim, so the terminating node learns a verified
// originator — its QUIC peer is only the previous hop. An empty payload
// means the immediate peer is the originator. Since I4 (Mj1) a stamp is
// believed ONLY when its signature verifies under the signer's key and
// the signer is a roster member: a member can no longer stamp another
// member's PeerID, because only the originator holds its device key.
// The old bare 32-byte stamp is never believed any more (treated as
// unstamped). The production-default proof is
// TestForwarderAcceptsValidSelfStampEndToEnd: every member carries
// DefaultCaps (relay=1 for all), a forger's stamp is refused, and a
// normal relayed stream still terminates with the true originator.
//
// Residual trust (honest boundary): a relay on the path is trusted for
// the attestation of its own direct peer — it terminates TLS from that
// peer, so its word about who connected to it is the only word there
// is. A relay that observed a valid stamp can also replay it to another
// relay inside the stamp's ±120s window (see stamp.go). Neither lets a
// member as *requester* fabricate another member's stamp, which is what
// Mj1 closes; both are inside the relay-trust boundary, because a relay
// on the path can already read and modify the victim's traffic.
//
// Admission (R129): the requester AND the target must both be roster
// members. A non-member request is refused (status frame + log line) and
// the stream is closed; nothing is forwarded.
//
// Exception (I2 Phase 1, first join via relay): a non-member requester
// carrying the join marker (establishment payload [0x01]) is forwarded
// when the target is a member. The marker grants passage only: the
// terminating endpoint serves the join exchange, and the manager's
// JoinHandler still decides admission on the join code. See Handle for
// the invariant later endpoints (M4/M5) must uphold.
//
// A stream addressed to this node terminates at Endpoint. Any other target
// is dialed (one hop); the downstream leg is established (its own ack)
// before the requester is acked, so a successful DialVia means the path
// is up end to end. Multi-hop transit (R132) follows the same code path
// hop by hop; I1 tests a single hop.
type Forwarder struct {
	Self      core.PeerID
	Store     identity.Store
	Transport Transport
	Endpoint  Endpoint
	// Logger, if non-nil, receives one line per refused forward.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (f *Forwarder) logf(format string, args ...any) {
	if f.Logger != nil {
		f.Logger.Printf(format, args...)
	}
}

// Handle serves one relay stream. It returns when the stream ends or is
// refused.
func (f *Forwarder) Handle(ctx context.Context, conn Conn, stream Stream) error {
	requester, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("relay: unauthenticated requester: %w", err)
	}

	// The establishment frame is forwarded verbatim to the next hop (or
	// consumed here when terminating), so read it raw. The read is
	// bounded: a peer that opens a relay stream and then goes silent
	// must not hold this handler goroutine forever.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	first, err := ReadRawFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("relay: read establishment frame: %w", err)
	}
	var fr nexusv1.RelayFrame
	if err := proto.Unmarshal(first, &fr); err != nil {
		return fmt.Errorf("relay: bad establishment frame: %w", err)
	}
	if len(fr.GetTargetPeerId()) != 32 {
		return f.refuse(stream, requester, "target_peer_id is not 32 bytes")
	}
	var target core.PeerID
	copy(target[:], fr.GetTargetPeerId())

	if !isRosterMember(f.Store, requester) {
		// First-join exception (I2 Phase 1): a requester that is not
		// (yet) a roster member may still relay a JOIN attempt to a
		// roster member, when the establishment frame carries the
		// join marker (relayJoinMarker, one byte 0x01). The marker
		// is consumed at this first hop — the originator stamp below
		// overwrites the payload — and it grants passage only, never
		// admission: the terminating endpoint serves join (0x01) to
		// anyone, but the manager's JoinHandler still decides on the
		// join code, and a non-manager target refuses for lack of a
		// root key. Without the marker a non-member is refused as
		// before.
		//
		// Security invariant for later iterations (M4/M5): the
		// endpoint that terminates a relayed stream MUST check roster
		// membership of `from` before serving any non-join kind
		// (0x02 terminal, 0x03 service, ...). The marker lets the
		// stream reach the target; it must never become a free pass
		// to a non-join handler. Today the control endpoint refuses
		// every non-0x01 kind outright, so the invariant holds by
		// construction.
		if len(fr.GetPayload()) != 1 || fr.GetPayload()[0] != relayJoinMarker {
			return f.refuse(stream, requester, "requester is not a roster member")
		}
		f.logf("relayed join attempt from non-member %x to %x", requester, target)
	}
	if !isRosterMember(f.Store, target) {
		return f.refuse(stream, requester, "target is not a roster member")
	}

	// Originator: the device this relayed stream ultimately comes from.
	// The rule is "only a verifiable stamp is believed": a stampLen
	// payload must carry a signature that verifies under the signer's
	// key with the signer in the roster (stamp.go) — a member cannot
	// fabricate another member's stamp, because only the originator
	// holds its device key. In every other case the originator is the
	// authenticated immediate peer (requester): an empty payload, a
	// first-join marker, or a legacy bare 32-byte stamp (never
	// believed any more) all resolve to the peer the TLS handshake
	// authenticated. "No gates after entry" (SCOPE §2) means no
	// roles/approvals inside the network — it does not mean members
	// may impersonate each other.
	//
	// A valid stamp is forwarded verbatim to the next hop (no
	// re-signing: the terminating node verifies the same signature).
	// When no valid stamp arrived, this relay attests the resolved
	// originator with its own key before forwarding, so a multi-hop
	// originator still reaches the terminating node (and a first join
	// via relay still reaches the manager with the joiner's identity,
	// not the relay's — the I2 regression this preserves). The
	// attestation is built on the forward path only; a terminating hop
	// needs no outgoing frame.
	originator := requester
	stamped := false
	switch {
	case len(fr.GetPayload()) == 0:
		// Unstamped: originator is the authenticated immediate peer.
	case len(fr.GetPayload()) == 1 && fr.GetPayload()[0] == relayJoinMarker:
		// First-join marker: consumed at this hop. The originator is
		// the immediate peer (the joiner); the marker grants passage
		// only, never admission (JoinHandler still decides on the
		// code). The outgoing frame carries this relay's attestation
		// instead (stamped stays false).
	case len(fr.GetPayload()) == stampLen:
		// Verifiable stamp: fail-closed on any verification failure.
		verified, err := verifyStamp(fr.GetPayload(), target, func(p core.PeerID) bool {
			_, ok := findRoster(f.Store, p)
			return ok
		}, time.Now())
		if err != nil {
			return f.refuse(stream, requester, err.Error())
		}
		originator = verified
		stamped = true
	case len(fr.GetPayload()) == 32:
		// Legacy bare stamp (pre-I4): never believed. Treated as
		// unstamped — the originator is the authenticated peer — and
		// replaced by this relay's attestation on the forward path,
		// so a forger's bare stamp dies here instead of travelling
		// onward.
		f.logf("relay: ignoring legacy 32-byte originator stamp from %x", requester)
	default:
		return f.refuse(stream, requester, fmt.Sprintf("malformed establishment payload (%d bytes)", len(fr.GetPayload())))
	}

	if target == f.Self {
		return f.terminate(ctx, conn, stream, originator, target)
	}
	// Forwarding: the next hop needs a verifiable stamp for the
	// originator. A valid stamp that arrived is forwarded verbatim;
	// otherwise this relay attests the resolved originator itself
	// (a re-marshal of the frame just parsed; it cannot fail).
	if !stamped {
		self, priv := f.Store.Self()
		if len(priv) == 0 {
			return f.refuse(stream, requester, "cannot attest originator: no local key")
		}
		fr.Payload = SignOriginatorStamp(priv, self, target, originator, time.Now())
	}
	first, err = proto.Marshal(&fr)
	if err != nil {
		return fmt.Errorf("relay: marshal stamped establishment frame: %w", err)
	}
	return f.forward(ctx, stream, requester, target, first)
}

func (f *Forwarder) refuse(stream Stream, requester core.PeerID, reason string) error {
	// Bound the refusal write (N5, same budget as the join handler's
	// response write): a peer that stops reading must not hold this
	// handler goroutine forever.
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, false, []byte(reason))
	clearWriteDeadline(stream)
	f.logf("relay refused requester=%x: %s", requester, reason)
	return errors.New("relay: " + reason)
}

// terminate delivers a relay stream addressed to this node to the local
// Endpoint. `from` is the originator resolved in Handle (the device the
// stream ultimately comes from), not the previous hop: for a relayed
// join the endpoint must roster the joiner, not the relay that delivered
// the stream.
func (f *Forwarder) terminate(ctx context.Context, conn Conn, stream Stream, from core.PeerID, target core.PeerID) error {
	if f.Endpoint == nil {
		return f.refuse(stream, from, "no local relay endpoint on this node")
	}
	// Bound the ack write (N5, same budget as refuse above): a peer
	// that stops reading must not hold this goroutine forever.
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err := WriteStatusFrame(stream, true, nil)
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("relay: write ack: %w", err)
	}
	fs := newFrameStream(stream, from)
	return f.Endpoint.ServeRelay(ctx, from, fs, fs)
}

// forward dials the target, establishes the downstream leg, acks the
// requester, then pumps frames both ways until one side ends.
func (f *Forwarder) forward(ctx context.Context, stream Stream, requester, target core.PeerID, first []byte) error {
	targetDev, ok := findRoster(f.Store, target)
	if !ok {
		return f.refuse(stream, requester, "target is not in the roster")
	}
	if len(targetDev.Addrs) == 0 {
		return f.refuse(stream, requester, "target has no addresses")
	}
	legConn, err := f.Transport.Dial(ctx, target, targetDev.Addrs)
	if err != nil {
		return f.refuse(stream, requester, fmt.Sprintf("dial target: %v", err))
	}
	leg, err := legConn.OpenStream(transport.StreamRelay)
	if err != nil {
		legConn.Close()
		return f.refuse(stream, requester, fmt.Sprintf("open stream to target: %v", err))
	}
	if err := WriteKind(leg, byte(transport.StreamRelay)); err != nil {
		legConn.Close()
		leg.Close()
		return f.refuse(stream, requester, fmt.Sprintf("write stream kind: %v", err))
	}
	if err := WriteRawFrame(leg, first); err != nil {
		legConn.Close()
		leg.Close()
		return f.refuse(stream, requester, fmt.Sprintf("forward establishment frame: %v", err))
	}
	// The downstream leg acks only when its own downstream is up.
	// Bound the ack read (N3): without a deadline a target that
	// accepts the stream and then goes silent would hold this
	// forwarder goroutine — and the whole downstream leg — forever.
	// Same budget as establishRelayConn's ack read.
	setReadDeadline(leg, time.Now().Add(joinReadTimeout))
	_, err = ReadStatusFrame(leg)
	clearReadDeadline(leg)
	if err != nil {
		legConn.Close()
		leg.Close()
		return f.refuse(stream, requester, fmt.Sprintf("target refused: %v", err))
	}
	if err := WriteStatusFrame(stream, true, nil); err != nil {
		legConn.Close()
		leg.Close()
		return fmt.Errorf("relay: write ack: %w", err)
	}

	done := make(chan struct{}, 2)
	var wg sync.WaitGroup
	pump := func(dst, src Stream) {
		defer wg.Done()
		defer func() { done <- struct{}{} }()
		for {
			// Idle timeout: each wait for the next frame is bounded
			// (relayPumpIdleTimeout; see deadline.go for the basis).
			// A peer that stops sending — dead, not merely slow —
			// ends the pump instead of holding two goroutines and
			// both legs forever. The deadline is refreshed per
			// frame, so a live session is never cut for being old,
			// only for being idle.
			setReadDeadline(src, time.Now().Add(relayPumpIdleTimeout))
			fr, err := ReadRawFrame(src)
			if err != nil {
				return
			}
			if err := WriteRawFrame(dst, fr); err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go pump(leg, stream)
	go pump(stream, leg)
	// First direction to end wins; tear the other down with it.
	<-done
	_ = stream.Close()
	_ = leg.Close()
	_ = legConn.Close()
	wg.Wait()
	return nil
}

// isRosterMember reports whether peer is in the roster.
func isRosterMember(store identity.Store, peer core.PeerID) bool {
	_, ok := findRoster(store, peer)
	return ok
}
