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
// sends it empty, and each relay stamps in the originator it resolved
// (a 32-byte PeerID) before forwarding, so the terminating node learns
// who the stream is from — its QUIC peer is only the previous hop. An
// empty payload means the immediate peer is the originator. Since the
// I2 review-1 fix (Mj1) a 32-byte stamp is believed ONLY from a
// relay-capable immediate peer (roster caps relay=1): a non-relay
// member's stamp is ignored and the originator is forced to the
// authenticated peer.
//
// Honest boundary — Mj1 is still OPEN, the gate does not discriminate
// in production today: DefaultCaps() gives EVERY member relay=1, so
// a forged stamp from any member is still believed. The gate is real
// logic (TestForwarderIgnoresForgedOriginatorFromMember proves it
// with synthetic caps), but it only bites once roster caps actually
// differentiate relay capability. Until the I4 verifiable-stamp
// protocol lands, a member CAN impersonate another member over a
// relay, and TerminatePeer attribution can be evaded that way. A
// literal "always force originator = requester" would break multi-hop
// relaying and first-join-via-relay (on the second hop the immediate
// peer IS the relay), so the gate stays as the least-bad interim
// shape — not as a fix.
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
	// The rule is "only a relay may stamp": a 32-byte payload is
	// believed ONLY when the authenticated immediate peer is itself a
	// relay (its roster entry carries caps relay=1) — i.e. this frame
	// was stamped by a previous hop forwarding someone else's stream,
	// which is how a multi-hop originator reaches the terminating
	// node (and how a first join via relay reaches the manager with
	// the joiner's identity, not the relay's). In every other case
	// the originator is forced to the authenticated immediate peer
	// (requester) and a client-supplied 32-byte stamp is ignored: a
	// member could otherwise stamp another member's PeerID and have
	// the terminating node attribute the stream to that member
	// (session Owner, TerminatePeer, roster-sync caller identity).
	// "No gates after entry" (SCOPE §2) means no roles/approvals
	// inside the network — it does not mean members may impersonate
	// each other.
	//
	// Residual trust (honest boundary): a relay-capable member
	// stamping a false originator is still believed, because a relay
	// is trusted to attest the originator it forwards — that is the
	// relay trust model itself. Telling a relay's stamp from a
	// relay-capable member's forgery needs a verifiable stamp in the
	// RelayFrame protocol (I4 item). In production today there are
	// no non-relay members at all (DefaultCaps gives every member
	// relay=1), so this rule closes the hole for nobody yet — it is
	// interim shape, kept so multi-hop relaying and
	// first-join-via-relay keep working until the I4 protocol
	// arrives. A literal "always force originator = requester"
	// would break both: on the second hop the immediate peer IS the
	// relay, so the manager would roster the relay as the joiner.
	originator := requester
	if len(fr.GetPayload()) == 32 {
		if dev, ok := findRoster(f.Store, requester); ok && dev.Caps["relay"] == "1" {
			copy(originator[:], fr.GetPayload())
		} else {
			f.logf("relay: ignoring originator stamp from non-relay requester %x", requester)
		}
	}
	// Stamp the resolved originator into the frame the next hop sees,
	// so it can resolve the same identity (a re-marshal of the frame
	// just parsed; it cannot fail).
	fr.Payload = append([]byte(nil), originator[:]...)
	first, err = proto.Marshal(&fr)
	if err != nil {
		return fmt.Errorf("relay: marshal stamped establishment frame: %w", err)
	}

	if target == f.Self {
		return f.terminate(ctx, conn, stream, originator, target)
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
