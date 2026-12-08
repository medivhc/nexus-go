package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// Endpoint is where a relay stream terminates when it is addressed to this
// node (target == self). The reader yields the concatenated payloads of
// the incoming RelayFrames; the writer wraps each Write as one RelayFrame
// back to the requester. I1 leaves Endpoint unset in the daemon (no local
// delivery yet; M4/M5 plug in their handlers later). Tests use an echo
// endpoint.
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
// Admission (R129): the requester AND the target must both be roster
// members. A non-member request is refused (status frame + log line) and
// the stream is closed; nothing is forwarded.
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
	// consumed here when terminating), so read it raw.
	first, err := ReadRawFrame(stream)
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
		return f.refuse(stream, requester, "requester is not a roster member")
	}
	if !isRosterMember(f.Store, target) {
		return f.refuse(stream, requester, "target is not a roster member")
	}

	if target == f.Self {
		return f.terminate(ctx, conn, stream, requester, target)
	}
	return f.forward(ctx, stream, requester, target, first)
}

func (f *Forwarder) refuse(stream Stream, requester core.PeerID, reason string) error {
	_ = WriteStatusFrame(stream, false, []byte(reason))
	f.logf("relay refused requester=%x: %s", requester, reason)
	return errors.New("relay: " + reason)
}

// terminate delivers a relay stream addressed to this node to the local
// Endpoint.
func (f *Forwarder) terminate(ctx context.Context, conn Conn, stream Stream, requester, target core.PeerID) error {
	if f.Endpoint == nil {
		return f.refuse(stream, requester, "no local relay endpoint on this node")
	}
	if err := WriteStatusFrame(stream, true, nil); err != nil {
		return fmt.Errorf("relay: write ack: %w", err)
	}
	fs := newFrameStream(stream, requester)
	return f.Endpoint.ServeRelay(ctx, requester, fs, fs)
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
	if _, err := ReadStatusFrame(leg); err != nil {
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
