package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// Persistent control channel (I4, legacy 6): a standing member→manager
// subscription over one 0x01 control stream (op 0x05), replacing the
// dial-out notice (op 0x03) as the primary revocation-propagation
// path. The dial-out notice stays as the fallback for members that
// are not subscribed (old binaries, a channel that is down).
//
// Wire format, after the stream kind byte and the op byte:
//
//	client -> server: one raw frame, the 8-byte big-endian local
//	                   roster version (the subscribe request).
//	server -> client: one status frame (ok = subscribed, error =
//	                   refused with a reason, e.g. not the manager
//	                   or not a roster member).
//	server -> client: raw 8-byte big-endian version frames — the
//	                   current version immediately when it is newer
//	                   than the subscriber's (replay on
//	                   (re)subscribe), then one per roster change.
//	client -> server: raw 8-byte big-endian ack frames, one per
//	                   version frame received (delivery receipt).
//
// Delivery, stated plainly: a version frame means "the manager's
// roster is at least this version — pull". The ack means "the frame
// arrived", not "the pull applied": a member that acked and then
// failed to pull still converges, because on (re)subscribe it reports
// its actual local version and the manager replays when newer, and
// the 5-minute periodic pull (Syncer) is the final backstop. The
// ack exists so the manager can see which subscribers are keeping up
// (SubscriberRegistry.Acked), not as a correctness mechanism.
//
// The channel carries versions only, never roster contents: the
// member pulls the roster over the existing authenticated sync
// exchange (op 0x02), which checks the root and the version. A
// version frame from anyone but the manager is worthless — the
// stream is authenticated by the QUIC handshake (the manager's
// certificate) or, on a relayed dial, by the relay-named target plus
// the membership check on the server side.

// subscribeWriteTimeout bounds one broadcast/replay write to a
// subscriber. A stuck subscriber must not stall the broadcast to the
// others: on timeout the subscriber is dropped and its stream closed.
const subscribeWriteTimeout = 5 * time.Second

// controlChannelRetryDelay is the first reconnect delay after the
// channel drops; it doubles to controlChannelMaxRetryDelay.
const controlChannelRetryDelay = 2 * time.Second
const controlChannelMaxRetryDelay = 30 * time.Second

// --- manager side: subscriber registry ---

// subscriber is one live subscription: the stream the manager writes
// version frames to, plus the last version the member acked.
type subscriber struct {
	peer   core.PeerID
	stream Stream
	// writeMu serialises Broadcast writes against the initial
	// replay write (two goroutines, one stream).
	writeMu sync.Mutex
	mu      sync.Mutex
	acked   uint64
	ackedAt time.Time
}

// SubscriberRegistry holds the manager's live subscriptions. It is
// owned by the Server; the RosterWatcher broadcasts through it.
type SubscriberRegistry struct {
	mu   sync.Mutex
	subs map[core.PeerID]*subscriber
}

// NewSubscriberRegistry returns an empty registry.
func NewSubscriberRegistry() *SubscriberRegistry {
	return &SubscriberRegistry{subs: map[core.PeerID]*subscriber{}}
}

// Add registers a subscription, replacing any previous one for the
// same peer (a re-subscribe supersedes the old stream, which the
// old handler closes on exit).
func (r *SubscriberRegistry) Add(peer core.PeerID, stream Stream, localVersion uint64) *subscriber {
	sub := &subscriber{peer: peer, stream: stream, acked: localVersion, ackedAt: time.Now()}
	r.mu.Lock()
	r.subs[peer] = sub
	r.mu.Unlock()
	return sub
}

// Remove unregisters the subscription for peer, but only when it is
// still the registered one (a re-subscribe must not be removed by the
// old handler's exit).
func (r *SubscriberRegistry) Remove(peer core.PeerID, sub *subscriber) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.subs[peer] == sub {
		delete(r.subs, peer)
	}
}

// Ack records that peer received (and acked) version.
func (r *SubscriberRegistry) Ack(peer core.PeerID, version uint64) {
	r.mu.Lock()
	sub, ok := r.subs[peer]
	r.mu.Unlock()
	if !ok {
		return
	}
	sub.mu.Lock()
	if version > sub.acked {
		sub.acked = version
	}
	sub.ackedAt = time.Now()
	sub.mu.Unlock()
}

// Acked returns the last version peer acked and when, or false when
// peer has no live subscription.
func (r *SubscriberRegistry) Acked(peer core.PeerID) (uint64, time.Time, bool) {
	r.mu.Lock()
	sub, ok := r.subs[peer]
	r.mu.Unlock()
	if !ok {
		return 0, time.Time{}, false
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	return sub.acked, sub.ackedAt, true
}

// Count returns the number of live subscriptions.
func (r *SubscriberRegistry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.subs)
}

// Broadcast writes version to every live subscriber. A failed or
// timed-out write drops that subscriber (its stream is closed; the
// member reconnects and re-subscribes). Broadcast never blocks on a
// single subscriber: each write carries its own deadline and the
// registry lock is not held across writes.
func (r *SubscriberRegistry) Broadcast(version uint64) {
	r.mu.Lock()
	subs := make([]*subscriber, 0, len(r.subs))
	for _, sub := range r.subs {
		subs = append(subs, sub)
	}
	r.mu.Unlock()
	var frame [8]byte
	binary.BigEndian.PutUint64(frame[:], version)
	for _, sub := range subs {
		if err := sub.write(frame[:]); err != nil {
			r.Remove(sub.peer, sub)
			_ = sub.stream.Close()
		}
	}
}

// write sends one version frame to this subscriber under a deadline.
func (s *subscriber) write(frame []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	setWriteDeadline(s.stream, time.Now().Add(subscribeWriteTimeout))
	err := WriteRawFrame(s.stream, frame)
	clearWriteDeadline(s.stream)
	return err
}

// --- manager side: serve subscriptions ---

// SubscribeHandler serves op 0x05 subscribe exchanges on the manager.
// Only the managing device serves them, and only to roster members —
// the same admission as roster-sync. A revoked peer is refused here
// because it is no longer a member (and the handshake layer already
// refused it when the transport was built with a Revoked callback).
type SubscribeHandler struct {
	Store identity.Store
	Subs  *SubscriberRegistry
	// Logger, if non-nil, receives one line per refused subscribe
	// and per dropped subscriber.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (h *SubscribeHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

func (h *SubscribeHandler) subs() *SubscriberRegistry {
	if h.Subs != nil {
		return h.Subs
	}
	return NewSubscriberRegistry()
}

// HandleAs runs one subscribe exchange: read the subscriber's local
// version, admit (manager + member), register, replay the current
// version when newer, then read ack frames until the member
// disconnects. It returns nil on a clean disconnect; a refused
// subscribe returns the refusal error.
func (h *SubscribeHandler) HandleAs(ctx context.Context, peer core.PeerID, stream Stream) error {
	// Admission timing (see RosterSyncHandler): read the request
	// frame first, then check, then refuse with a status frame — a
	// refusal before the read would deadlock a client that already
	// wrote its subscribe frame.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	req, err := ReadRawFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("control-channel: read subscribe: %w", err)
	}
	if len(req) != 8 {
		return h.fail(stream, peer, errors.New("control-channel: malformed subscribe (want 8-byte version)"))
	}
	localVersion := binary.BigEndian.Uint64(req)

	// Manager-only: a member serves nothing but a refusal.
	if _, err := h.Store.Root(); err != nil {
		return h.fail(stream, peer, errors.New("control-channel: this device is not the manager"))
	}
	if !isRosterMember(h.Store, peer) {
		return h.fail(stream, peer, errors.New("control-channel: subscriber is not a roster member"))
	}
	roster, err := h.Store.Roster()
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("control-channel: read roster: %w", err))
	}
	current := rosterVersion(h.Store, roster)

	sub := h.subs().Add(peer, stream, localVersion)
	defer func() {
		h.subs().Remove(peer, sub)
		_ = stream.Close()
	}()

	// Accept, then replay the current version when the subscriber
	// is behind — the (re)subscribe convergence step.
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err = WriteStatusFrame(stream, true, nil)
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("control-channel: write accept: %w", err)
	}
	if current > localVersion {
		var frame [8]byte
		binary.BigEndian.PutUint64(frame[:], current)
		if err := sub.write(frame[:]); err != nil {
			h.logf("control-channel: replay to %x failed: %v", peer, err)
			return err
		}
	}

	// Ack loop: the member acks each version frame it receives. A
	// read error is a disconnect (or a dead connection), not a
	// failure — return nil so the server logs nothing.
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		ack, err := ReadRawFrame(stream)
		if err != nil {
			return nil
		}
		if len(ack) != 8 {
			h.logf("control-channel: malformed ack from %x (%d bytes), dropping", peer, len(ack))
			return nil
		}
		h.subs().Ack(peer, binary.BigEndian.Uint64(ack))
	}
}

// fail refuses the subscribe with a reason frame (bounded write).
func (h *SubscribeHandler) fail(stream Stream, peer core.PeerID, err error) error {
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, false, []byte(err.Error()))
	clearWriteDeadline(stream)
	h.logf("control-channel refused peer=%x: %v", peer, err)
	return err
}

// --- member side: the channel client ---

// ControlChannel is the member side of the persistent control
// channel: it subscribes to the manager, reads version frames, acks
// each one, and calls OnVersion so the caller can pull the roster
// (the daemon wires Syncer.Trigger). It reconnects with backoff
// until ctx ends; it never fails the daemon.
type ControlChannel struct {
	Transport Transport
	Store     identity.Store
	Pool      *PoolImpl
	Self      core.PeerID
	// OnVersion, when set, is called for every version frame
	// received (including the (re)subscribe replay). It runs on the
	// channel's goroutine and must not block long.
	OnVersion func(version uint64)
	// RetryDelay is the first reconnect delay; zero means
	// controlChannelRetryDelay. MaxRetryDelay caps the backoff;
	// zero means controlChannelMaxRetryDelay.
	RetryDelay    time.Duration
	MaxRetryDelay time.Duration
	// Logger, if non-nil, receives one line per connect, version
	// received, and reconnect.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (c *ControlChannel) logf(format string, args ...any) {
	if c.Logger != nil {
		c.Logger.Printf(format, args...)
	}
}

func (c *ControlChannel) retryDelay() time.Duration {
	if c.RetryDelay > 0 {
		return c.RetryDelay
	}
	return controlChannelRetryDelay
}

func (c *ControlChannel) maxRetryDelay() time.Duration {
	if c.MaxRetryDelay > 0 {
		return c.MaxRetryDelay
	}
	return controlChannelMaxRetryDelay
}

// Run subscribes and stays subscribed until ctx ends. A manager with
// no recorded identity, a dial failure, or a dropped connection all
// just delay the next attempt (backoff, doubling to the cap). The
// backoff resets after a subscription that received at least one
// version frame — a channel that was live and then dropped retries
// promptly, while one that never connects backs off.
func (c *ControlChannel) Run(ctx context.Context) {
	delay := c.retryDelay()
	for {
		gotFrame, err := c.subscribeOnce(ctx)
		if err == nil {
			return // ctx ended
		}
		if ctx.Err() != nil {
			return
		}
		if gotFrame {
			delay = c.retryDelay()
		}
		c.logf("control channel: %v (retry in %s)", err, delay)
		if !sleepCtx(ctx, delay) {
			return
		}
		delay = min(delay*2, c.maxRetryDelay())
	}
}

// subscribeOnce dials the manager, subscribes with the local roster
// version, and reads version frames until the connection drops or
// ctx ends. It returns (gotFrame, nil) only when ctx ended; any other
// return is a failure the caller retries, with gotFrame reporting
// whether at least one version frame arrived (for the backoff reset).
func (c *ControlChannel) subscribeOnce(ctx context.Context) (bool, error) {
	ms, ok := c.Store.(ManagerSource)
	if !ok {
		return false, errors.New("control-channel: this store records no manager (re-join to record it)")
	}
	rec, err := ms.Manager()
	if err != nil {
		return false, fmt.Errorf("control-channel: no manager recorded: %w", err)
	}
	addrs := ResolveManagerAddrs(c.Store, rec)
	if len(addrs) == 0 {
		return false, fmt.Errorf("control-channel: manager %x has no addresses to dial", rec.Peer)
	}
	conn, err := dialManagerForSync(ctx, c.Transport, c.Pool, rec.Peer, addrs)
	if err != nil {
		return false, fmt.Errorf("control-channel: dial manager: %w", err)
	}
	defer conn.Close()
	// A cancelled context must unblock the read loop below: stream
	// reads do not watch ctx, so close the connection when ctx ends
	// (Close is idempotent; the deferred Close above is the second
	// call). Without this the channel would hang shutdown until the
	// manager closed the stream. The watcher exits when this
	// subscription ends (done), so a reconnect does not leak one.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return false, fmt.Errorf("control-channel: open control stream: %w", err)
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		return false, fmt.Errorf("control-channel: write stream kind: %w", err)
	}
	if err := writeControlOp(stream, controlOpSubscribe); err != nil {
		return false, fmt.Errorf("control-channel: write control op: %w", err)
	}
	local, err := localRosterVersion(c.Store)
	if err != nil {
		return false, fmt.Errorf("control-channel: read local version: %w", err)
	}
	var req [8]byte
	binary.BigEndian.PutUint64(req[:], local)
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err = WriteRawFrame(stream, req[:])
	clearWriteDeadline(stream)
	if err != nil {
		return false, fmt.Errorf("control-channel: write subscribe: %w", err)
	}
	// The manager answers the subscribe with a status frame first:
	// ok = subscribed, error = refused with a reason.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	_, err = ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return false, fmt.Errorf("control-channel: manager refused subscribe: %w", err)
	}
	c.logf("control channel: subscribed to manager %x at local version %d", rec.Peer, local)
	gotFrame := false
	for {
		frame, err := ReadRawFrame(stream)
		if err != nil {
			if ctx.Err() != nil {
				return gotFrame, nil
			}
			return gotFrame, fmt.Errorf("control-channel: read version: %w", err)
		}
		if len(frame) != 8 {
			return gotFrame, fmt.Errorf("control-channel: malformed version frame (%d bytes)", len(frame))
		}
		version := binary.BigEndian.Uint64(frame)
		gotFrame = true
		// Ack the delivery, then tell the caller to pull. The ack
		// carries a write deadline so a dead stream cannot hang
		// the read loop.
		setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
		ackErr := WriteRawFrame(stream, frame)
		clearWriteDeadline(stream)
		if ackErr != nil {
			return gotFrame, fmt.Errorf("control-channel: write ack: %w", ackErr)
		}
		c.logf("control channel: manager roster version %d", version)
		if c.OnVersion != nil {
			c.OnVersion(version)
		}
	}
}

// localRosterVersion reads the store's roster version (0 when the
// roster is unreadable — the manager then replays its current
// version, which is the safe direction).
func localRosterVersion(store identity.Store) (uint64, error) {
	roster, err := store.Roster()
	if err != nil {
		return 0, err
	}
	return rosterVersion(store, roster), nil
}

// sleepCtx sleeps d or returns false when ctx ends first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
