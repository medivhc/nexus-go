package terminal

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Remote exchanges: this daemon as a client of another daemon's
// Manager, over one 0x02 stream per exchange. Every exchange starts
// with the kind byte 0x02 (the caller writes it; OpenStream does not),
// then length-prefixed JSON frames (see wire.go).

// openTerminalStream dials peer and opens a 0x02 stream on it, writing
// the kind byte. The caller owns closing the stream and the connection.
func (m *Manager) openTerminalStream(ctx context.Context, dev core.Device) (Conn, Stream, error) {
	if m.Dialer == nil {
		return nil, nil, fmt.Errorf("terminal: no dialer: cannot reach device %q", dev.Name)
	}
	conn, err := m.Dialer.Dial(ctx, dev.PeerID, dev.Addrs)
	if err != nil {
		return nil, nil, err
	}
	if conn == nil {
		// Last line of defence (I5-D4): Dial must never return
		// (nil, nil), but if any dial path ever does, fail the
		// exchange instead of panicking on conn.OpenStream below
		// and taking the daemon's terminal RPC handler — and the
		// daemon — down with it.
		return nil, nil, fmt.Errorf("terminal: dial to %q returned no connection and no error", dev.Name)
	}
	stream, err := conn.OpenStream(0x02)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("terminal: open terminal stream to %q: %w", dev.Name, err)
	}
	if _, err := stream.Write([]byte{0x02}); err != nil {
		_ = stream.Close()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("terminal: write stream kind to %q: %w", dev.Name, err)
	}
	return conn, stream, nil
}

// readFirstFrame reads the first response frame of an exchange with a
// deadline, translating an err frame into a Go error carrying the
// remote's reason. The timeout is the caller's Manager frame timeout.
func readFirstFrame(stream Stream, timeout time.Duration) (*wireFrame, error) {
	setFrameDeadline(stream, timeout)
	defer clearFrameDeadline(stream)
	f, err := readFrame(stream)
	if err != nil {
		return nil, err
	}
	if f.Type == "err" {
		return nil, fmt.Errorf("terminal: remote refused: %s", f.Msg)
	}
	return f, nil
}

func (m *Manager) openRemote(ctx context.Context, dev core.Device, command string) (string, error) {
	conn, stream, err := m.openTerminalStream(ctx, dev)
	if err != nil {
		return "", err
	}
	defer func() { _ = stream.Close(); _ = conn.Close() }()
	setFrameDeadline(stream, m.frameTimeout())
	if err := writeFrame(stream, &wireFrame{Type: "open", Command: command, Cols: 80, Rows: 24}); err != nil {
		return "", fmt.Errorf("terminal: send open to %q: %w", dev.Name, err)
	}
	f, err := readFirstFrame(stream, m.frameTimeout())
	if err != nil {
		return "", err
	}
	if f.Type != "opened" || f.ID == "" {
		return "", fmt.Errorf("terminal: unexpected reply to open from %q: %q", dev.Name, f.Type)
	}
	s := &session{
		rec: SessionRecord{
			ID: f.ID, Device: dev.Name, Command: command,
			State: core.SessionAttached, Cols: 80, Rows: 24,
			Remote: true, Owner: hex.EncodeToString(m.SelfPeer[:]),
		},
		subs:     map[*subscriber]struct{}{},
		ownerHex: hex.EncodeToString(m.SelfPeer[:]),
		journal:  journalPath(m.Dir, f.ID),
		logf:     m.logf,
	}
	m.mu.Lock()
	m.sessions[f.ID] = s
	m.mu.Unlock()
	m.logf("terminal: opened remote session %s on %q", f.ID, dev.Name)
	m.saveSoon()
	return f.ID, nil
}

// remoteAttachPump is the read side of one remote attach: it owns the
// current 0x02 stream, re-dials on failure, and forwards output
// chunks to sub.ch in order, exactly once. nextSeq is the offset the
// next chunk must start at; a chunk that straddles it is trimmed.
type remoteAttachPump struct {
	mgr     *Manager
	sess    *session
	dev     core.Device
	sub     *subscriber
	ctx     context.Context
	mu      sync.Mutex
	stream  Stream
	conn    Conn
	nextSeq int64
	stopped bool
	// pending is input that arrived while no stream was up (the
	// first dial, or a re-dial after a cut). It is flushed in order
	// by attachOnce once the stream is established, so input sent
	// in the dial window is not silently dropped (I2 integration
	// catch, 2026-12-09: a piped-stdin client sends its input
	// within milliseconds of the handshake — before the pump's
	// first dial completes — and the old sendInput refused it with
	// "not currently connected", which the Connect handler
	// swallowed; interactive typing after the dial worked, so
	// manual testing never saw it). Bounded: a client that floods
	// a dead session gets an error instead of unbounded growth.
	pending      [][]byte
	pendingBytes int
	// writeMu serialises frame writes on the current stream:
	// sendInput's fast path, flushPending and sendResize must not
	// interleave bytes.
	writeMu sync.Mutex
	// migRemote is the remote address of the current connection
	// (captured once at attach, see remoteOf in migrate.go), and
	// migEgress is the source address the OS currently uses to
	// reach it (recorded at attach, updated on each successful
	// Migrate). Both are guarded by mu; the migration loop reads
	// them to decide whether an address change moved this
	// connection's egress.
	migRemote netip.AddrPort
	migEgress netip.Addr
}

// maxPendingInputBytes caps input queued while the pump has no stream.
const maxPendingInputBytes = 64 * 1024

func (p *remoteAttachPump) closeCurrent() {
	p.mu.Lock()
	if p.stream != nil {
		_ = p.stream.Close()
		p.stream = nil
	}
	if p.conn != nil {
		_ = p.conn.Close()
		p.conn = nil
	}
	p.mu.Unlock()
	// The pump holds no live connection any more (redial cycle,
	// detach, or run exit): it is not a migration candidate until
	// the next attachOnce registers it again.
	p.mgr.migrationUnregister(p)
}

func (p *remoteAttachPump) sendInput(data []byte) error {
	// writeMu is outermost here and in flushPending/sendResize, so
	// a fast-path write can never overtake frames a flush is
	// sending, and queued input keeps its order.
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	p.mu.Lock()
	// A stopped pump will never deliver anything again (its run()
	// has returned: session ended, unknown session, or detach), so
	// input must fail loudly instead of queueing onto a dead pump
	// and reporting success. This is distinct from "no stream yet"
	// below, where the pump is alive and re-dialing.
	if p.stopped {
		p.mu.Unlock()
		return fmt.Errorf("terminal: session %q attach has ended; input was not sent", p.sess.rec.ID)
	}
	s := p.stream
	if s == nil || len(p.pending) > 0 {
		// No stream yet (or earlier input still queued): hold it
		// for the next attachOnce flush, in order. The queue is
		// bounded; over it, the input is refused loudly instead
		// of growing without bound on a dead session.
		if p.pendingBytes+len(data) > maxPendingInputBytes {
			p.mu.Unlock()
			return fmt.Errorf("terminal: session %q input queue full (%d bytes pending); input was not sent", p.sess.rec.ID, p.pendingBytes)
		}
		p.pending = append(p.pending, append([]byte(nil), data...))
		p.pendingBytes += len(data)
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()
	setFrameDeadline(s, p.mgr.frameTimeout())
	err := writeFrame(s, &wireFrame{Type: "input", Data: data})
	clearFrameDeadline(s)
	return err
}

// flushPending sends input queued while the stream was down, in
// order, before forward() starts reading. It holds writeMu for the
// whole flush so a concurrent sendInput cannot jump the queue. On a
// write error the unsent tail goes back on the queue for the next
// re-dial.
func (p *remoteAttachPump) flushPending(s Stream) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	p.mu.Lock()
	pending := p.pending
	p.pending = nil
	p.pendingBytes = 0
	p.mu.Unlock()
	for i, data := range pending {
		setFrameDeadline(s, p.mgr.frameTimeout())
		err := writeFrame(s, &wireFrame{Type: "input", Data: data})
		clearFrameDeadline(s)
		if err != nil {
			p.mu.Lock()
			rest := pending[i:]
			p.pending = append(rest, p.pending...)
			for _, d := range rest {
				p.pendingBytes += len(d)
			}
			p.mu.Unlock()
			return err
		}
	}
	return nil
}

func (p *remoteAttachPump) sendResize(cols, rows int) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	p.mu.Lock()
	s := p.stream
	p.mu.Unlock()
	if s == nil {
		return fmt.Errorf("terminal: session %q is not currently connected (re-dial in progress); resize was not sent", p.sess.rec.ID)
	}
	setFrameDeadline(s, p.mgr.frameTimeout())
	err := writeFrame(s, &wireFrame{Type: "resize", Cols: cols, Rows: rows})
	clearFrameDeadline(s)
	return err
}

// run loops: attach, forward, and on any stream error re-dial and
// resume from nextSeq. It ends when ctx ends or the subscription is
// closed; then it closes the subscriber channel.
func (p *remoteAttachPump) run() {
	// stopped is set before the subscriber channel closes, so a
	// SendInput racing the detach sees the pump as stopped (and
	// fails) rather than queueing onto a dead pump. Defers run LIFO,
	// so this is declared last to execute first, ahead of
	// closeCurrent and sub.close.
	defer p.sub.close()
	defer p.closeCurrent()
	defer func() {
		p.mu.Lock()
		p.stopped = true
		p.mu.Unlock()
	}()
	backoff := 200 * time.Millisecond
	for {
		if err := p.attachOnce(); err != nil {
			if p.ctx.Err() != nil {
				return
			}
			// The session may have died remotely (unknown session)
			// or the network may be down: keep retrying while the
			// client is attached — the session's fate is decided by
			// the remote daemon, and a transient drop must not kill
			// the attach. But an explicit "unknown session" refusal
			// is terminal: the session is gone, so the local ref is
			// marked dead (I5 A3: the kill=false fix — the pump is
			// the channel by which an attached client learns the
			// remote process ended).
			if errors.Is(err, errUnknownSession) {
				p.mgr.markRemoteDead(p.sess)
				return
			}
			// A silent retry leaves no trace when the attach
			// never lands (B1: the share-attach wedge was
			// diagnosed from an empty daemon log) — log every
			// failed attempt with its backoff, so a stuck pump
			// is visible in the log instead of invisible.
			p.mgr.logf("terminal: attach to session %s on %q failed (%v); retrying in %v", p.sess.rec.ID, p.dev.Name, err, backoff)
			select {
			case <-p.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 200 * time.Millisecond
		if err := p.forward(); err != nil {
			if p.ctx.Err() != nil {
				return
			}
			// The owner sent "end": the remote process exited and
			// no more output will ever come. Mark the local ref
			// dead — before this fix the pump stopped here without
			// recording the death, so the ref stayed live until a
			// TerminatePeer or a kill=true close (I5 A3).
			if errors.Is(err, errSessionEnded) {
				p.mgr.markRemoteDead(p.sess)
				return
			}
			p.mgr.logf("terminal: attach to session %s on %q lost its stream (%v); re-dialing in %v", p.sess.rec.ID, p.dev.Name, err, backoff)
			p.closeCurrent()
			select {
			case <-p.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		return
	}
}

var errUnknownSession = errors.New("terminal: unknown session on remote daemon")

// errSessionEnded marks a remote session that will never produce output
// again (its process exited, or its owner was revoked). The pump stops
// re-dialing on it: resuming a dead session would replay its scrollback
// forever.
var errSessionEnded = errors.New("terminal: session ended on remote daemon")

// attachOnce dials and attaches, returning the first error (or nil when
// the resumed frame arrives and the stream is ready to forward).
func (p *remoteAttachPump) attachOnce() error {
	conn, stream, err := p.mgr.openTerminalStream(p.ctx, p.dev)
	if err != nil {
		return err
	}
	setFrameDeadline(stream, p.mgr.frameTimeout())
	attachErr := func(err error) error {
		_ = stream.Close()
		_ = conn.Close()
		return err
	}
	if err := writeFrame(stream, &wireFrame{Type: "attach", ID: p.sess.rec.ID, From: p.nextSeq}); err != nil {
		return attachErr(fmt.Errorf("terminal: send attach: %w", err))
	}
	f, err := readFrame(stream)
	clearFrameDeadline(stream)
	if err != nil {
		return attachErr(err)
	}
	if f.Type == "err" {
		if f.Msg == "unknown session" {
			return attachErr(errUnknownSession)
		}
		return attachErr(fmt.Errorf("terminal: remote refused attach: %s", f.Msg))
	}
	if f.Type != "resumed" {
		return attachErr(fmt.Errorf("terminal: unexpected reply to attach: %q", f.Type))
	}
	// The server replays from f.From (the oldest byte it still holds);
	// never go backwards: if we already have bytes past f.From, the
	// trimming in forward() drops the overlap.
	if f.From > p.nextSeq {
		p.nextSeq = f.From
	}
	p.mu.Lock()
	p.conn = conn
	p.stream = stream
	// Record the migration baseline for this connection (see
	// migrate.go): the remote, read once here before any migration
	// can run on this connection, and the egress the OS uses for it
	// now. A failed egress lookup leaves migEgress invalid, which
	// makes the next address change attempt a migration
	// conservatively instead of skipping it.
	p.migRemote = remoteOf(conn, p.dev)
	if eg, err := p.mgr.egressFor(p.migRemote); err == nil {
		p.migEgress = eg
	} else {
		p.migEgress = netip.Addr{}
	}
	p.mu.Unlock()
	// Registered only now that the stream is up: the migration loop
	// must never see a pump whose connection is not yet attached.
	p.mgr.migrationRegister(p)
	// The stream is established: flush input queued while dialing,
	// before forward() starts reading. A flush error is an attach
	// error — run() closes the stream and retries, and the unsent
	// tail is back on the queue for the next attempt.
	if err := p.flushPending(stream); err != nil {
		return attachErr(err)
	}
	return nil
}

// forward reads out frames from the current stream until it errors or
// the context ends, trimming overlap and dropping (not blocking) when
// the local subscriber is slow.
//
// Liveness (§8.1): every read carries a rolling deadline of
// streamLivenessTimeout, refreshed on each frame. The server sends an
// "hb" frame while the session is idle, so any frame — data or
// heartbeat — proves the path alive. Silence past the timeout means
// the path is dead: silent one-way loss produces no error of its own,
// and without this deadline forward() would block until the QUIC idle
// timeout (60s) while the session kept running on the far side. The
// read error makes run() re-dial and resume from nextSeq.
func (p *remoteAttachPump) forward() error {
	p.mu.Lock()
	stream := p.stream
	p.mu.Unlock()
	for {
		_ = stream.SetReadDeadline(time.Now().Add(p.mgr.livenessTimeout()))
		f, err := readFrame(stream)
		if err != nil {
			if p.ctx.Err() != nil {
				return nil
			}
			return err
		}
		if f.Type != "out" {
			if f.Type == "end" {
				return errSessionEnded
			}
			// "hb" (and anything else): liveness only.
			continue
		}
		data := f.Data
		seq := f.Seq
		// Trim the already-received prefix of a straddling chunk.
		if seq < p.nextSeq {
			skip := p.nextSeq - seq
			if skip >= int64(len(data)) {
				continue
			}
			data = data[skip:]
			seq = p.nextSeq
		}
		// A gap means the server evicted scrollback we had not
		// received (or the local queue dropped chunks): record it by
		// jumping forward; the client sees the jump in Seq.
		if seq > p.nextSeq {
			p.nextSeq = seq
		}
		c := chunk{Stream: f.Stream, Seq: seq, Data: data}
		p.nextSeq += int64(len(data))
		p.sub.send(c)
		select {
		case <-p.ctx.Done():
			return nil
		default:
		}
	}
}

func (m *Manager) attachRemote(ctx context.Context, s *session, fromSeq int64) (*Subscription, error) {
	dev, err := m.resolveDevice(s.rec.Device)
	if err != nil {
		return nil, err
	}
	sub := &subscriber{ch: make(chan chunk, SubscriberQueueCap)}
	s.mu.Lock()
	if s.subs == nil {
		s.subs = map[*subscriber]struct{}{}
	}
	s.subs[sub] = struct{}{}
	if s.rec.State != core.SessionDead {
		s.rec.State = core.SessionAttached
	}
	s.mu.Unlock()
	// The pump owns its own cancellable context, derived from the
	// attach call's context: when the caller detaches, cancel ends
	// the pump and closes the channel.
	pctx, cancel := context.WithCancel(ctx)
	pump := &remoteAttachPump{mgr: m, sess: s, dev: dev, sub: sub, ctx: pctx, nextSeq: fromSeq}
	go pump.run()
	return &Subscription{
		ID:        s.rec.ID,
		Replay:    nil, // replay arrives on C, in order, from the server
		C:         sub.ch,
		SendInput: pump.sendInput,
		Resize:    pump.sendResize,
		Close: func() {
			cancel()
			// Close the current stream/conn now, not only via
			// ctx cancellation: forward() blocks in a readFrame
			// with no deadline, and nothing else closes the
			// stream — without this the pump goroutine and the
			// whole QUIC connection leak on every detach.
			// closeCurrent is locked and idempotent (run()'s
			// defer calls it too).
			pump.closeCurrent()
			s.unsubscribe(sub)
			if s.subCount() == 0 {
				s.mu.Lock()
				if s.rec.State == core.SessionAttached {
					s.rec.State = core.SessionDetached
				}
				s.mu.Unlock()
				m.saveSoon()
			}
		},
	}, nil
}

func (m *Manager) execRemote(ctx context.Context, dev core.Device, req ExecRequest) (ExecResult, error) {
	return m.execRemoteStream(ctx, dev, req, nil)
}

// execRemoteStream is execRemote with live output: "out" frames are
// forwarded to onChunk as they arrive (a nil onChunk just collects).
// The exchange is wire-compatible with the old buffered server: the
// frame types and order are unchanged, only the timing moved — a
// server that still buffers sends all "out" frames before "res", and
// this loop handles that exactly as before.
//
// Resumable (§8.1): the exec carries a client-chosen id, and the
// server journals its output under it. When the stream dies mid-exec
// — silent loss, or any read error — this loop re-dials (the Dialer
// races direct against relay, so a dead direct path falls through to
// the relay) and sends "resume-exec" with the last received offset;
// the server replays the missed bytes and the exec continues, its
// output delivered exactly once (replays are trimmed by seq, like the
// attach pump). The loop gives up after maxExecResumeAttempts (or
// when the caller's ctx ends) and only then reports "outcome
// unknown". A server refusal ("err" frame, including "unknown exec"
// for a journal that is gone) is terminal and returns at once.
func (m *Manager) execRemoteStream(ctx context.Context, dev core.Device, req ExecRequest, onChunk func(stream string, data []byte)) (ExecResult, error) {
	timeoutMs := req.Timeout.Milliseconds()
	if req.Timeout <= 0 {
		timeoutMs = DefaultExecTimeout.Milliseconds()
	}
	id := newExecID()
	res := ExecResult{ExitCode: -1}
	var lastSeq int64
	attempts := 0
	backoff := 200 * time.Millisecond
	sentExec := false
	for {
		if ctx.Err() != nil {
			return ExecResult{}, ctx.Err()
		}
		conn, stream, err := m.openTerminalStream(ctx, dev)
		if err != nil {
			if ctx.Err() != nil {
				return ExecResult{}, ctx.Err()
			}
			attempts++
			if attempts >= maxExecResumeAttempts {
				return ExecResult{}, fmt.Errorf("terminal: exec on %q failed to (re)connect after %d attempts (outcome unknown): %w", dev.Name, attempts, err)
			}
			if !m.sleepOrDone(ctx, backoff) {
				return ExecResult{}, ctx.Err()
			}
			backoff = nextBackoff(backoff)
			continue
		}
		// Cancel propagation (I4 M9): the caller's ctx can end while
		// the remote command still runs (agent Cancel). Tell the
		// server explicitly with a "cancel" frame — a bare stream
		// close would only arm the resume grace, and the command
		// would keep running for up to execResumeGrace. The frame
		// is best-effort: if the path is already dead the write
		// fails and the server's grace kills the exec instead.
		watchDone := make(chan struct{})
		var stopWatch sync.Once
		stop := func() { stopWatch.Do(func() { close(watchDone) }) }
		go func() {
			select {
			case <-ctx.Done():
				_ = stream.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = writeFrame(stream, &wireFrame{Type: "cancel", ID: id})
				_ = stream.Close()
			case <-watchDone:
			}
		}()
		// Send "exec" on the first attempt, "resume-exec" on later
		// ones. A failed write leaves sentExec false, so the next
		// attempt re-sends "exec" with the same id: the server
		// creates the journal then, or resumes it from the start
		// when it already exists.
		setFrameDeadline(stream, m.frameTimeout())
		var werr error
		if sentExec {
			werr = writeFrame(stream, &wireFrame{Type: "resume-exec", ID: id, From: lastSeq})
		} else {
			werr = writeFrame(stream, &wireFrame{Type: "exec", ID: id, Argv: req.Argv, Env: req.Env, TimeoutMs: timeoutMs})
		}
		clearFrameDeadline(stream)
		if werr != nil {
			stop()
			_ = stream.Close()
			_ = conn.Close()
			if ctx.Err() != nil {
				return ExecResult{}, ctx.Err()
			}
			attempts++
			if attempts >= maxExecResumeAttempts {
				return ExecResult{}, fmt.Errorf("terminal: exec on %q failed to (re)connect after %d attempts (outcome unknown): %w", dev.Name, attempts, werr)
			}
			if !m.sleepOrDone(ctx, backoff) {
				return ExecResult{}, ctx.Err()
			}
			backoff = nextBackoff(backoff)
			continue
		}
		sentExec = true
		// Read loop: rolling liveness deadline, refreshed on every
		// frame. The server sends "hb" while the exec is silent, so
		// a long quiet exec (sleep 40; echo) does not trip it — only
		// a dead path does. The exec's own timeout still bounds the
		// whole exchange server-side; the caller's ctx bounds this
		// loop's retries.
		streamFailed := false
		for {
			_ = stream.SetReadDeadline(time.Now().Add(m.livenessTimeout()))
			f, err := readFrame(stream)
			if err != nil {
				// The watch above closed the stream because ctx
				// ended: report the cancellation, not the close,
				// so the caller (agent Cancel) sees its own reason.
				if ctx.Err() != nil {
					stop()
					return ExecResult{}, ctx.Err()
				}
				streamFailed = true
				break
			}
			switch f.Type {
			case "hb":
				continue
			case "err":
				stop()
				_ = stream.Close()
				_ = conn.Close()
				// The caller cancelled while the server was
				// reporting the same cancellation back (the
				// exec's ctx ends with "context canceled" and
				// the server forwards it as an err frame):
				// report the caller's own reason, not the echo.
				if ctx.Err() != nil {
					return ExecResult{}, ctx.Err()
				}
				if f.Msg == "unknown exec" && sentExec {
					return ExecResult{}, fmt.Errorf("terminal: exec on %q cannot resume (the server forgot it; outcome unknown)", dev.Name)
				}
				return ExecResult{}, fmt.Errorf("terminal: remote refused exec: %s", f.Msg)
			case "out":
				data := f.Data
				seq := f.Seq
				if seq < lastSeq {
					skip := lastSeq - seq
					if skip >= int64(len(data)) {
						continue
					}
					data = data[skip:]
					seq = lastSeq
				}
				if seq > lastSeq {
					// The journal evicted bytes we never saw:
					// jump. The output is incomplete.
					res.Truncated = true
					lastSeq = seq
				}
				if onChunk != nil && len(data) > 0 {
					streamName := f.Stream
					if streamName == "" {
						streamName = "stdout"
					}
					onChunk(streamName, data)
				}
				switch f.Stream {
				case "stderr":
					res.Stderr = appendCapped(res.Stderr, data)
					if len(res.Stderr) >= MaxExecOutputBytes {
						res.Truncated = true
					}
				default:
					res.Stdout = appendCapped(res.Stdout, data)
					if len(res.Stdout) >= MaxExecOutputBytes {
						res.Truncated = true
					}
				}
				lastSeq += int64(len(data))
			case "res":
				stop()
				_ = stream.Close()
				_ = conn.Close()
				res.ExitCode = f.Code
				res.Timeout = f.Timeout
				res.Truncated = res.Truncated || f.Truncated
				return res, nil
			}
		}
		if streamFailed {
			stop()
			_ = stream.Close()
			_ = conn.Close()
			attempts++
			if attempts >= maxExecResumeAttempts {
				return ExecResult{}, fmt.Errorf("terminal: connection to %q lost during exec (the command may or may not have run; outcome unknown)", dev.Name)
			}
			if !m.sleepOrDone(ctx, backoff) {
				return ExecResult{}, ctx.Err()
			}
			backoff = nextBackoff(backoff)
			continue
		}
	}
}

// sleepOrDone waits for backoff or the caller's ctx to end. It reports
// whether the wait completed (false means the ctx ended).
func (m *Manager) sleepOrDone(ctx context.Context, backoff time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(backoff):
		return true
	}
}

// nextBackoff doubles the resume backoff up to 5s, mirroring the
// attach pump's re-dial backoff.
func nextBackoff(b time.Duration) time.Duration {
	if b < 5*time.Second {
		return b * 2
	}
	return b
}

// appendCapped appends at most up to MaxExecOutputBytes, keeping the head.
func appendCapped(dst, src []byte) []byte {
	if len(dst) >= MaxExecOutputBytes {
		return dst
	}
	room := MaxExecOutputBytes - len(dst)
	if len(src) > room {
		src = src[:room]
	}
	return append(dst, src...)
}

// closeProbeTimeout bounds the kill=false close probe (see
// probeRemoteDead): a dead session answers "end" at once, a live one
// heartbeats within a second, so 3s only ever binds when the owner
// is silent — and then the ref is left live, not guessed dead.
const closeProbeTimeout = 3 * time.Second

// markRemoteDead records that a remote session's process has ended:
// the owner told us ("end" frame, or "unknown session"), or the
// close probe saw it end. It is the remote half of what the local
// pump does on process exit (pumpSession): the record keeps its
// scrollback, but its state is dead and it is persisted at once.
// Idempotent: several pumps can learn the same death at once.
func (m *Manager) markRemoteDead(s *session) {
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return
	}
	s.dead = true
	s.rec.State = core.SessionDead
	s.mu.Unlock()
	m.logf("terminal: remote session %s ended", s.rec.ID)
	m.saveSoon()
}

// closeRemote closes a session on its owning daemon over a 0x02
// close frame (I4 M4 polish, proposal §4): the owner executes the
// same close (kill flag included) and replies "ok". For kill=true
// the local ref is marked dead, like TerminatePeer marks a remote
// ref. For kill=false the owner hangs up and the process decides:
// the ref is marked dead only once the process is known to have
// exited — the close probe (probeRemoteDead) asks the owner right
// after the close, and an attached pump learns the same thing from
// the owner's "end" frame (see remoteAttachPump.run). A process
// that ignores SIGHUP keeps running and the ref stays live, until
// a kill=true retry or a later attach learns it ended.
func (m *Manager) closeRemote(ctx context.Context, s *session, kill bool) error {
	dev, err := m.resolveDevice(s.rec.Device)
	if err != nil {
		return err
	}
	conn, stream, err := m.openTerminalStream(ctx, dev)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close(); _ = conn.Close() }()
	setFrameDeadline(stream, m.frameTimeout())
	if err := writeFrame(stream, &wireFrame{Type: "close", ID: s.rec.ID, Kill: kill}); err != nil {
		return fmt.Errorf("terminal: send close to %q: %w", dev.Name, err)
	}
	f, err := readFirstFrame(stream, m.frameTimeout())
	if err != nil {
		return err
	}
	if f.Type != "ok" {
		return fmt.Errorf("terminal: unexpected reply to close from %q: %q", dev.Name, f.Type)
	}
	if !kill {
		// Graceful: the process may already have exited on the
		// hangup (a plain sleep dies at once), or may still be
		// running (it ignores SIGHUP). Ask the owner which — a
		// probe that sees "end" marks the ref dead here; anything
		// else leaves it live, and the next attach (or an
		// attached pump) learns a later exit.
		if m.probeRemoteDead(ctx, s) {
			m.markRemoteDead(s)
		}
		return nil
	}
	m.markRemoteDead(s)
	s.mu.Lock()
	subs := make([]*subscriber, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.subs = map[*subscriber]struct{}{}
	s.mu.Unlock()
	for _, sub := range subs {
		sub.close()
	}
	s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session closed]\n")})
	m.logf("terminal: closed remote session %s on %q", s.rec.ID, dev.Name)
	m.saveSoon()
	return nil
}

// probeRemoteDead asks the owner whether a remote session has
// ended, with a one-shot attach exchange. From is the end of time,
// so the owner sends no replay: a dead session answers "resumed"
// and then "end" at once (its subscriber channel is already
// closed); a live one answers "resumed" and then heartbeats, which
// is the early "alive" verdict. A silent owner (or a dead dial)
// leaves the question open — the ref stays live, never guessed
// dead. The probe is a transient attach on the owner (its state
// flips Attached and back to Detached when the stream closes); it
// registers no subscriber on this daemon.
func (m *Manager) probeRemoteDead(ctx context.Context, s *session) bool {
	dev, err := m.resolveDevice(s.rec.Device)
	if err != nil {
		return false
	}
	conn, stream, err := m.openTerminalStream(ctx, dev)
	if err != nil {
		return false
	}
	defer func() { _ = stream.Close(); _ = conn.Close() }()
	setFrameDeadline(stream, m.frameTimeout())
	if err := writeFrame(stream, &wireFrame{Type: "attach", ID: s.rec.ID, From: int64(math.MaxInt64)}); err != nil {
		return false
	}
	_ = stream.SetReadDeadline(time.Now().Add(closeProbeTimeout))
	_ = stream.SetWriteDeadline(time.Time{})
	for {
		f, err := readFrame(stream)
		if err != nil {
			return false
		}
		switch f.Type {
		case "end":
			return true
		case "err":
			// "unknown session": the owner has no such session
			// any more (evicted after death) — it is gone.
			return f.Msg == "unknown session"
		case "hb":
			return false
		default:
			// "resumed", or output still arriving while the
			// process dies: keep reading until "end" or the
			// deadline proves it is still alive.
		}
	}
}

func (m *Manager) resizeRemote(ctx context.Context, s *session, cols, rows int) error {
	dev, err := m.resolveDevice(s.rec.Device)
	if err != nil {
		return err
	}
	conn, stream, err := m.openTerminalStream(ctx, dev)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close(); _ = conn.Close() }()
	setFrameDeadline(stream, m.frameTimeout())
	if err := writeFrame(stream, &wireFrame{Type: "resize", ID: s.rec.ID, Cols: cols, Rows: rows}); err != nil {
		return fmt.Errorf("terminal: send resize to %q: %w", dev.Name, err)
	}
	f, err := readFirstFrame(stream, m.frameTimeout())
	if err != nil {
		return err
	}
	if f.Type != "ok" {
		return fmt.Errorf("terminal: unexpected reply to resize from %q: %q", dev.Name, f.Type)
	}
	s.mu.Lock()
	s.rec.Cols = cols
	s.rec.Rows = rows
	s.mu.Unlock()
	m.saveSoon()
	return nil
}
