package terminal

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// ServeStream is the server side of a 0x02 terminal stream: the kind
// byte has already been read by the dispatcher (relay.Server or the
// relay endpoint). It serves exactly one exchange — open, attach,
// exec, resize, or close — and then returns, closing the stream.
//
// Admission runs before any frame is read: the peer must be in the
// local roster and not revoked. A refused peer gets an err frame with
// the reason, so the dialer reports something actionable instead of a
// bare EOF. (Direct connections from revoked peers are already refused
// by relay.Server.handleConn; this check is what protects the relayed
// path, where the connection's peer is the relay, and the originator
// arrives as the `from` identity.)
func (m *Manager) ServeStream(ctx context.Context, peer core.PeerID, stream Stream) {
	defer stream.Close()
	if m.Roster == nil {
		writeErrFrame(stream, "terminal service has no roster configured")
		return
	}
	if _, ok := m.Roster.LookupPeer(peer); !ok {
		writeErrFrame(stream, "not a roster member")
		m.logf("terminal: refused 0x02 stream from non-member %x", peer)
		return
	}
	if m.Roster.IsRevoked(peer) {
		writeErrFrame(stream, "peer is revoked")
		m.logf("terminal: refused 0x02 stream from revoked peer %x", peer)
		return
	}
	setFrameDeadline(stream, FrameTimeout)
	f, err := readFrame(stream)
	clearFrameDeadline(stream)
	if err != nil {
		return
	}
	switch f.Type {
	case "open":
		m.serveOpen(ctx, peer, stream, f)
	case "attach":
		m.serveAttach(ctx, peer, stream, f)
	case "exec":
		m.serveExec(ctx, peer, stream, f)
	case "resize":
		m.serveResize(ctx, peer, stream, f)
	case "close":
		m.serveClose(ctx, peer, stream, f)
	default:
		writeErrFrame(stream, fmt.Sprintf("unknown terminal frame type %q", f.Type))
	}
}

func (m *Manager) serveOpen(ctx context.Context, peer core.PeerID, stream Stream, f *wireFrame) {
	id, err := m.openLocalFor(peer, f.Command, f.Cols, f.Rows)
	if err != nil {
		writeErrFrame(stream, err.Error())
		return
	}
	setFrameDeadline(stream, FrameTimeout)
	_ = writeFrame(stream, &wireFrame{Type: "opened", ID: id})
	clearFrameDeadline(stream)
}

// openLocalFor creates a local session owned by peer (the device that
// asked for it over the wire). Ownership is what TerminatePeer keys
// on when that peer is revoked.
func (m *Manager) openLocalFor(owner core.PeerID, command string, cols, rows int) (string, error) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", fmt.Errorf("terminal: manager is closed")
	}
	if len(m.sessions) >= MaxSessions {
		evicted := false
		for id, s := range m.sessions {
			if s.isDead() {
				delete(m.sessions, id)
				evicted = true
				if err := removeJournal(journalPath(m.Dir, id)); err != nil {
					m.logf("terminal: remove journal for evicted session %s: %v", id, err)
				}
				break
			}
		}
		if !evicted {
			m.mu.Unlock()
			return "", fmt.Errorf("terminal: too many sessions (%d); all are live", MaxSessions)
		}
	}
	m.mu.Unlock()

	handle, err := m.Executor.StartSession(context.Background(), command, cols, rows)
	if err != nil {
		return "", err
	}
	id := newSessionID()
	ownerHex := hex.EncodeToString(owner[:])
	s := &session{
		rec: SessionRecord{
			ID: id, Device: m.SelfName, Command: command,
			State: core.SessionDetached, Cols: cols, Rows: rows,
			CreatedAt: time.Now(),
			Owner:     ownerHex,
		},
		subs:     map[*subscriber]struct{}{},
		handle:   handle,
		ownerHex: ownerHex,
		journal:  journalPath(m.Dir, id),
		logf:     m.logf,
	}
	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	m.logf("terminal: opened session %s for peer %x (%q)", id, owner, command)
	m.saveSoon()
	m.pumpAdd()
	go m.pumpSession(s, handle)
	return id, nil
}

func (m *Manager) serveAttach(ctx context.Context, peer core.PeerID, stream Stream, f *wireFrame) {
	m.mu.Lock()
	s, ok := m.sessions[f.ID]
	m.mu.Unlock()
	if !ok || s.rec.Remote {
		// "unknown session" is a terminal refusal the client
		// recognises (errUnknownSession): retrying a dead session
		// forever would spin the re-dial loop.
		writeErrFrame(stream, "unknown session")
		return
	}
	sub, replay, _ := s.subscribe(f.From)
	defer s.unsubscribe(sub)
	s.mu.Lock()
	if s.rec.State != core.SessionDead {
		s.rec.State = core.SessionAttached
	}
	s.mu.Unlock()
	defer func() {
		if s.subCount() == 0 {
			s.mu.Lock()
			if s.rec.State == core.SessionAttached {
				s.rec.State = core.SessionDetached
			}
			s.mu.Unlock()
			m.saveSoon()
		}
	}()

	// The session may have been resized since the attach frame was
	// sent; honour the frame's size when present.
	if f.Cols > 0 && f.Rows > 0 {
		_ = m.Resize(ctx, f.ID, f.Cols, f.Rows)
	}

	// Input pump: stdin/resize frames in, until the client goes away.
	// It runs in its own goroutine; the output pump below is this
	// goroutine. Either side ending closes the stream for both.
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		for {
			fr, err := readFrame(stream)
			if err != nil {
				return
			}
			switch fr.Type {
			case "input":
				s.mu.Lock()
				h := s.handle
				s.mu.Unlock()
				if h != nil {
					_, _ = h.WriteInput(fr.Data)
				}
			case "resize":
				if fr.Cols > 0 && fr.Rows > 0 {
					_ = m.Resize(ctx, f.ID, fr.Cols, fr.Rows)
				}
			}
		}
	}()

	// Output pump: resumed first (so the client knows where replay
	// starts), then the replay, then live chunks from the subscriber
	// channel. A slow client drops chunks in its own queue (R08);
	// the write itself is bounded per frame by FrameTimeout so one
	// stuck client cannot hold this goroutine forever.
	setFrameDeadline(stream, FrameTimeout)
	if err := writeFrame(stream, &wireFrame{Type: "resumed", ID: f.ID, From: replayFrom(replay, f.From)}); err != nil {
		return
	}
	for _, c := range replay {
		if err := writeFrame(stream, &wireFrame{Type: "out", Stream: c.Stream, Seq: c.Seq, Data: c.Data}); err != nil {
			return
		}
	}
	clearFrameDeadline(stream)
	for {
		select {
		case <-ctx.Done():
			return
		case <-inputDone:
			return
		case c, ok := <-sub.ch:
			if !ok {
				// The session ended (process exited, or the peer
				// was revoked): tell the client no more output
				// will ever come, so it stops re-dialing instead
				// of resuming a dead session forever.
				setFrameDeadline(stream, FrameTimeout)
				_ = writeFrame(stream, &wireFrame{Type: "end"})
				clearFrameDeadline(stream)
				return
			}
			setFrameDeadline(stream, FrameTimeout)
			err := writeFrame(stream, &wireFrame{Type: "out", Stream: c.Stream, Seq: c.Seq, Data: c.Data})
			clearFrameDeadline(stream)
			if err != nil {
				return
			}
		}
	}
}

// replayFrom is the offset the replay actually starts at: the
// requested offset, or the oldest byte still held when it was evicted.
func replayFrom(replay []chunk, requested int64) int64 {
	if len(replay) == 0 {
		return requested
	}
	return replay[0].Seq
}

func (m *Manager) serveExec(ctx context.Context, peer core.PeerID, stream Stream, f *wireFrame) {
	if len(f.Argv) == 0 {
		writeErrFrame(stream, "exec needs a command")
		return
	}
	timeout := ClampExecTimeout(time.Duration(f.TimeoutMs) * time.Millisecond)
	setFrameDeadline(stream, FrameTimeout)
	defer clearFrameDeadline(stream)
	// Live output (I4 M4 polish): the executor streams chunks as they
	// arrive and each becomes an "out" frame at once, instead of the
	// old run-to-completion-then-send-all shape. The frame types and
	// order are unchanged ("out"* then "res"), so an old client that
	// collects "out" frames until "res" sees the same exchange, just
	// earlier. A write error means the caller went away: stop the
	// command by cancelling its context.
	execCtx, cancelExec := context.WithCancel(ctx)
	defer cancelExec()
	// Watch for the caller going away (I4 M9, remote-cancel fix):
	// a silent command produces no writes, so a write error alone
	// cannot notice the departure — the command would run to its
	// timeout on this daemon after the caller gave up on it. The
	// watcher reads the stream the client never writes to again
	// and cancels the exec when the stream ends.
	go m.watchExecClient(stream, cancelExec)
	// RunExecStream runs in a goroutine: the frame writes happen on
	// the caller's goroutine via the callback, and a write failure
	// must stop the command — the callback cancels execCtx, which
	// kills the process group through the executor's watchdog.
	var writeErr error
	var writeMu sync.Mutex
	seq := map[string]int64{"stdout": 0, "stderr": 0}
	resCh := make(chan execResultOrErr, 1)
	go func() {
		res, err := m.Executor.RunExecStream(execCtx, f.Argv, f.Env, timeout, func(streamName string, data []byte) {
			writeMu.Lock()
			defer writeMu.Unlock()
			if writeErr != nil {
				return
			}
			// Chunk at the wire size: a callback chunk is at most
			// OutputChunkBytes already, but clamp anyway so no
			// frame can exceed MaxFrameBytes.
			for off := 0; off < len(data); off += OutputChunkBytes {
				end := off + OutputChunkBytes
				if end > len(data) {
					end = len(data)
				}
				part := data[off:end]
				if err := writeFrame(stream, &wireFrame{Type: "out", Stream: streamName, Seq: seq[streamName], Data: part}); err != nil {
					writeErr = err
					cancelExec()
					return
				}
				seq[streamName] += int64(len(part))
			}
		})
		resCh <- execResultOrErr{res, err}
	}()
	r := <-resCh
	if r.err != nil {
		writeErrFrame(stream, r.err.Error())
		return
	}
	res := r.res
	// A write failure mid-stream already cancelled the command; the
	// result is moot and the stream is dead — do not try to send
	// "res" on it.
	writeMu.Lock()
	failed := writeErr
	writeMu.Unlock()
	if failed != nil {
		return
	}
	_ = writeFrame(stream, &wireFrame{Type: "res", Code: res.ExitCode, Timeout: res.Timeout, Truncated: res.Truncated})
}

type execResultOrErr struct {
	res ExecResult
	err error
}

// watchExecClient blocks reading the exec stream until the caller
// goes away, then cancels the exec's context (which kills the
// command's process group through the executor's watchdog). The
// client sends nothing after the "exec" frame, so the first read
// result — EOF or any error — means the caller is gone. The read has
// no deadline: the entry set one (FrameTimeout) for the frame
// exchange, and a firing read deadline would be misread as the caller
// leaving and kill a healthy long exec; the exec's own timeout is
// the bound. The watcher ends when the stream closes — ServeStream
// closes it when serveExec returns — so it never outlives the
// exchange.
func (m *Manager) watchExecClient(stream Stream, cancel context.CancelFunc) {
	_ = stream.SetReadDeadline(time.Time{})
	for {
		if _, err := readFrame(stream); err != nil {
			cancel()
			return
		}
		// The client never sends a frame after "exec"; ignore any
		// stray frame and keep watching.
	}
}

func (m *Manager) serveResize(ctx context.Context, peer core.PeerID, stream Stream, f *wireFrame) {
	if f.Cols <= 0 || f.Rows <= 0 {
		writeErrFrame(stream, "resize needs positive cols/rows")
		return
	}
	if err := m.Resize(ctx, f.ID, f.Cols, f.Rows); err != nil {
		writeErrFrame(stream, err.Error())
		return
	}
	setFrameDeadline(stream, FrameTimeout)
	_ = writeFrame(stream, &wireFrame{Type: "ok"})
	clearFrameDeadline(stream)
}

// serveClose is the server side of the 0x02 close frame (I4 M4
// polish, proposal §4): close a session on this daemon. The session
// must be local — a remote ref has no process here, and the caller
// should close it on its owner instead. The kill flag is honoured
// exactly like the local close: kill=true kills the process group
// and marks dead at once, kill=false hangs up gracefully. A dead
// session is a no-op that still replies "ok".
func (m *Manager) serveClose(ctx context.Context, peer core.PeerID, stream Stream, f *wireFrame) {
	m.mu.Lock()
	s, ok := m.sessions[f.ID]
	m.mu.Unlock()
	if !ok || s.rec.Remote {
		writeErrFrame(stream, "unknown session")
		return
	}
	if err := m.closeLocal(s, f.Kill); err != nil {
		writeErrFrame(stream, err.Error())
		return
	}
	setFrameDeadline(stream, FrameTimeout)
	_ = writeFrame(stream, &wireFrame{Type: "ok"})
	clearFrameDeadline(stream)
}
