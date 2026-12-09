package terminal

import (
	"context"
	"encoding/hex"
	"fmt"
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
	setFrameDeadline(stream, m.frameTimeout())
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
	case "resume-exec":
		m.serveResumeExec(ctx, peer, stream, f)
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
	setFrameDeadline(stream, m.frameTimeout())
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
	s.mu.Lock()
	if s.rec.State != core.SessionDead {
		s.rec.State = core.SessionAttached
	}
	s.mu.Unlock()
	// Defer order matters (m1, fix-i4-review1): the state reset is
	// registered FIRST and the unsubscribe SECOND, so at return the
	// unsubscribe runs first (LIFO) and the reset then sees
	// subCount()==0 and returns the session to Detached. The old
	// order registered unsubscribe first, so the reset ran while
	// this subscriber was still counted and the session stayed
	// Attached forever after the last client left.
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
	defer s.unsubscribe(sub)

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
	//
	// Liveness (§8.1): while the session is idle the pump sends an
	// "hb" frame every streamHeartbeatInterval, so the client's
	// rolling read deadline can tell a dead path from an idle peer.
	// Without it a silent one-way loss (INPUT-DROP) leaves the
	// client's forward() blocked in readFrame until the QUIC idle
	// timeout (60s) — the pump's re-dial never fires in time.
	// Every write in this pump goes through writeAttachFrame (m2):
	// a write-side-only deadline, like writeExecFrame. The old code
	// used setFrameDeadline (both sides) around each write, so a
	// blocked write could kill the concurrent input pump's reads.
	if err := m.writeAttachFrame(stream, &wireFrame{Type: "resumed", ID: f.ID, From: replayFrom(replay, f.From)}); err != nil {
		return
	}
	for _, c := range replay {
		if err := m.writeAttachFrame(stream, &wireFrame{Type: "out", Stream: c.Stream, Seq: c.Seq, Data: c.Data}); err != nil {
			return
		}
	}
	lastWrite := time.Now()
	hbTimer := time.NewTimer(m.heartbeatInterval())
	defer hbTimer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-inputDone:
			return
		case <-hbTimer.C:
			if time.Since(lastWrite) >= m.heartbeatInterval() {
				if err := m.writeAttachFrame(stream, &wireFrame{Type: "hb"}); err != nil {
					return
				}
				lastWrite = time.Now()
			}
			resetTimer(hbTimer, m.heartbeatInterval())
		case c, ok := <-sub.ch:
			if !ok {
				// The session ended (process exited, or the peer
				// was revoked): tell the client no more output
				// will ever come, so it stops re-dialing instead
				// of resuming a dead session forever.
				_ = m.writeAttachFrame(stream, &wireFrame{Type: "end"})
				return
			}
			err := m.writeAttachFrame(stream, &wireFrame{Type: "out", Stream: c.Stream, Seq: c.Seq, Data: c.Data})
			if err != nil {
				return
			}
			lastWrite = time.Now()
			resetTimer(hbTimer, m.heartbeatInterval())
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
	// The exec id is the resume key (§8.1): the client chooses it and
	// sends it in the "exec" frame; an empty id (an old client) gets
	// a server-assigned one, which nobody can resume — that exec
	// behaves like the old single-stream one.
	id := f.ID
	if id == "" {
		id = newExecID()
	}
	j, created, err := m.execJournalFor(id)
	if err != nil {
		// Past MaxExecJournals: refuse the new exec instead of
		// growing the journal map without bound (m6).
		writeErrFrame(stream, err.Error())
		return
	}
	if !created {
		// A second "exec" for an id that already runs: the client
		// retried the opening frame (or two clients share an id,
		// which the randomness makes negligible). The exec is
		// already running; serve this stream as a resume from the
		// start and ignore this frame's argv/timeout.
		m.serveExecStream(ctx, stream, j, 0)
		return
	}
	// Live output (I4 M4 polish), journaled: the executor streams
	// chunks as they arrive and each is appended to the journal — the
	// callback never writes to the wire, so a dead stream cannot
	// kill the command. Attached handlers (this stream, or a later
	// resume) forward the journal to their client.
	//
	// Bug A fix (was: the entry set a 30s absolute write deadline
	// across the whole exec, so any exec writing output after 30s
	// died on a healthy path): no deadline is held across the exec
	// at all. The first frame was already read under ServeStream's
	// deadline; every wire write below goes through writeExecFrame,
	// which sets a per-write deadline. The read side belongs to
	// watchExecClient, which clears its deadline at start.
	execCtx, cancelExec := context.WithCancel(ctx)
	j.setCancel(cancelExec)
	resCh := make(chan execResultOrErr, 1)
	go func() {
		res, err := m.Executor.RunExecStream(execCtx, f.Argv, f.Env, timeout, func(streamName string, data []byte) {
			j.append(streamName, data)
		})
		resCh <- execResultOrErr{res, err}
	}()
	// Finish the journal when the exec ends, then forget it after
	// the late-resume window. Cancelling the exec ctx here releases
	// it: without this, every finished exec would leave a child
	// context registered on the daemon ctx until restart.
	go func() {
		r := <-resCh
		j.finish(r.res, r.err)
		cancelExec()
		m.scheduleExecJournalRemoval(id, j.graceDur)
	}()
	// Watch for the caller going away (I4 M9, remote-cancel fix):
	// a silent command produces no writes, so a write error alone
	// cannot notice the departure. The watcher reads the stream the
	// client never writes to again: an explicit "cancel" frame kills
	// the exec at once, and a bare stream end arms the resume grace
	// through the handler's detach (see watchExecClient).
	go m.watchExecClient(stream, cancelExec, j)
	// Serve this stream: replay (empty — the exec just started) +
	// live + "res". If the stream ends first, this returns and the
	// exec keeps running under the journal's grace; if the exec ends
	// first, "res" is written and this returns.
	m.serveExecStream(ctx, stream, j, 0)
}

// serveResumeExec is the server side of a "resume-exec" frame: the
// client re-dialed after its exec stream died and re-attaches to the
// running (or just finished) exec. An unknown id is a terminal
// refusal — retrying a forgotten exec forever would spin the client.
func (m *Manager) serveResumeExec(ctx context.Context, peer core.PeerID, stream Stream, f *wireFrame) {
	j, ok := m.execJournalGet(f.ID)
	if !ok {
		writeErrFrame(stream, "unknown exec")
		return
	}
	m.serveExecStream(ctx, stream, j, f.From)
}

// serveExecStream serves one exec stream — the first "exec" stream or
// a later "resume-exec" stream — from journal offset `from`: replay,
// then live chunks, heartbeats while idle, and "res" (or "err" when
// the executor failed) at the end. It returns when the stream ends
// (write error / ctx done) or the exec finishes. A stream ending
// early does not end the exec: the journal keeps it, and the grace
// timer (armed by the deferred detach) decides its fate.
func (m *Manager) serveExecStream(ctx context.Context, stream Stream, j *execJournal, from int64) {
	j.attach()
	defer j.detach()
	nextSeq := from
	lastWrite := time.Now()
	timer := time.NewTimer(m.heartbeatInterval())
	defer timer.Stop()
	for {
		// Drain everything journaled past nextSeq.
		chunks, done, res, ferr := j.snapshot(nextSeq)
		for _, c := range chunks {
			data := c.Data
			seq := c.Seq
			// Trim the already-received prefix of a straddling
			// chunk, exactly like the attach pump does.
			if seq < nextSeq {
				skip := nextSeq - seq
				if skip >= int64(len(data)) {
					continue
				}
				data = data[skip:]
				seq = nextSeq
			}
			if seq > nextSeq {
				// The journal evicted bytes we never saw: jump.
				// The client sees the same jump in Seq and marks
				// the result truncated.
				nextSeq = seq
			}
			if err := m.writeExecFrame(stream, &wireFrame{Type: "out", Stream: c.Stream, Seq: seq, Data: data}); err != nil {
				return
			}
			nextSeq += int64(len(data))
			lastWrite = time.Now()
		}
		if done {
			if ferr != nil {
				writeErrFrame(stream, ferr.Error())
			} else {
				_ = m.writeExecFrame(stream, &wireFrame{Type: "res", Code: res.ExitCode, Timeout: res.Timeout, Truncated: res.Truncated})
			}
			return
		}
		// Wait for more output, the heartbeat, or the end.
		delay := time.Until(lastWrite.Add(m.heartbeatInterval()))
		if delay < 0 {
			delay = 0
		}
		resetTimer(timer, delay)
		select {
		case <-ctx.Done():
			return
		case <-j.waitCh():
		case <-j.doneChan():
		case <-timer.C:
			if time.Since(lastWrite) >= m.heartbeatInterval() {
				if err := m.writeExecFrame(stream, &wireFrame{Type: "hb"}); err != nil {
					return
				}
				lastWrite = time.Now()
			}
		}
	}
}

// writeExecFrame writes one frame on an exec stream with a per-write
// deadline. Unlike setFrameDeadline it touches only the write side:
// the stream's read side belongs to watchExecClient, and a read
// deadline set here would stop "cancel" frames from arriving.
func (m *Manager) writeExecFrame(s Stream, f *wireFrame) error {
	_ = s.SetWriteDeadline(time.Now().Add(m.frameTimeout()))
	defer func() { _ = s.SetWriteDeadline(time.Time{}) }()
	return writeFrame(s, f)
}

// writeAttachFrame is writeExecFrame for attach streams (m2,
// fix-i4-review1): a write-side-only deadline, so a blocked output
// write cannot kill the concurrent input pump's reads. The attach
// pump used to wrap each write in setFrameDeadline (both sides).
func (m *Manager) writeAttachFrame(s Stream, f *wireFrame) error {
	_ = s.SetWriteDeadline(time.Now().Add(m.frameTimeout()))
	defer func() { _ = s.SetWriteDeadline(time.Time{}) }()
	return writeFrame(s, f)
}

// resetTimer re-arms t for d, draining a pending fire first so the
// next Reset cannot fire immediately on a stale tick.
func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

type execResultOrErr struct {
	res ExecResult
	err error
}

// watchExecClient blocks reading the exec stream until the caller
// goes away. The client sends nothing after "exec" except an explicit
// "cancel" frame — which kills the exec at once, so agent Cancel stays
// immediate (M9). A bare stream end (error or EOF, no cancel frame)
// means the client may be re-dialing after a path cut: it does NOT
// cancel here. The handler's detach arms the resume grace when the
// stream is gone, and the exec is cancelled then if nobody resumes.
// The read has no deadline: the entry set one (FrameTimeout) for the
// frame exchange, and a firing read deadline would be misread as the
// caller leaving — and now, with the grace in play, it would arm a
// grace timer on a healthy long exec for no reason. The watcher ends
// when the stream closes — ServeStream closes it when serveExec
// returns — so it never outlives the exchange.
func (m *Manager) watchExecClient(stream Stream, cancel context.CancelFunc, j *execJournal) {
	_ = stream.SetReadDeadline(time.Time{})
	for {
		f, err := readFrame(stream)
		if err != nil {
			return
		}
		if f.Type == "cancel" {
			cancel()
			return
		}
		// The client never sends a frame after "exec" except
		// "cancel"; ignore any stray frame and keep watching.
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
	setFrameDeadline(stream, m.frameTimeout())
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
	setFrameDeadline(stream, m.frameTimeout())
	_ = writeFrame(stream, &wireFrame{Type: "ok"})
	clearFrameDeadline(stream)
}
