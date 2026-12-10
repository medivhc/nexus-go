package terminal

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/observe"
)

// Subscription is one client's attachment to a session. Replay holds
// the scrollback snapshot (from the requested offset) and must be sent
// to the client before anything read from C; C then carries live
// output in order. SendInput writes stdin; Resize changes the window;
// Close detaches (the session keeps running).
type Subscription struct {
	ID        string
	Replay    []chunk
	C         <-chan chunk
	SendInput func(p []byte) error
	Resize    func(cols, rows int) error
	Close     func()
}

// resolveDevice turns a device name into its roster entry. An empty
// name means this device. The error names the device, so a typo fails
// with something actionable instead of a bare "not found".
func (m *Manager) resolveDevice(device core.NodeID) (core.Device, error) {
	if device == "" || device == m.SelfName {
		return core.Device{PeerID: m.SelfPeer, Name: m.SelfName}, nil
	}
	if m.Roster == nil {
		return core.Device{}, fmt.Errorf("terminal: no roster: cannot resolve device %q", device)
	}
	dev, ok := m.Roster.LookupName(device)
	if !ok {
		return core.Device{}, fmt.Errorf("terminal: unknown device %q (see `nexus devices`)", device)
	}
	if m.Roster.IsRevoked(dev.PeerID) {
		return core.Device{}, fmt.Errorf("terminal: device %q has been revoked", device)
	}
	return dev, nil
}

// Open starts a persistent session on device and returns its ID. A
// session for this device spawns a local pty process; a session for
// another device is created on that device's daemon over a 0x02 stream
// and remembered here as a remote ref (its scrollback lives there).
func (m *Manager) Open(ctx context.Context, device core.NodeID, command string) (string, error) {
	dev, err := m.resolveDevice(device)
	if err != nil {
		return "", err
	}
	if dev.PeerID == m.SelfPeer {
		return m.openLocal(ctx, command)
	}
	return m.openRemote(ctx, dev, command)
}

func (m *Manager) openLocal(ctx context.Context, command string) (string, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", fmt.Errorf("terminal: manager is closed")
	}
	// Past the cap, evict the oldest dead session first; if none is
	// dead the open is refused rather than silently dropping a live
	// session's history.
	if len(m.sessions) >= MaxSessions {
		evicted := false
		for id, s := range m.sessions {
			if s.isDead() {
				delete(m.sessions, id)
				evicted = true
				// The record is gone, so its journal is an orphan:
				// remove it now rather than leaving it for Load's
				// orphan sweep (which only runs on restart).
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

	// The session outlives the Open call — and the RPC request that
	// carried it. Its process must NOT be tied to the caller's
	// context: connect-go cancels a handler's ctx when the RPC
	// returns, and exec.CommandContext would kill the shell the
	// moment OpenSession replied (a race that lost the first output
	// about half the time). The session dies only when the Manager
	// kills it (TerminatePeer / Close) or its own process exits.
	handle, err := m.Executor.StartSession(context.WithoutCancel(ctx), command, 80, 24)
	if err != nil {
		return "", err
	}
	id := newSessionID()
	s := &session{
		rec: SessionRecord{
			ID: id, Device: m.SelfName, Command: command,
			State: core.SessionAttached, Cols: 80, Rows: 24,
			CreatedAt: time.Now(),
			Owner:     hex.EncodeToString(m.SelfPeer[:]),
		},
		subs:     map[*subscriber]struct{}{},
		handle:   handle,
		ownerHex: hex.EncodeToString(m.SelfPeer[:]),
		journal:  journalPath(m.Dir, id),
		logf:     m.logf,
	}
	m.mu.Lock()
	m.sessions[id] = s
	m.mu.Unlock()
	m.logf("terminal: opened session %s (%q)", id, command)
	m.observe().TaskStart(observe.TaskEvent{
		At: time.Now(), ID: id, Kind: "terminal-session",
		Name: observe.Redact(command), Owner: s.ownerHex,
		Status: "started",
	})
	m.saveSoon()
	m.pumpAdd()
	go m.pumpSession(s, handle)
	return id, nil
}

// Attach subscribes to a session from byte offset fromSeq in its
// scrollback. The subscription survives connection drops: for a remote
// session the pump re-dials and resumes from the last received offset,
// so the client sees the session's output exactly once, in order.
func (m *Manager) Attach(ctx context.Context, id string, fromSeq int64) (*Subscription, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("terminal: unknown session %q", id)
	}
	if s.rec.Remote {
		return m.attachRemote(ctx, s, fromSeq)
	}
	return m.attachLocal(ctx, s, fromSeq)
}

// AttachRemote attaches to an existing session owned by another
// device (I5 C1, R73 terminal shares): the session is remembered
// here as a remote ref (the same shape Open creates for a remote
// session), and the attach pump re-dials and resumes from the last
// received offset, exactly like an opened remote session. A
// ref for an id that is local here is refused: the caller asked
// for another device's session, not this one.
func (m *Manager) AttachRemote(ctx context.Context, device core.NodeID, id string, fromSeq int64) (*Subscription, error) {
	dev, err := m.resolveDevice(device)
	if err != nil {
		return nil, err
	}
	if dev.PeerID == m.SelfPeer {
		return m.Attach(ctx, id, fromSeq)
	}
	m.mu.Lock()
	s, ok := m.sessions[id]
	if ok && !s.rec.Remote {
		m.mu.Unlock()
		return nil, fmt.Errorf("terminal: session %q is local, not on %q", id, device)
	}
	// New remote ref: record it before attaching. saveSoon must
	// run AFTER the unlock: it needs m.mu itself (Go's Mutex is
	// not reentrant), and calling it under the lock deadlocks the
	// handler goroutine holding m.mu forever — wedging every later
	// terminal operation on this daemon (B1: one share attach
	// wedged the whole terminal service until restart; direct
	// attaches never hit it because openRemote saves unlocked).
	created := false
	if !ok {
		s = &session{
			rec: SessionRecord{
				ID: id, Device: dev.Name, State: core.SessionAttached,
				Cols: 80, Rows: 24, Remote: true,
				Owner: hex.EncodeToString(dev.PeerID[:]),
			},
			subs:     map[*subscriber]struct{}{},
			ownerHex: hex.EncodeToString(dev.PeerID[:]),
			journal:  journalPath(m.Dir, id),
			logf:     m.logf,
		}
		m.sessions[id] = s
		created = true
	}
	m.mu.Unlock()
	if created {
		m.saveSoon()
	}
	return m.attachRemote(ctx, s, fromSeq)
}

func (m *Manager) attachLocal(ctx context.Context, s *session, fromSeq int64) (*Subscription, error) {
	if s.isDead() && len(s.scroll) == 0 {
		return nil, fmt.Errorf("terminal: session %q is dead and has no scrollback", s.rec.ID)
	}
	sub, replay, _ := s.subscribe(fromSeq)
	s.mu.Lock()
	if s.rec.State != core.SessionDead {
		s.rec.State = core.SessionAttached
	}
	s.mu.Unlock()
	return &Subscription{
		ID:     s.rec.ID,
		Replay: replay,
		C:      sub.ch,
		SendInput: func(p []byte) error {
			s.mu.Lock()
			h := s.handle
			dead := s.dead
			s.mu.Unlock()
			if dead || h == nil {
				return fmt.Errorf("terminal: session %q is dead (its process exited; attach still shows the scrollback)", s.rec.ID)
			}
			_, err := h.WriteInput(p)
			return err
		},
		Resize: func(cols, rows int) error {
			return m.Resize(ctx, s.rec.ID, cols, rows)
		},
		Close: func() {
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

// Exec runs one command on device and returns the structured result
// (R09/R19). Locally it runs with pipes; remotely it runs over a 0x02
// exec exchange on the target daemon. A remote exec resumes after a
// stream failure (§8.1 fix): the server journals its output and the
// client re-dials and re-attaches from its last offset, so the command
// runs once and its output arrives exactly once. Only when the journal
// is gone or the resume attempts are exhausted is the outcome unknown,
// and the error says so.
func (m *Manager) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	dev, err := m.resolveDevice(req.Device)
	if err != nil {
		return ExecResult{}, err
	}
	if len(req.Argv) == 0 {
		return ExecResult{}, fmt.Errorf("terminal: exec needs a command")
	}
	// A caller-supplied timeout is capped (Mn3): no path — local,
	// remote, or via the wire — may ask for an unbounded exec.
	req.Timeout = ClampExecTimeout(req.Timeout)
	if dev.PeerID == m.SelfPeer {
		return m.Executor.RunExec(ctx, req.Argv, req.Env, req.Timeout)
	}
	return m.execRemote(ctx, dev, req)
}

// ExecStream is Exec with live output (I4 M4 polish): onChunk is
// called for each output chunk as it arrives (stream "stdout"|
// "stderr"), before the result returns. Locally it runs through the
// executor's RunExecStream; remotely the 0x02 wire already carries
// "out" frames ahead of the "res" frame, so the frames are forwarded
// as they arrive instead of buffered to the end. onChunk must not
// block (it runs on the copy path); a nil onChunk behaves like Exec.
func (m *Manager) ExecStream(ctx context.Context, req ExecRequest, onChunk func(stream string, data []byte)) (ExecResult, error) {
	dev, err := m.resolveDevice(req.Device)
	if err != nil {
		return ExecResult{}, err
	}
	if len(req.Argv) == 0 {
		return ExecResult{}, fmt.Errorf("terminal: exec needs a command")
	}
	// A caller-supplied timeout is capped (Mn3): no path — local,
	// remote, or via the wire — may ask for an unbounded exec.
	req.Timeout = ClampExecTimeout(req.Timeout)
	if dev.PeerID == m.SelfPeer {
		return m.Executor.RunExecStream(ctx, req.Argv, req.Env, req.Timeout, onChunk)
	}
	return m.execRemoteStream(ctx, dev, req, onChunk)
}

// CloseSession ends a session (I4 M4 polish, proto CloseSession).
// kill=true kills the session's process group (the TerminatePeer
// shape: detach the handle, kill the group, close the attach
// streams, mark dead, append the marker) and returns at once;
// kill=false hangs up gracefully — SIGHUP via the pty master — and
// leaves the record live until the process exits on its own, when
// the pump marks it dead. A process that ignores SIGHUP keeps
// running; the caller retries with kill=true. A remote session is
// closed on its owning daemon over a 0x02 close frame with the same
// kill flag; the local ref is marked dead for kill=true, and for
// kill=false once the process is known to have exited (the close
// probe asks the owner right after the close; an attached pump
// learns it from the owner's "end" frame). A session that is
// already dead (or already closed) is a no-op: the record stays
// for its scrollback.
func (m *Manager) CloseSession(ctx context.Context, id string, kill bool) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("terminal: unknown session %q", id)
	}
	if s.rec.Remote {
		return m.closeRemote(ctx, s, kill)
	}
	return m.closeLocal(s, kill)
}

func (m *Manager) closeLocal(s *session, kill bool) error {
	s.mu.Lock()
	h := s.handle
	dead := s.dead
	s.mu.Unlock()
	if dead || h == nil {
		return nil
	}
	if !kill {
		// Graceful: hang up and let the process decide. The pump
		// marks the session dead when it exits; if it never does,
		// the caller retries with kill=true.
		return h.Hangup()
	}
	// Force: the TerminatePeer shape — detach the handle so the
	// pump (which holds its own copy) does not double-kill, kill
	// the group, close the attach streams, mark dead.
	s.mu.Lock()
	h = s.handle
	s.handle = nil
	s.dead = true
	s.rec.State = core.SessionDead
	subs := make([]*subscriber, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.subs = map[*subscriber]struct{}{}
	s.mu.Unlock()
	if h != nil {
		_ = h.Kill()
	}
	for _, sub := range subs {
		sub.close()
	}
	s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session closed]\n")})
	m.logf("terminal: closed session %s", s.rec.ID)
	m.saveSoon()
	return nil
}

// Resize changes a session's window size. For a local session it
// resizes the pty; for a remote session it sends a one-shot resize
// exchange to the owning daemon.
func (m *Manager) Resize(ctx context.Context, id string, cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return fmt.Errorf("terminal: resize needs positive cols/rows, got %dx%d", cols, rows)
	}
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("terminal: unknown session %q", id)
	}
	if s.rec.Remote {
		return m.resizeRemote(ctx, s, cols, rows)
	}
	s.mu.Lock()
	handle := s.handle
	s.rec.Cols = cols
	s.rec.Rows = rows
	s.mu.Unlock()
	if handle != nil {
		if err := handle.Resize(cols, rows); err != nil {
			return err
		}
	}
	m.saveSoon()
	return nil
}
