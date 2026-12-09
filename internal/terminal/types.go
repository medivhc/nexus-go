package terminal

import (
	"context"
	"io"
	"net/netip"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Bounds. The reasons for each number are in doc.go; they are constants
// (not vars) so a test that changes one cannot silently change what the
// daemon enforces.
const (
	// MaxScrollbackBytes is the scrollback kept per session, in memory
	// and in sessions.json.
	MaxScrollbackBytes = 64 << 10
	// MaxSessions is the number of session records kept. Opening past
	// it evicts the oldest dead session first.
	MaxSessions = 64
	// SubscriberQueueCap is the per-attach-client output queue depth.
	SubscriberQueueCap = 64
	// MaxExecOutputBytes is the per-stream (stdout / stderr) cap for one
	// Exec. Past it the output is truncated and the result JSON says so.
	MaxExecOutputBytes = 1 << 20
	// DefaultExecTimeout bounds an Exec whose request sets no timeout.
	DefaultExecTimeout = 30 * time.Second
	// MaxExecTimeout is the hard cap on any Exec timeout, wherever it
	// comes from (CLI flag, Connect request, or the 0x02 wire frame):
	// a request naming centuries must not turn a remote exec into an
	// unbounded one. 1h is 120x the default — generous for a long
	// command, still a bound the daemon can reason about.
	MaxExecTimeout = time.Hour
	// MaxDialFanOut caps concurrent path attempts when dialing a peer
	// for a terminal exchange: 1 direct + up to 3 relay candidates.
	MaxDialFanOut = 4
	// DialTimeout bounds one whole dial (direct + relay fallback).
	DialTimeout = 30 * time.Second
	// MaxFrameBytes caps one 0x02 wire frame. Output chunks are 32 KiB,
	// so this is headroom, not a working size.
	MaxFrameBytes = 1 << 20
	// OutputChunkBytes is the largest output chunk carried in one frame.
	OutputChunkBytes = 32 << 10
	// FrameTimeout bounds reading one wire frame (open/attach/exec
	// request and the first response frame).
	FrameTimeout = 30 * time.Second
	// persistThrottle is the minimum interval between scrollback saves
	// to sessions.json while a session is producing output; Close
	// always saves immediately. A crash loses at most this much
	// scrollback.
	persistThrottle = 2 * time.Second
)

// ClampExecTimeout bounds an Exec timeout: <=0 means the default,
// above MaxExecTimeout is clamped to it. Every entry point that
// accepts a caller-supplied timeout (Manager.Exec, serveExec's wire
// frame, control's Exec, localExecutor.RunExec) runs through this,
// so no path can ask for an unbounded exec.
func ClampExecTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultExecTimeout
	}
	if d > MaxExecTimeout {
		return MaxExecTimeout
	}
	return d
}

// Stream is one byte stream a terminal exchange runs on. It is the
// narrow interface both transport.Stream (direct QUIC) and the relay's
// frameStream satisfy through adapters in cmd/nexus: the terminal
// package never imports quic-go or relay, so tests can drive it with a
// net.Pipe.
type Stream interface {
	io.Reader
	io.Writer
	io.Closer
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// Conn is one connection to a peer as the terminal dialer sees it: open
// a 0x02 stream on it. The caller writes the kind byte (as with every
// other stream kind in this codebase).
type Conn interface {
	OpenStream(kind byte) (Stream, error)
	Close() error
}

// Roster is what the Manager needs from the identity store: resolve a
// device name to a roster entry, check membership of an authenticated
// peer, and check revocation. The daemon adapts identity.FileStore to
// it; tests use a fake. Roster reads hit the disk on FileStore, so they
// always see the latest synced roster — admission never runs on a stale
// in-memory copy.
type Roster interface {
	// LookupName resolves a device name (<name> in <name>.internal).
	LookupName(name core.NodeID) (core.Device, bool)
	// LookupPeer resolves an authenticated PeerID to its roster entry.
	LookupPeer(peer core.PeerID) (core.Device, bool)
	// IsRevoked reports whether peer is on the local revocation list.
	IsRevoked(peer core.PeerID) bool
}

// chunk is one piece of session output: a byte range of the session's
// scrollback, tagged with its stream. Seq is the absolute byte offset
// of the chunk's first byte in the combined (stdout+stderr, arrival
// order) scrollback, so a re-attaching client can resume exactly.
type chunk struct {
	Stream string // "stdout" | "stderr"
	Seq    int64
	Data   []byte
}

// ExecRequest is one structured execution (R09/R19). Argv is run
// directly (no shell): callers that want shell features pass
// ["sh", "-c", "..."]. Env replaces nothing — it is added on top of the
// daemon's environment. Timeout 0 means DefaultExecTimeout.
type ExecRequest struct {
	Device  core.NodeID
	Argv    []string
	Env     map[string]string
	Timeout time.Duration
}

// ExecResult is the three-lane answer to an Exec, plus the structured
// JSON the proto carries (R19). Timeout reports that the process was
// killed for exceeding its budget; Truncated reports that a stream hit
// MaxExecOutputBytes. ExitCode is -1 when the process never produced
// one (killed on timeout, or failed to start — the latter is an error
// return instead).
type ExecResult struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Timeout   bool
	Truncated bool
}

// SessionRecord is the persisted shape of a session (sessions.json).
// Local sessions carry their scrollback; remote sessions (owned by
// another daemon) carry only the reference — their scrollback lives on
// the owning daemon and is fetched on attach. State is attached /
// detached / dead (core.SessionState); a reborn process after a daemon
// restart keeps the same ID and scrollback, with a restart marker
// appended.
type SessionRecord struct {
	ID        string            `json:"id"`
	Device    core.NodeID       `json:"device"`
	Command   string            `json:"command"`
	State     core.SessionState `json:"state"`
	Cols      int               `json:"cols"`
	Rows      int               `json:"rows"`
	CreatedAt time.Time         `json:"created_at"`
	Remote    bool              `json:"remote,omitempty"`
	// Owner is the hex PeerID of the device that opened the session
	// (self for CLI-opened sessions). TerminatePeer keys on it.
	Owner      string            `json:"owner_peer,omitempty"`
	Scrollback []scrollbackChunk `json:"scrollback,omitempty"`
}

// scrollbackChunk is one persisted scrollback entry (base64 data).
type scrollbackChunk struct {
	Stream string `json:"stream"`
	Data   []byte `json:"data"` // encoding/json base64-encodes []byte
}

// Executor runs commands on this machine. The Manager uses it for local
// sessions (pty) and local Exec (pipes); tests inject a fake. A session
// process is a SessionHandle: its output is delivered through Out, its
// stdin through WriteInput, Resize changes its window, and Kill ends it.
type Executor interface {
	// StartSession runs command in a pty (interactive terminal). An
	// empty command means the default shell. Cols/Rows are the initial
	// window size; 0 means 80x24.
	StartSession(ctx context.Context, command string, cols, rows int) (SessionHandle, error)
	// RunExec runs argv with pipes and returns the bounded result.
	RunExec(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error)
	// RunExecStream is RunExec with live output: onChunk is called
	// for each output chunk as it arrives (stream "stdout"|"stderr"),
	// before the result returns. A nil onChunk behaves exactly like
	// RunExec. onChunk must not block: it runs on the pipe-copy
	// goroutines, and a slow callback stalls the child (its pipe
	// fills). The result still carries the full bounded lanes.
	RunExecStream(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error)
}

// SessionHandle is a running local session process.
type SessionHandle interface {
	// Out delivers output chunks; the channel closes when the process
	// exits. Chunks arrive in output order.
	Out() <-chan chunk
	// WriteInput writes stdin bytes to the process.
	WriteInput(p []byte) (int, error)
	// Resize changes the pty window size.
	Resize(cols, rows int) error
	// Kill ends the process. Wait returns the exit error (nil for a
	// clean exit) once the process is reaped.
	Kill() error
	// Hangup is the graceful close: SIGHUP to the process group
	// (explicit — a bare master close never delivers it while the
	// pump reads, see ptySession.Hangup) plus the master close. It
	// does not kill the process group and does not mark the session
	// dead; the pump does that when the process exits. A process
	// that ignores SIGHUP keeps running — the caller retries with
	// Kill.
	Hangup() error
	// Wait blocks until the process exits.
	Wait() error
	// Done closes when the process has exited and Out is drained.
	Done() <-chan struct{}
}

// Dialer dials a peer for a terminal exchange: direct first, then via
// relay, with the concurrency cap in doc.go. It is built from two
// injected functions so the terminal package never imports transport
// or relay; the daemon wires the real ones, tests inject fakes.
type Dialer struct {
	// Direct dials peer at addrs (transport.Dial, adapted).
	Direct func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error)
	// RelayCandidates lists relay candidates for reaching peer, in
	// preference order.
	RelayCandidates func(peer core.PeerID) []RelayCandidate
	// DialViaRelay dials target via one relay candidate.
	DialViaRelay func(ctx context.Context, relay, target core.PeerID) (Conn, error)
}

// RelayCandidate is one relay a peer may be reached through.
type RelayCandidate struct {
	Peer  core.PeerID
	Addrs []netip.AddrPort
}
