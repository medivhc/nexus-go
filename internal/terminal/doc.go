// Package terminal implements M4 (DESIGN §5): persistent terminal
// sessions, structured execution, and `nexus run`.
//
// # Sessions live in the daemon, not in the CLI process
//
// The Manager runs inside the daemon. A session opened for a device is
// owned by that device's daemon: the process runs there, the scrollback
// lives there, and the session record is persisted there in
// ~/.nexus/sessions.json. The CLI only talks to the local daemon's
// TerminalService (M3, Connect over the loopback); the Manager dials the
// remote daemon when the target device is not this one.
//
// A session also outlives the call that opened it: its process is
// started with `context.WithoutCancel` of the Open call's context.
// The RPC that opens a session returns at once, and the handler's
// context is cancelled then — if the process were tied to it,
// `exec.CommandContext` would kill the shell the moment OpenSession
// replied, racing the first output (caught live: the echo was lost
// about half the time before this was fixed). A session dies only
// when its own process exits or the Manager kills it (TerminatePeer /
// Close).
//
// # Restart semantics (the honest wording)
//
// After a daemon restart, `nexus attach <id>` recovers the session's
// screen (scrollback) and its record — the process itself is reborn, not
// resumed: the daemon re-runs the session's command on load and appends
// a "[nexus: session restarted, process respawned]" marker to the
// scrollback, so a re-attached client can tell old output from new.
// After a device reboot the same holds (the record is on disk). The
// original process, its PID, and any state it held in memory are gone;
// nothing here pretends otherwise. This wording is repeated in
// `nexus terminal --help`, and product acceptance checks it.
//
// # Sessions and connections are decoupled (R23)
//
// A session is identified by its ID, never by a connection. An Attach
// opens a fresh 0x02 stream carrying an attach frame with the session ID
// and the byte offset the client has already received (from_seq). If the
// underlying QUIC connection dies, the client side re-dials — direct
// first, then via a relay (the M1/M6 dial fallback) — re-attaches with
// the last received offset, and the server replays the scrollback from
// there. Chunks carry absolute sequence numbers, so a chunk cut in half
// by the drop is trimmed on receipt, never duplicated. The sim test
// TestAttachSurvivesLinkCut proves this path in memory; the real QUIC
// behaviour is a Phase 3 live test (the sandbox has no UDP).
//
// # Slow clients (R08)
//
// Every attached client gets its own bounded queue (subscriber channel,
// SubscriberQueueCap frames). The session broadcast never blocks on a
// client: a full queue drops the newest chunk for that client only.
// The client detects the gap from the sequence numbers and can
// re-attach from the missing offset to fill it from the scrollback.
// Note the honest limit: a draining client can still drop under an
// instantaneous burst larger than the queue (a producer that emits
// faster than the consumer is scheduled will fill 64 frames before
// the consumer runs). The bytes are never lost — the scrollback holds
// them — but live delivery is not exactly-once under such a burst;
// the resume/replay path is what makes delivery exact.
//
// # Execution shapes
//
//   - OpenSession / Attach (interactive): the command runs in a pty
//     (creack/pty), so it sees a real terminal: prompt, job control,
//     window size (Resize forwards pty.Setsize). A pty merges stdout and
//     stderr into one stream by the terminal's own nature, so pty output
//     is tagged "stdout" and the merge is stated, not hidden (R10).
//   - Exec (structured, R09/R19): the command runs with pipes, no pty,
//     so stdout, stderr, and the exit code stay three separate lanes.
//     Exec never retries: if the connection dies mid-exec the outcome is
//     genuinely unknown, and the error says so instead of guessing.
//
// # Bounded everything (the numbers, and why)
//
//   - MaxScrollbackBytes = 64 KiB per session: about 800 80-column
//     lines, enough to restore a screen; more would make sessions.json
//     (which can hold many sessions) grow without bound.
//   - MaxSessions = 64: at 64 KiB each the file stays under ~4 MiB; past
//     that, opening a session evicts the oldest dead one first.
//   - SubscriberQueueCap = 64 frames: enough to absorb a bursty writer
//     while a client is briefly slow; a client slower than that drops
//     and re-attaches, by design.
//   - MaxExecOutputBytes = 1 MiB per stream: an Exec answer must fit in
//     memory and in one Connect response; past the cap the output is
//     truncated and the result JSON says truncated:true (R10).
//   - DefaultExecTimeout = 30s: an Exec is a single command, not a
//     session; a caller that needs longer passes timeout_ms explicitly.
//   - MaxDialFanOut = 4 concurrent path attempts (1 direct + up to 3
//     relay candidates): each attempt is a QUIC handshake (UDP flow +
//     crypto); 4 bounds the cost while covering the common case of a
//     small network (direct + a couple of relays). Further candidates
//     are still tried, sequentially, within the 30s dial budget — the
//     cap bounds concurrency, not coverage. Note the transport's own
//     Dial already fans out across all of a peer's addresses in
//     parallel (M1); this cap is the M4 path-level fan-out on top of
//     that, and does not change M1's behaviour.
//
// # Wire: the 0x02 terminal stream (daemon to daemon)
//
// One stream per exchange, after the kind byte 0x02 (DESIGN §4). Frames
// are uvarint-length-prefixed JSON objects (max 1 MiB per frame; output
// is chunked at 32 KiB). Frame types: open / attach / exec / input /
// resize from the client; opened / resumed / out / res / err from the
// server. See wire.go for the exact shapes.
//
// # Admission
//
// ServeStream checks roster membership and revocation before serving
// any frame, for both direct and relayed streams: a peer that is not in
// the local roster, or is revoked in it, gets an err frame and the
// stream is closed. (The relay endpoint routes 0x02 to ServeStream; the
// check lives here, in one place — see I2-roster-design.md §7: a
// non-join kind must check membership of its originator.) Trust model
// (SCOPE §2): inside the network there are no roles or approvals; the
// only gate is roster membership.
//
// # Revocation of live sessions
//
// TerminatePeer kills the local processes of sessions owned by the
// peer and closes their attach streams; the daemon wires it next to
// relay.Server.TerminatePeers on the roster syncer's OnRevoked hook.
// What it cannot do: kill a process on the revoked peer itself. A
// session this daemon opened *on* a revoked peer is marked dead
// locally; the remote side refuses the next attach by its own
// admission check, and the process there is out of reach — that limit
// is stated in TerminatePeer, not hidden.
package terminal
