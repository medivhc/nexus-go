package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/control"
	"golang.org/x/term"
)

func init() {
	Register("terminal", cmdTerminal)
	Register("attach", cmdAttach)
	Register("close-session", cmdCloseSession)
}

const closeSessionUsage = `usage: nexus close-session <id> [--kill]
   or: nexus terminal --close <id> [--kill]

End a session by id. Without --kill the close is graceful: the
session's process gets SIGHUP (like hanging up the terminal) and
exits if it honours it; a process that ignores SIGHUP keeps running,
and --kill ends it (SIGKILL to its process group). Either way the
session keeps its scrollback — re-attach to read it. Closing a
session on another device closes it on that device's daemon.
`

const terminalUsage = `usage: nexus terminal <device> [--command <cmd>]
   or: nexus terminal --attach <id>
   or: nexus terminal --close <id> [--kill]

Open an interactive terminal session on a device and attach to it
(R05, R06). The session lives in the daemon, not in this CLI process:
detach and the session keeps running; attach later and the screen is
still there.

  <device>        device name from nexus devices (empty means this device)
  --command <cmd> command to run in the session (default: your shell)
  --attach <id>   attach to an existing session instead of opening one
  --close <id>    end a session instead of opening one (see
                  nexus close-session --help); --kill forces it

Opening a session ALWAYS opens a new one: nexus terminal never
reuses an existing session, even one running the same command on the
same device. Each call gets a fresh session id (printed on stderr),
its own process, and its own scrollback; old sessions stay listed
only by id (re-attach with nexus attach <id> or
nexus terminal --attach <id>). If you want to resume, attach — do
not open again.

Restart semantics — read this before trusting an attach after a
daemon restart: attach recovers the SCREEN (scrollback) and the
session record, but the process itself does NOT survive a daemon
restart. On load the daemon re-runs the command and marks the
session "[nexus: session restarted, process respawned — the original
process did not survive the daemon restart]". The session is reborn,
not resumed.

Output lanes: since I4, a session's stdout and stderr arrive as
separate streams (a program's stderr is no longer merged into its
stdout). An interactive attach prints both to your terminal, so
nothing looks different — but a log, a replay, or nexus run --live
can tell them apart. On Windows the two stay merged (no ConPTY
split yet); that limit is stated in the terminal package, not
hidden.

Keys: Ctrl-] detaches (the session keeps running, re-attach with
nexus attach <id>). Ctrl-C / Ctrl-D go to the remote shell, as in
ssh. When stdin is not a TTY, EOF on stdin stops sending input; the
attach ends when the session's process exits (or kill this command).
`

const attachUsage = `usage: nexus attach <id>

Attach to an existing session by id (see nexus terminal). The
session lives in the daemon; attaching shows its scrollback first,
then live output.

Restart semantics: attach recovers the SCREEN (scrollback) and the
session record, but the process itself does NOT survive a daemon
restart — the daemon re-runs the command on load and marks the
session. The session is reborn, not resumed.

Keys: Ctrl-] detaches (the session keeps running). Ctrl-C / Ctrl-D
go to the remote shell. When stdin is not a TTY, EOF on stdin stops
sending input; the attach ends when the session's process exits (or
kill this command). Attaching to a session whose process already
exited shows its scrollback and then exits.
`

func cmdTerminal(args []string) error {
	if hasHelp(args) {
		fmt.Print(terminalUsage)
		return nil
	}
	// --kill is a bare boolean flag; parseMixedArgs expects every
	// flag to carry a value, so strip it before parsing (the
	// --refresh pattern from devices.go).
	kill := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--kill" {
			kill = true
			continue
		}
		rest = append(rest, a)
	}
	pos, flags, err := parseMixedArgs(rest)
	if err != nil {
		return err
	}
	// --close ends a session instead of opening one.
	if id := flags["close"]; id != "" {
		if len(pos) != 0 {
			return fmt.Errorf("usage: nexus terminal --close <id> [--kill] (no device with --close)")
		}
		c, err := control.DialLocal()
		if err != nil {
			return err
		}
		return closeSession(c.Terminal, id, kill)
	}
	if kill {
		return fmt.Errorf("usage: --kill only applies with --close (see nexus close-session --help)")
	}
	// --attach reuses an existing session; anything else always
	// opens a new one (see the usage text: opening never reuses).
	if id := flags["attach"]; id != "" {
		if len(pos) != 0 {
			return fmt.Errorf("usage: nexus terminal --attach <id> (no device with --attach)")
		}
		c, err := control.DialLocal()
		if err != nil {
			return err
		}
		return attachLoop(c.Terminal, id)
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: nexus terminal <device> [--command <cmd>]")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	client := c.Terminal
	resp, err := client.OpenSession(context.Background(), connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device:  pos[0],
		Command: flags["command"],
	}))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "attached to session %s on %s (Ctrl-] detaches, session keeps running)\n", resp.Msg.SessionId, pos[0])
	return attachLoop(client, resp.Msg.SessionId)
}

func cmdAttach(args []string) error {
	if hasHelp(args) {
		fmt.Print(attachUsage)
		return nil
	}
	pos, _, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: nexus attach <id>")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	client := c.Terminal
	return attachLoop(client, pos[0])
}

// cmdCloseSession ends a session by id (see closeSessionUsage). The
// kill flag is a bare boolean, stripped before parseMixedArgs like
// --refresh in devices.go.
func cmdCloseSession(args []string) error {
	if hasHelp(args) {
		fmt.Print(closeSessionUsage)
		return nil
	}
	kill := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--kill" {
			kill = true
			continue
		}
		rest = append(rest, a)
	}
	pos, _, err := parseMixedArgs(rest)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: nexus close-session <id> [--kill]")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	return closeSession(c.Terminal, pos[0], kill)
}

// closeSession calls the CloseSession RPC and reports the result in
// plain language. A graceful close that the process ignores is not
// an error here — the RPC already returned — so the message tells
// the caller to retry with --kill if the session is still listed.
func closeSession(client nexusv1connect.TerminalServiceClient, id string, kill bool) error {
	if _, err := client.CloseSession(context.Background(), connect.NewRequest(&nexusv1.CloseSessionRequest{
		SessionId: id,
		Kill:      kill,
	})); err != nil {
		return err
	}
	if kill {
		fmt.Printf("closed session %s (process group killed)\n", id)
	} else {
		fmt.Printf("closed session %s (graceful hangup; if it is still listed, retry with --kill)\n", id)
	}
	return nil
}

// attachLoop streams a session to this terminal: stdin goes to the
// session, session output goes to stdout. It returns when the user
// detaches (Ctrl-]), when the session's process exits, or when the
// daemon closes the stream. Stdin EOF only stops input (see the
// handler); the attach then waits for the session to exit.
//
// Split (I5-E, route B): the old bidi Attach is gone. Output comes
// from AttachStream (server streaming), input goes on SendInput
// (unary), keyed by one client-generated attach_id. The browser's
// fetch transport cannot send a streaming request body, so the
// bidi form could never establish from the console; the split is
// the one control-plane API for CLI, Web, agent, and doctor (G03).
func attachLoop(client nexusv1connect.TerminalServiceClient, id string) error {
	return attachLoopFirst(client, &nexusv1.AttachStreamRequest{SessionId: id})
}

// attachLoopFirst is attachLoop with a caller-built first message:
// `nexus connect --share` attaches to a session on another device
// (Device set) as a read-only guest (ReadOnly set), and the server
// drops the guest's keystrokes — the stdin pump still runs, but
// its bytes never reach the session.
func attachLoopFirst(client nexusv1connect.TerminalServiceClient, first *nexusv1.AttachStreamRequest) error {
	id := first.GetSessionId()
	stdinFD := int(os.Stdin.Fd())
	isTTY := term.IsTerminal(stdinFD)
	cols, rows := 80, 24
	var oldState *term.State
	if isTTY {
		if c, r, err := term.GetSize(stdinFD); err == nil {
			cols, rows = c, r
		}
		st, err := term.MakeRaw(stdinFD)
		if err == nil {
			oldState = st
			defer func() { _ = term.Restore(stdinFD, oldState) }()
		} else {
			// Raw mode failed: keep going without it (keys like
			// Ctrl-C will kill this CLI instead of reaching the
			// remote shell), rather than refusing to attach.
			fmt.Fprintf(os.Stderr, "terminal: cannot set raw mode: %v\n", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The attach_id keys SendInput to this AttachStream. The server
	// never invents one, so the client generates it: 16 random
	// bytes, hex — unique per attach even across processes, no new
	// dependency.
	var randBuf [16]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("terminal: cannot generate attach_id: %w", err)
	}
	attachID := "cli-" + hex.EncodeToString(randBuf[:])
	stream, err := client.AttachStream(ctx, connect.NewRequest(&nexusv1.AttachStreamRequest{
		SessionId: first.GetSessionId(),
		Device:    first.GetDevice(),
		ReadOnly:  first.GetReadOnly(),
		AttachId:  attachID,
		Cols:      int32(cols),
		Rows:      int32(rows),
	}))
	if err != nil {
		return err
	}

	// send delivers one SendInput. A chain, not a pool: the stdin
	// pump and the resize watcher share it under a mutex, so
	// keystrokes arrive in order. A SendInput error is swallowed
	// here (the output pump below is the one that reports it):
	// the server ends the output stream with Unavailable when
	// delivery fails, so the attach ends there, not in a pump
	// that has no stdout to write to.
	var sendMu sync.Mutex
	send := func(stdin []byte, c, r int32) {
		sendMu.Lock()
		defer sendMu.Unlock()
		_, _ = client.SendInput(ctx, connect.NewRequest(&nexusv1.SendInputRequest{
			AttachId:  attachID,
			SessionId: id,
			Stdin:     stdin,
			Cols:      c,
			Rows:      r,
		}))
	}

	// Window resizes follow the local terminal (TTY only). The
	// mechanism is per-platform (SIGWINCH on Unix, polling on
	// Windows) — see resize_unix.go / resize_windows.go.
	if isTTY {
		stopResize := watchResize(stdinFD, id, func(m *nexusv1.SendInputRequest) error {
			send(m.GetStdin(), m.GetCols(), m.GetRows())
			return nil
		})
		defer stopResize()
	}

	// Stdin pump: bytes to the session. Ctrl-] (0x1d) detaches in
	// raw mode — the session keeps running. EOF ends the attach.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if isTTY {
					if idx := bytes.IndexByte(chunk, 0x1d); idx >= 0 {
						if idx > 0 {
							send(chunk[:idx], 0, 0)
						}
						cancel()
						return
					}
				}
				send(chunk, 0, 0)
			}
			if err != nil {
				// io.EOF (or a read error): no more input is
				// coming. The attach does NOT end here: the
				// server keeps sending output until the session's
				// process exits (like ssh, where stdin EOF does
				// not end the session). Do not cancel the
				// context — that would discard the replay the
				// server is about to send. A dead daemon closes
				// its sockets, which ends our Receive promptly;
				// there is no grace timer to get wrong.
				return
			}
		}
	}()

	// Output pump: session bytes to stdout. The stream ends when
	// the server closes it (session ended, or we detached) — then
	// Receive returns false and Err is nil (a clean end, not a
	// failure) — or with a real error when the daemon went away or
	// broke the attach (SendInput delivery failure: Unavailable).
	for stream.Receive() {
		if _, err := os.Stdout.Write(stream.Msg().Data); err != nil {
			return err
		}
	}
	if err := stream.Err(); err != nil {
		if ctx.Err() != nil {
			return nil // we detached; that is not an error.
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}
