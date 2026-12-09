package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/control"
	"golang.org/x/term"
)

func init() {
	Register("terminal", cmdTerminal)
	Register("attach", cmdAttach)
}

const terminalUsage = `usage: nexus terminal <device> [--command <cmd>]
   or: nexus terminal --attach <id>

Open an interactive terminal session on a device and attach to it
(R05, R06). The session lives in the daemon, not in this CLI process:
detach and the session keeps running; attach later and the screen is
still there.

  <device>        device name from nexus devices (empty means this device)
  --command <cmd> command to run in the session (default: your shell)
  --attach <id>   attach to an existing session instead of opening one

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
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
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

// attachLoop streams a session to this terminal: stdin goes to the
// session, session output goes to stdout. It returns when the user
// detaches (Ctrl-]), when the session's process exits, or when the
// daemon closes the stream. Stdin EOF only stops input (see the
// handler); the attach then waits for the session to exit.
func attachLoop(client nexusv1connect.TerminalServiceClient, id string) error {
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
	stream := client.Attach(ctx)
	var sendMu sync.Mutex
	send := func(m *nexusv1.AttachRequest) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(m)
	}
	if err := send(&nexusv1.AttachRequest{SessionId: id, Cols: int32(cols), Rows: int32(rows)}); err != nil {
		return err
	}

	// Window resizes follow the local terminal (TTY only).
	if isTTY {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGWINCH)
		defer signal.Stop(sigCh)
		go func() {
			for range sigCh {
				if c, r, err := term.GetSize(stdinFD); err == nil {
					_ = send(&nexusv1.AttachRequest{SessionId: id, Cols: int32(c), Rows: int32(r)})
				}
			}
		}()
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
							_ = send(&nexusv1.AttachRequest{SessionId: id, Stdin: chunk[:idx]})
						}
						_ = stream.CloseRequest()
						cancel()
						return
					}
				}
				if err := send(&nexusv1.AttachRequest{SessionId: id, Stdin: chunk}); err != nil {
					return
				}
			}
			if err != nil {
				// io.EOF (or a read error): half-close the request
				// stream, which tells the server no more input is
				// coming. The attach does NOT end here: the server
				// keeps sending output until the session's process
				// exits (like ssh, where stdin EOF does not end
				// the session). Do not cancel the context — that
				// would discard the replay the server is about to
				// send. A dead daemon closes its sockets, which
				// ends our Receive promptly; there is no grace
				// timer to get wrong.
				_ = stream.CloseRequest()
				return
			}
		}
	}()

	// Output pump: session bytes to stdout. Any receive error ends
	// the attach: an error wrapping io.EOF when the server closes
	// the stream (session ended, or we detached) — that is
	// connect-go's end-of-stream signal, not a failure — or a real
	// error when the daemon went away.
	for {
		msg, err := stream.Receive()
		if err != nil {
			if ctx.Err() != nil {
				return nil // we detached; that is not an error.
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if _, err := os.Stdout.Write(msg.Data); err != nil {
			return err
		}
	}
}
