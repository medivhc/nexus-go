package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("connect", cmdConnect) }

const connectUsage = `usage: nexus connect --share <token> [--listen 127.0.0.1:<port>] [--download <path>]

Use a temporary share as a guest (R73/R160/R161, I5 C1) — tier 2
of the three guest tiers (see nexus share resolve). The share's
TTL, use count, and read-only are enforced at the origin, not
here: resolving is free, one use is spent per data-plane session.

  --share <token>   the share token (sh_...), from the sharer
  --listen <addr>   local forward address for tcp/http shares
                    (default 127.0.0.1:0 — a free port, printed
                    when the forward is up; Ctrl-C stops it)
  --download <path> file shares only: download from the share.
                    directory share: <path> is the file inside
                    the shared directory (saved here under its
                    base name). single-file share: <path> is the
                    LOCAL destination the shared file is saved
                    to (the file itself is the share; no in-share
                    path is valid — use any filename, e.g.
                    --download copy.bin). Illegal values error
                    here, before any byte is fetched.

Kinds:
  file     without --download, prints the browser URL for the
           share (tier 1 needs no install); with --download,
           fetches the file through the daemon, chunk by chunk.
  http     forwards the service to --listen; open the printed
           http://127.0.0.1:<port>/ in a browser, or curl it.
  tcp      forwards the raw service to --listen; point a native
           client at it (a VNC viewer for a VNC share — the
           Nexus side drops pointer/keyboard input on a
           read-only share, never the viewer).
  terminal attaches to the shared session, read-only unless the
           share is read-write (Ctrl-] detaches; the session
           keeps running on the owner's device).
`

func cmdConnect(args []string) error {
	if hasHelp(args) {
		fmt.Print(connectUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "share", "listen", "download"); err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus connect --share <token> [--listen <addr>] [--download <path>]")
	}
	token := flags["share"]
	if token == "" {
		return fmt.Errorf("usage: nexus connect --share <token> [--listen <addr>] [--download <path>]")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	// 60s: the daemon-side fan-out budgets 30s per peer for a cold
	// QUIC dial, and the CLI must outlive it.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resolved, err := c.Share.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token}))
	if err != nil {
		return err
	}
	sh := resolved.Msg.GetShare()
	switch sh.GetKind() {
	case "file":
		return connectFile(c, token, resolved, flags["download"])
	case "terminal":
		return connectTerminal(c, token, sh)
	case "http", "tcp":
		return connectForward(c, token, sh, flags["listen"])
	default:
		return fmt.Errorf("share %s has unknown kind %q", sh.GetId(), sh.GetKind())
	}
}

// downloadTarget resolves a --download value to the in-share
// path to fetch and the local file to write (M3). The meaning
// depends on the share shape, which the resolve response reports
// (target_is_file):
//
//   - directory share: the value is the path inside the shared
//     directory; the local file is its base name.
//   - single-file share: the value is the local destination
//     (the shared file itself is rel_path ""); before this fix
//     no value was valid here — "" meant the browser tier, any
//     other value was joined onto the file's own path, and "."
//     died in os.Create(".").
//
// Illegal values fail here, locally, before the first chunk is
// fetched — so a bad value never spends one of the share's uses
// on the origin (M4) and never fails only on the guest side.
func downloadTarget(download string, singleFile bool) (relPath, outPath string, err error) {
	if download == "" {
		return "", "", fmt.Errorf("--download needs a value")
	}
	if download == "." || download == ".." || strings.HasSuffix(download, string(filepath.Separator)) {
		return "", "", fmt.Errorf("--download %q does not name a file", download)
	}
	if singleFile {
		if fi, serr := os.Stat(download); serr == nil && fi.IsDir() {
			return "", "", fmt.Errorf("--download %q is a directory", download)
		}
		return "", download, nil
	}
	if filepath.IsAbs(download) {
		return "", "", fmt.Errorf("--download %q must be relative to the share", download)
	}
	out := filepath.Base(download)
	if out == "." || out == ".." || out == "" {
		return "", "", fmt.Errorf("--download %q does not name a file", download)
	}
	if fi, serr := os.Stat(out); serr == nil && fi.IsDir() {
		return "", "", fmt.Errorf("--download %q would overwrite directory %q", download, out)
	}
	return download, out, nil
}

// connectFile serves a file share: without --download it prints
// the browser tier; with --download it fetches the file through
// the daemon's FetchShareFileChunk (which fans out to the origin
// and consumes one use at the origin).
func connectFile(c *control.Client, token string, resolved *connect.Response[nexusv1.ResolveShareResponse], download string) error {
	if download == "" {
		fmt.Printf("open in a browser: %s\n", resolved.Msg.GetBrowserPath())
		if resolved.Msg.GetTargetIsFile() {
			fmt.Printf("or download the file: nexus connect --share %s --download <local-file>\n", token)
		} else {
			fmt.Printf("or download a file: nexus connect --share %s --download <path>\n", token)
		}
		fmt.Printf("native hint: %s\n", resolved.Msg.GetNativeHint())
		return nil
	}
	relPath, out, err := downloadTarget(download, resolved.Msg.GetTargetIsFile())
	if err != nil {
		return err
	}
	ctx := context.Background()
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	var offset int64
	for {
		resp, err := c.Share.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{
			Token: token, RelPath: relPath, Offset: offset, Length: 1 << 20,
		}))
		if err != nil {
			return err
		}
		chunk := resp.Msg.GetData()
		if len(chunk) == 0 {
			break
		}
		if _, err := f.Write(chunk); err != nil {
			return err
		}
		offset += int64(len(chunk))
		if total := resp.Msg.GetTotalSize(); total > 0 && offset >= total {
			break
		}
	}
	fmt.Printf("downloaded %s (%d bytes)\n", out, offset)
	return nil
}

// connectTerminal attaches to a shared terminal session. The
// share's read-only flag decides whether keystrokes are dropped
// server-side; the target names the owning device and the session.
func connectTerminal(c *control.Client, token string, sh *nexusv1.Share) error {
	parts := strings.SplitN(sh.GetTarget(), "/", 2)
	if len(parts) != 2 {
		return fmt.Errorf("share %s has a malformed terminal target %q", sh.GetId(), sh.GetTarget())
	}
	// Consume one use at the origin before attaching: a guest
	// that only looks still spends one use, like a VNC view.
	if _, err := c.Share.ConsumeShare(context.Background(), connect.NewRequest(&nexusv1.ConsumeShareRequest{Token: token})); err != nil {
		return err
	}
	if sh.GetReadOnly() {
		fmt.Fprintf(os.Stderr, "read-only view of session %s on %s (keystrokes are dropped; Ctrl-] detaches)\n", parts[1], parts[0])
	} else {
		fmt.Fprintf(os.Stderr, "attached to session %s on %s (Ctrl-] detaches)\n", parts[1], parts[0])
	}
	return attachLoopFirst(c.Terminal, &nexusv1.AttachStreamRequest{
		SessionId: parts[1], Device: parts[0], ReadOnly: sh.GetReadOnly(),
	})
}

// connectForward listens locally and forwards each accepted
// connection through the daemon's OpenShare stream to the shared
// service. One use is spent per accepted connection, at the
// origin (the daemon's OpenShare consumes it when the stream
// opens).
func connectForward(c *control.Client, token string, sh *nexusv1.Share, listen string) error {
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listen, err)
	}
	defer ln.Close()
	if sh.GetKind() == "http" {
		fmt.Printf("forwarding shared http service %q to http://%s/ (Ctrl-C stops it)\n", sh.GetTarget(), ln.Addr())
	} else {
		fmt.Printf("forwarding shared tcp service %q to %s (Ctrl-C stops it)\n", sh.GetTarget(), ln.Addr())
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go forwardShareConn(c, token, conn)
	}
}

// forwardShareConn pumps one local connection through one
// OpenShare stream. The daemon's OpenShare consumes one use at
// the origin when the stream opens, and enforces the share's
// read-only filter there.
func forwardShareConn(c *control.Client, token string, conn net.Conn) {
	defer conn.Close()
	ctx := context.Background()
	stream := c.Share.OpenShare(ctx)
	if err := stream.Send(&nexusv1.OpenShareRequest{Token: token}); err != nil {
		_ = stream.CloseRequest()
		return
	}
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = stream.CloseRequest()
			conn.Close()
		})
	}
	// Local bytes -> the stream. A read error half-closes the
	// request side; the response side keeps flowing until the
	// origin closes it (like the terminal attach: stdin EOF does
	// not end the session's output).
	go func() {
		defer closeBoth()
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if serr := stream.Send(&nexusv1.OpenShareRequest{Data: buf[:n]}); serr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	// Stream bytes -> the local connection.
	for {
		resp, err := stream.Receive()
		if err != nil {
			if err != io.EOF {
				// The origin refused or died mid-stream; the
				// local connection just ends.
			}
			closeBoth()
			return
		}
		if _, err := conn.Write(resp.GetData()); err != nil {
			closeBoth()
			return
		}
	}
}
