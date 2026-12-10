package control

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/share"
)

// sharePump is the read-only enforcement for share byte streams
// (OpenShare and the R78 viewer proxy share it, so the rule cannot
// drift between the CLI guest and the browser guest):
//
//   - read-write shares pass everything through.
//   - read-only VNC (tcp, service name "vnc*" or "desktop-*";
//     see share.IsVNCService) gets the RFB-aware filter:
//     handshake through, input messages dropped.
//   - read-only other TCP drops all upstream bytes (the share is
//     download/stream-only; use --read-write for interactive
//     protocols).
//   - read-only HTTP allows bodyless GET/HEAD requests only.
//
// The RFB filter is fed from both directions and is not safe for
// concurrent use, so filterUp/filterDown serialise on p.mu — the
// two pump directions call them from different goroutines.
type sharePump struct {
	sh   *share.Share
	mu   sync.Mutex
	rfb  *share.RFBFilter
	http *httpReadOnlyFilter
	drop bool // read-only non-VNC TCP: drop all upstream bytes
}

func newSharePump(sh *share.Share) *sharePump {
	return newSharePumpAuth(sh, nil)
}

// newSharePumpAuth is newSharePump with daemon-side VNC-Auth: when
// password is non-nil and the share is a read-only VNC share, the
// RFB filter answers the server's challenge itself (I5-E route B
// round 3, see share.NewRFBFilterWithDaemonAuth). A nil password
// keeps the plain filter. The CLI OpenShare path keeps the plain
// pump — only the browser guest proxy arms daemon auth, and only
// when the daemon hosts the service (guest.go).
func newSharePumpAuth(sh *share.Share, password []byte) *sharePump {
	p := &sharePump{sh: sh}
	if !sh.ReadOnly {
		return p
	}
	switch sh.Kind {
	case share.KindTCP:
		if share.IsVNCService(sh.Target) {
			if password != nil {
				p.rfb = share.NewRFBFilterWithDaemonAuth(password)
			} else {
				p.rfb = share.NewRFBFilter()
			}
		} else {
			p.drop = true
		}
	case share.KindHTTP:
		p.http = newHTTPReadOnlyFilter()
	}
	return p
}

func (p *sharePump) filterUp(b []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drop {
		return nil, nil
	}
	if p.rfb != nil {
		return p.rfb.Client(b)
	}
	if p.http != nil {
		return p.http.Feed(b)
	}
	return b, nil
}

func (p *sharePump) filterDown(b []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rfb != nil {
		return p.rfb.Server(b)
	}
	return b, nil
}

// run pumps a local OpenShare bidi stream against a target conn.
// firstData is the upstream payload that arrived with the token
// (usually empty). It returns when either side ends; a filter
// refusal is an error, a clean close is nil.
func (p *sharePump) run(ctx context.Context, stream *connect.BidiStream[nexusv1.OpenShareRequest, nexusv1.OpenShareResponse], conn io.ReadWriteCloser, firstData []byte) error {
	if len(firstData) > 0 {
		out, err := p.filterUp(firstData)
		if err != nil {
			return err
		}
		if len(out) > 0 {
			if _, err := conn.Write(out); err != nil {
				return err
			}
		}
	}
	errCh := make(chan error, 2)
	// downDone closes when the downstream pump (the only
	// goroutine that calls stream.Send) has exited. run must not
	// return before that: the handler's return closes the stream,
	// and a Send still in flight at that point races the close
	// inside connect's bufio.Writer (M1: DATA RACE under -race).
	// The upstream pump is not joined — it is blocked in
	// stream.Receive, which only unblocks when the handler has
	// returned and connect closes the stream; after that it only
	// sends on errCh (buffered) and exits, touching no shared
	// state. Closing conn unblocks the downstream pump's Read.
	downDone := make(chan struct{})
	stopDown := func() {
		_ = conn.Close()
		<-downDone
	}
	// Upstream: CLI stream -> target.
	go func() {
		for {
			msg, err := stream.Receive()
			if err != nil {
				errCh <- err
				return
			}
			out, ferr := p.filterUp(msg.GetData())
			if ferr != nil {
				errCh <- ferr
				return
			}
			if len(out) == 0 {
				continue
			}
			if _, werr := conn.Write(out); werr != nil {
				errCh <- werr
				return
			}
		}
	}()
	// Downstream: target -> CLI stream.
	go func() {
		defer close(downDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				out, ferr := p.filterDown(buf[:n])
				if ferr != nil {
					errCh <- ferr
					return
				}
				if len(out) > 0 {
					if serr := stream.Send(&nexusv1.OpenShareResponse{Data: out}); serr != nil {
						errCh <- serr
						return
					}
				}
			}
			if err != nil {
				errCh <- err
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		stopDown()
		return nil
	case err := <-errCh:
		stopDown()
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		// A stream Receive error at close is a clean end, not a
		// failure: connect returns io.EOF wrapped, which the
		// check above already covers; anything else is real.
		if isStreamClosed(err) {
			return nil
		}
		return err
	}
}

// proxyShareStreams pumps a local OpenShare stream against a remote
// one (the guest daemon proxying to the origin). The origin owns
// enforcement and the use count, so this proxy filters nothing.
func proxyShareStreams(ctx context.Context, local *connect.BidiStream[nexusv1.OpenShareRequest, nexusv1.OpenShareResponse], remote ShareStream, firstData []byte) error {
	if len(firstData) > 0 {
		if err := remote.Send(&nexusv1.OpenShareRequest{Data: firstData}); err != nil {
			return err
		}
	}
	errCh := make(chan error, 2)
	// downDone closes when the downstream pump (the only
	// goroutine that calls local.Send) has exited. proxyShareStreams
	// must not return before that: the handler's return closes the
	// local stream, and a Send still in flight races the close
	// inside connect's bufio.Writer (same M1 root cause as
	// sharePump.run). Closing the remote stream unblocks the
	// downstream pump's Receive; the upstream pump is blocked in
	// local.Receive and only exits once the handler has returned
	// and connect closes the local stream, after which it only
	// sends on errCh (buffered) and exits.
	downDone := make(chan struct{})
	stopDown := func() {
		_ = remote.Close()
		<-downDone
	}
	go func() {
		for {
			msg, err := local.Receive()
			if err != nil {
				errCh <- err
				return
			}
			if err := remote.Send(&nexusv1.OpenShareRequest{Data: msg.GetData()}); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer close(downDone)
		for {
			resp, err := remote.Receive()
			if err != nil {
				errCh <- err
				return
			}
			if err := local.Send(&nexusv1.OpenShareResponse{Data: resp.GetData()}); err != nil {
				errCh <- err
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		stopDown()
		return nil
	case err := <-errCh:
		stopDown()
		if err == io.EOF || err == io.ErrUnexpectedEOF || isStreamClosed(err) {
			return nil
		}
		return err
	}
}

// isStreamClosed reports whether err is a stream ending normally
// (client went away, server closed): connect surfaces those as
// "stream closed" / context errors rather than io.EOF.
func isStreamClosed(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "stream closed") ||
		strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "connection closed")
}

// httpReadOnlyFilter allows bodyless GET/HEAD requests only (R73
// http shares). It parses the request head (up to the blank line),
// checks the method and that no body is declared, then forwards
// the head; the next request starts a new head. A request with a
// body, or any other method, is refused with an error — the stream
// ends rather than letting a write through.
type httpReadOnlyFilter struct {
	buf []byte
}

func newHTTPReadOnlyFilter() *httpReadOnlyFilter { return &httpReadOnlyFilter{} }

func (f *httpReadOnlyFilter) Feed(p []byte) ([]byte, error) {
	f.buf = append(f.buf, p...)
	var out []byte
	for {
		idx := bytes.Index(f.buf, []byte("\r\n\r\n"))
		if idx < 0 {
			if len(f.buf) > 64*1024 {
				return nil, fmt.Errorf("share: HTTP request head over 64 KiB (read-only share refuses it)")
			}
			return out, nil
		}
		head := f.buf[:idx+4]
		f.buf = f.buf[idx+4:]
		if err := checkReadOnlyHead(head); err != nil {
			return nil, err
		}
		out = append(out, head...)
	}
}

func checkReadOnlyHead(head []byte) error {
	lineEnd := bytes.Index(head, []byte("\r\n"))
	if lineEnd < 0 {
		return fmt.Errorf("share: malformed HTTP request (read-only share refuses it)")
	}
	parts := strings.SplitN(string(head[:lineEnd]), " ", 3)
	if len(parts) < 2 {
		return fmt.Errorf("share: malformed HTTP request line (read-only share refuses it)")
	}
	if parts[0] != "GET" && parts[0] != "HEAD" {
		return fmt.Errorf("share: read-only share refuses %s requests (GET/HEAD only)", parts[0])
	}
	// A body would be a write: refuse declared bodies outright.
	lower := bytes.ToLower(head)
	if bytes.Contains(lower, []byte("transfer-encoding:")) {
		return fmt.Errorf("share: read-only share refuses requests with a body")
	}
	if i := bytes.Index(lower, []byte("content-length:")); i >= 0 {
		rest := lower[i+len("content-length:"):]
		end := bytes.Index(rest, []byte("\r\n"))
		if end >= 0 {
			n, err := strconv.Atoi(strings.TrimSpace(string(rest[:end])))
			if err == nil && n > 0 {
				return fmt.Errorf("share: read-only share refuses requests with a body")
			}
		}
	}
	return nil
}
