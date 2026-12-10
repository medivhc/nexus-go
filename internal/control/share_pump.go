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
// two pump directions call them from different goroutines. One
// filter feed can produce output in both directions (see
// share.RFBOut), so either pump goroutine can write to either
// sink; those writes serialise on wmu (see forward). wmu is never
// held while acquiring p.mu, and stopDown's conn.Close unblocks
// any write holding wmu, so the two locks cannot deadlock.
type sharePump struct {
	sh   *share.Share
	mu   sync.Mutex
	wmu  sync.Mutex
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

// filterUp feeds upstream bytes through the filter and returns
// the output in both directions (see share.RFBOut). The caller
// must forward both halves.
func (p *sharePump) filterUp(b []byte) (share.RFBOut, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.drop {
		return share.RFBOut{}, nil
	}
	if p.rfb != nil {
		return p.rfb.Client(b)
	}
	if p.http != nil {
		out, err := p.http.Feed(b)
		if err != nil {
			return share.RFBOut{}, err
		}
		return share.RFBOut{ToServer: out}, nil
	}
	return share.RFBOut{ToServer: b}, nil
}

// filterDown feeds downstream bytes through the filter and returns
// the output in both directions (see share.RFBOut). The caller
// must forward both halves.
func (p *sharePump) filterDown(b []byte) (share.RFBOut, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rfb != nil {
		return p.rfb.Server(b)
	}
	return share.RFBOut{ToClient: b}, nil
}

// filterState returns the RFB filter's current state name for
// diagnostics ("none" when no filter is armed, e.g. owner mode). It
// takes p.mu: the filter is not safe for concurrent use, and the
// pump goroutines call filterUp/filterDown under the same lock.
func (p *sharePump) filterState() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rfb == nil {
		return "none"
	}
	return p.rfb.State()
}

// forward writes one filter result to its two sinks under wmu:
// ToServer to conn, ToClient via send. Either half may be empty.
// Both pump goroutines call it, so the two directions cannot
// interleave writes to the same sink (connect's stream.Send and
// coder's ws.Write are each serialised internally, but a conn
// Write racing a stream Send from the other goroutine is not).
func (p *sharePump) forward(out share.RFBOut, conn io.Writer, send func([]byte) error) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if len(out.ToServer) > 0 {
		if _, err := conn.Write(out.ToServer); err != nil {
			return err
		}
	}
	if len(out.ToClient) > 0 {
		if err := send(out.ToClient); err != nil {
			return err
		}
	}
	return nil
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
		if err := p.forward(out, conn, func(b []byte) error {
			return stream.Send(&nexusv1.OpenShareResponse{Data: b})
		}); err != nil {
			return err
		}
	}
	errCh := make(chan error, 2)
	// downDone closes when the downstream pump has exited. run
	// must not return before that: the handler's return closes the
	// stream, and a Send still in flight at that point races the
	// close inside connect's bufio.Writer (M1: DATA RACE under
	// -race). Both pump goroutines can Send now — one filter feed
	// can produce output in both directions, so the upstream pump
	// Sends cross-direction output too; the two Sends serialise
	// on wmu (see forward), and run drains wmu after stopDown so
	// no Send is in flight when it returns. The upstream pump is
	// not joined — it is blocked in stream.Receive, which only
	// unblocks when the handler has returned and connect closes
	// the stream; after that it only sends on errCh (buffered)
	// and exits, touching no shared state. Closing conn unblocks
	// the downstream pump's Read.
	downDone := make(chan struct{})
	stopDown := func() {
		_ = conn.Close()
		<-downDone
		// Drain any write still in flight from the upstream
		// pump (it can Send cross-direction output): the
		// handler's return closes the stream right after run
		// returns, and that close must not race a Send.
		p.wmu.Lock()
		p.wmu.Unlock()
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
			if werr := p.forward(out, conn, func(b []byte) error {
				return stream.Send(&nexusv1.OpenShareResponse{Data: b})
			}); werr != nil {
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
				if serr := p.forward(out, conn, func(b []byte) error {
					return stream.Send(&nexusv1.OpenShareResponse{Data: b})
				}); serr != nil {
					errCh <- serr
					return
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
