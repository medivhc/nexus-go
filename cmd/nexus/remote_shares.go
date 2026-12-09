package main

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/routing"
)

// remoteShareDialer is the daemon's control.RemoteShareDialer (I5
// C1, R73/R160/R161): it asks one roster member's ShareService over
// the QUIC control plane (control.DialRemoteConn), direct first,
// relay fallback — the same dial shape as remoteServiceLister.
// Unary calls open one QUIC connection and close it afterwards;
// OpenShare keeps its connection alive for the life of the stream
// (the caller closes it via the returned ShareStream).
type remoteShareDialer struct {
	store  *identity.FileStore
	dialer routing.Dialer
}

func (d *remoteShareDialer) dial(ctx context.Context, peer core.PeerID) (*control.Client, func(), error) {
	roster, err := d.store.Roster()
	if err != nil {
		return nil, nil, fmt.Errorf("remote shares: read roster: %w", err)
	}
	var dev core.Device
	found := false
	for _, r := range roster {
		if r.PeerID == peer {
			dev, found = r, true
			break
		}
	}
	if !found {
		return nil, nil, fmt.Errorf("remote shares: peer %x is not in the roster", peer)
	}
	conn, err := d.dialer.Dial(ctx, peer, dev.Addrs)
	if err != nil {
		rconn, _, rerr := d.dialer.DialViaAny(ctx, peer)
		if rerr != nil {
			return nil, nil, fmt.Errorf("remote shares: dial %s: direct failed (%v) and relay fallback failed (%w)", dev.Name, err, rerr)
		}
		conn = rconn
	}
	client, err := control.DialRemoteConn(conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return client, func() { conn.Close() }, nil
}

// shareRequest builds a share RPC request marked as already-remote:
// the receiving daemon answers from its own store only (see
// control.ShareRemoteHeader) instead of fanning out again.
func shareRequest[T any](msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set(control.ShareRemoteHeader, "1")
	return req
}

func (d *remoteShareDialer) ResolveShare(ctx context.Context, peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
	client, closeFn, err := d.dial(ctx, peer)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	resp, err := client.Share.ResolveShare(ctx, shareRequest(&nexusv1.ResolveShareRequest{Token: token}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (d *remoteShareDialer) ConsumeShare(ctx context.Context, peer core.PeerID, token string) (*nexusv1.ConsumeShareResponse, error) {
	client, closeFn, err := d.dial(ctx, peer)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	resp, err := client.Share.ConsumeShare(ctx, shareRequest(&nexusv1.ConsumeShareRequest{Token: token}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (d *remoteShareDialer) ListShareFiles(ctx context.Context, peer core.PeerID, token, relPath string) (*nexusv1.ListShareFilesResponse, error) {
	client, closeFn, err := d.dial(ctx, peer)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	resp, err := client.Share.ListShareFiles(ctx, shareRequest(&nexusv1.ListShareFilesRequest{Token: token, RelPath: relPath}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (d *remoteShareDialer) FetchShareFileChunk(ctx context.Context, peer core.PeerID, token, relPath string, offset, length int64) (*nexusv1.FetchShareFileChunkResponse, error) {
	client, closeFn, err := d.dial(ctx, peer)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	resp, err := client.Share.FetchShareFileChunk(ctx, shareRequest(&nexusv1.FetchShareFileChunkRequest{Token: token, RelPath: relPath, Offset: offset, Length: length}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// remoteShareStream adapts a connect-go bidi stream to
// control.ShareStream: Close ends the request half first (the
// origin's pump sees EOF and winds down) and then the response
// half.
type remoteShareStream struct {
	stream *connect.BidiStreamForClient[nexusv1.OpenShareRequest, nexusv1.OpenShareResponse]
}

func (s *remoteShareStream) Send(req *nexusv1.OpenShareRequest) error {
	return s.stream.Send(req)
}

func (s *remoteShareStream) Receive() (*nexusv1.OpenShareResponse, error) {
	return s.stream.Receive()
}

func (s *remoteShareStream) Close() error {
	_ = s.stream.CloseRequest()
	return s.stream.CloseResponse()
}

func (d *remoteShareDialer) OpenShare(ctx context.Context, peer core.PeerID, token string) (control.ShareStream, error) {
	client, closeFn, err := d.dial(ctx, peer)
	if err != nil {
		return nil, err
	}
	stream := client.Share.OpenShare(ctx)
	stream.RequestHeader().Set(control.ShareRemoteHeader, "1")
	if err := stream.Send(&nexusv1.OpenShareRequest{Token: token}); err != nil {
		closeFn()
		return nil, fmt.Errorf("remote shares: send token to %x: %w", peer, err)
	}
	// The connection stays open for the stream's life; Close on
	// the stream closes the request/response halves, and the
	// connection is closed with them.
	return &remoteShareStreamWithConn{stream: &remoteShareStream{stream: stream}, closeConn: closeFn}, nil
}

// remoteShareStreamWithConn closes the underlying QUIC connection
// when the stream is done.
type remoteShareStreamWithConn struct {
	stream    *remoteShareStream
	closeConn func()
	closed    bool
}

func (s *remoteShareStreamWithConn) Send(req *nexusv1.OpenShareRequest) error {
	return s.stream.Send(req)
}

func (s *remoteShareStreamWithConn) Receive() (*nexusv1.OpenShareResponse, error) {
	return s.stream.Receive()
}

func (s *remoteShareStreamWithConn) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.stream.Close()
	s.closeConn()
	return err
}
