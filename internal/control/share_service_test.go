package control

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/routing"
	"github.com/medivhc/nexus-go/internal/share"
)

// testShareService builds a ShareService over testEngine with a live
// TCP listener published as vnc.xc-pc-linux.internal.
func testShareService(t *testing.T) (*ShareService, *routing.Engine, net.Listener) {
	t.Helper()
	e := testEngine(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	if err := e.Publish(core.Service{
		Name: "vnc.xc-pc-linux.internal", Device: "xc-pc-linux",
		Proto: "tcp", Port: port,
	}); err != nil {
		t.Fatalf("publish vnc: %v", err)
	}
	st, err := share.NewStore(t.TempDir(), "xc-pc-linux")
	if err != nil {
		t.Fatal(err)
	}
	svc := NewShareService(st, e, "xc-pc-linux", e.Self)
	return svc, e, ln
}

func TestShareCreateListRevoke(t *testing.T) {
	svc, _, _ := testShareService(t)
	ctx := context.Background()
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "tcp", Target: "vnc", TtlSeconds: 3600, MaxUses: 2,
	}))
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	if created.Msg.Token == "" || created.Msg.Share.GetStatus() != "active" {
		t.Fatalf("created = %+v", created.Msg)
	}
	if !created.Msg.Share.GetReadOnly() {
		t.Fatal("shares are read-only by default")
	}
	list, err := svc.ListShares(ctx, connect.NewRequest(&nexusv1.ListSharesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Msg.Shares) != 1 {
		t.Fatalf("ListShares = %d, want 1", len(list.Msg.Shares))
	}
	// Resolve is free and returns the three-tier guidance.
	res, err := svc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: created.Msg.Token}))
	if err != nil {
		t.Fatalf("ResolveShare: %v", err)
	}
	if res.Msg.OriginDevice != "xc-pc-linux" || !strings.Contains(res.Msg.ConnectCommand, "nexus connect --share ") {
		t.Fatalf("resolve = %+v", res.Msg)
	}
	if !strings.Contains(res.Msg.NativeHint, "15900") {
		t.Fatalf("VNC native hint = %q", res.Msg.NativeHint)
	}
	// Consuming exhausts max_uses=2; the third consume fails and
	// resolving then fails too (all unusable states are NotFound).
	for i := 0; i < 2; i++ {
		if _, err := svc.ConsumeShare(ctx, connect.NewRequest(&nexusv1.ConsumeShareRequest{Token: created.Msg.Token})); err != nil {
			t.Fatalf("consume %d: %v", i+1, err)
		}
	}
	if _, err := svc.ConsumeShare(ctx, connect.NewRequest(&nexusv1.ConsumeShareRequest{Token: created.Msg.Token})); err == nil {
		t.Fatal("third consume must fail (exhausted)")
	}
	if _, err := svc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: created.Msg.Token})); err == nil {
		t.Fatal("resolve of an exhausted share must fail")
	}
	// Revoke, then revoke again (second is an error).
	if _, err := svc.RevokeShare(ctx, connect.NewRequest(&nexusv1.RevokeShareRequest{Id: created.Msg.Share.GetId()})); err != nil {
		t.Fatalf("RevokeShare: %v", err)
	}
	if _, err := svc.RevokeShare(ctx, connect.NewRequest(&nexusv1.RevokeShareRequest{Id: created.Msg.Share.GetId()})); err == nil {
		t.Fatal("double revoke must fail")
	}
	if _, err := svc.RevokeShare(ctx, connect.NewRequest(&nexusv1.RevokeShareRequest{Id: "shr-nope"})); err == nil {
		t.Fatal("revoke of an unknown share must fail")
	}
}

func TestShareCreateValidation(t *testing.T) {
	svc, _, _ := testShareService(t)
	ctx := context.Background()
	// Unknown service does not resolve.
	if _, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{Kind: "tcp", Target: "nosuchservice"})); err == nil {
		t.Fatal("create for an unresolvable service must fail")
	}
	// Unknown kind.
	if _, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{Kind: "bogus", Target: "x"})); err == nil {
		t.Fatal("create with an unknown kind must fail")
	}
	// Missing file target.
	if _, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{Kind: "file", Target: "/nonexistent/xyz"})); err == nil {
		t.Fatal("create for a missing file target must fail")
	}
	// Terminal target with a bad shape.
	if _, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{Kind: "terminal", Target: "noslash"})); err == nil {
		t.Fatal("create with a malformed terminal target must fail")
	}
}

func TestShareFileRoundTrip(t *testing.T) {
	svc, _, _ := testShareService(t)
	ctx := context.Background()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello share"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: root, TtlSeconds: 3600, MaxUses: 1,
	}))
	if err != nil {
		t.Fatalf("CreateShare file: %v", err)
	}
	token := created.Msg.Token
	// Listing is free (does not consume).
	list, err := svc.ListShareFiles(ctx, connect.NewRequest(&nexusv1.ListShareFilesRequest{Token: token}))
	if err != nil {
		t.Fatalf("ListShareFiles: %v", err)
	}
	if len(list.Msg.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(list.Msg.Entries))
	}
	// Listing outside the root is refused.
	if _, err := svc.ListShareFiles(ctx, connect.NewRequest(&nexusv1.ListShareFilesRequest{Token: token, RelPath: "../.."})); err == nil {
		t.Fatal("listing outside the share must fail")
	}
	// Downloading consumes the single use; the second download fails.
	chunk, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{Token: token, RelPath: "hello.txt"}))
	if err != nil {
		t.Fatalf("FetchShareFileChunk: %v", err)
	}
	if string(chunk.Msg.Data) != "hello share" || chunk.Msg.TotalSize != 11 {
		t.Fatalf("chunk = %q total=%d", chunk.Msg.Data, chunk.Msg.TotalSize)
	}
	if _, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{Token: token, RelPath: "hello.txt"})); err == nil {
		t.Fatal("second download must fail (use exhausted)")
	}
}

func TestShareDiscoverDesktop(t *testing.T) {
	svc, _, _ := testShareService(t)
	ctx := context.Background()
	// No desktop server in the test env (nothing on 5900/3389):
	// the RPC reports an empty list, honestly.
	resp, err := svc.DiscoverDesktop(ctx, connect.NewRequest(&nexusv1.DiscoverDesktopRequest{}))
	if err != nil {
		t.Fatalf("DiscoverDesktop: %v", err)
	}
	if len(resp.Msg.Servers) != 0 {
		t.Fatalf("servers = %+v, want empty", resp.Msg.Servers)
	}
}

// testShareClient serves a ShareService over an httptest TLS server
// (HTTP/2, for the OpenShare bidi stream).
func testShareClient(t *testing.T, svc *ShareService) nexusv1connect.ShareServiceClient {
	t.Helper()
	mux := http.NewServeMux()
	pattern, handler := nexusv1connect.NewShareServiceHandler(svc)
	mux.Handle(pattern, handler)
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return nexusv1connect.NewShareServiceClient(srv.Client(), srv.URL)
}

func TestShareOpenShareEcho(t *testing.T) {
	svc, _, ln := testShareService(t)
	// The published VNC port echoes bytes (a fake service, not a
	// real VNC server — read-write share, so no RFB filter).
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						conn.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "tcp", Target: "vnc", TtlSeconds: 3600, MaxUses: 0, ReadWrite: true,
	}))
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	client := testShareClient(t, svc)
	stream := client.OpenShare(ctx)
	if err := stream.Send(&nexusv1.OpenShareRequest{Token: created.Msg.Token}); err != nil {
		t.Fatalf("OpenShare send token: %v", err)
	}
	if err := stream.Send(&nexusv1.OpenShareRequest{Data: []byte("ping")}); err != nil {
		t.Fatalf("OpenShare send data: %v", err)
	}
	resp, err := stream.Receive()
	if err != nil {
		t.Fatalf("OpenShare receive: %v", err)
	}
	if string(resp.Data) != "ping" {
		t.Fatalf("echo = %q, want ping", resp.Data)
	}
	if err := stream.CloseRequest(); err != nil {
		t.Fatalf("CloseRequest: %v", err)
	}
	// The share has max_uses=0 (unlimited): the open consumed one
	// use and the count shows it.
	list, err := svc.ListShares(ctx, connect.NewRequest(&nexusv1.ListSharesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if list.Msg.Shares[0].GetUses() != 1 {
		t.Fatalf("uses = %d, want 1", list.Msg.Shares[0].GetUses())
	}
}

func TestShareOpenShareReadOnlyDropsUpstream(t *testing.T) {
	svc, _, ln := testShareService(t)
	// A fake service that records what it receives.
	received := make(chan []byte, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				if n > 0 {
					received <- append([]byte{}, buf[:n]...)
				}
				// Keep the connection open briefly so the pump can
				// finish; then close.
				time.Sleep(200 * time.Millisecond)
			}(c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Read-only, non-VNC tcp share: upstream bytes are dropped.
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "tcp", Target: "vnc", TtlSeconds: 3600, MaxUses: 0,
	}))
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	_ = created
	// NOTE: target "vnc" is VNC-named, so the RFB filter applies —
	// a 12-byte non-RFB version banner makes the pump refuse the
	// stream at once (fail closed), and nothing reaches the service.
	// ("ping" alone would only be buffered: the filter needs 12
	// bytes to judge the version banner.)
	client := testShareClient(t, svc)
	stream := client.OpenShare(ctx)
	if err := stream.Send(&nexusv1.OpenShareRequest{Token: created.Msg.Token}); err != nil {
		t.Fatalf("send token: %v", err)
	}
	if err := stream.Send(&nexusv1.OpenShareRequest{Data: []byte("HELLO WORLD\n")}); err != nil {
		t.Fatalf("send data: %v", err)
	}
	_, err = stream.Receive()
	if err == nil {
		t.Fatal("read-only VNC share fed non-RFB bytes must fail the stream, not pass them through")
	}
	select {
	case b := <-received:
		t.Fatalf("service received %q through a read-only share", b)
	case <-time.After(500 * time.Millisecond):
	}
}

// fakeRemoteShareDialer is a RemoteShareDialer with scripted
// per-peer behaviour, for the resolveAnywhere fan-out tests.
type fakeRemoteShareDialer struct {
	resolve func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error)
	consume func(peer core.PeerID, token string) (*nexusv1.ConsumeShareResponse, error)
	// openShare, when set, scripts OpenShare (proxy-pump tests).
	openShare func(ctx context.Context, peer core.PeerID, token string) (ShareStream, error)
}

func (f *fakeRemoteShareDialer) ResolveShare(ctx context.Context, peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
	return f.resolve(peer, token)
}

func (f *fakeRemoteShareDialer) ConsumeShare(ctx context.Context, peer core.PeerID, token string) (*nexusv1.ConsumeShareResponse, error) {
	if f.consume == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("fake: ConsumeShare not scripted"))
	}
	return f.consume(peer, token)
}

func (f *fakeRemoteShareDialer) ListShareFiles(ctx context.Context, peer core.PeerID, token, relPath string) (*nexusv1.ListShareFilesResponse, error) {
	return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("fake: ListShareFiles not scripted"))
}

func (f *fakeRemoteShareDialer) FetchShareFileChunk(ctx context.Context, peer core.PeerID, token, relPath string, offset, length int64) (*nexusv1.FetchShareFileChunkResponse, error) {
	return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("fake: FetchShareFileChunk not scripted"))
}

func (f *fakeRemoteShareDialer) OpenShare(ctx context.Context, peer core.PeerID, token string) (ShareStream, error) {
	if f.openShare != nil {
		return f.openShare(ctx, peer, token)
	}
	return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("fake: OpenShare not scripted"))
}

// TestShareResolveAnywhereConcurrent (I5 C1 live catch, 2026-12-10):
// a sequential fan-out turned one slow peer into a 5s resolve and
// a transient dial failure into a false NotFound. The fan-out is
// concurrent now: a slow peer that never answers must not hold up
// a fast peer that has the share, and when every peer fails to
// answer at all the error is Unavailable (retryable), not NotFound.
func TestShareResolveAnywhereConcurrent(t *testing.T) {
	svc, _, _ := testShareService(t)
	slow := core.PeerID{0x01}
	fast := core.PeerID{0x02}
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: slow}, {PeerID: fast}}, nil
	}
	svc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		if peer == slow {
			// A peer that hangs past the 5s fan-out timeout: the
			// lookup must not wait for it.
			time.Sleep(30 * time.Second)
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("slow peer"))
		}
		return &nexusv1.ResolveShareResponse{
			Share:        &nexusv1.Share{Id: "shr-remote", Kind: "tcp", Target: "vnc"},
			OriginDevice: "far-device",
		}, nil
	}}
	ctx := context.Background()
	start := time.Now()
	res, err := svc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: "sh_00000000000000000000000000000000"}))
	if err != nil {
		t.Fatalf("ResolveShare: %v", err)
	}
	if res.Msg.GetOriginDevice() != "far-device" {
		t.Fatalf("origin = %q, want far-device", res.Msg.GetOriginDevice())
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("resolve took %v with a fast peer available, want < 4s (concurrent fan-out)", elapsed)
	}
}

func TestShareResolveAnywhereAllDialErrorsIsUnavailable(t *testing.T) {
	svc, _, _ := testShareService(t)
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: core.PeerID{0x01}}, {PeerID: core.PeerID{0x02}}}, nil
	}
	svc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("dial failed"))
	}}
	_, err := svc.ResolveShare(context.Background(), connect.NewRequest(&nexusv1.ResolveShareRequest{Token: "sh_00000000000000000000000000000000"}))
	if err == nil {
		t.Fatal("expected an error when no peer can be reached")
	}
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable (a dial failure is not a dead share)", connect.CodeOf(err))
	}
}

func TestShareResolveAnywhereAllNotFoundIsNotFound(t *testing.T) {
	svc, _, _ := testShareService(t)
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: core.PeerID{0x01}}, {PeerID: core.PeerID{0x02}}}, nil
	}
	svc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no such share"))
	}}
	_, err := svc.ResolveShare(context.Background(), connect.NewRequest(&nexusv1.ResolveShareRequest{Token: "sh_00000000000000000000000000000000"}))
	if err == nil {
		t.Fatal("expected an error when no peer has the share")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound", connect.CodeOf(err))
	}
}

// TestShareResolveDefinitiveUnusableBeatsDialError (O1, I5-D6): a
// max-uses=1 share, exhausted at its origin, resolved by a guest
// while a stale roster member is down. The origin definitively
// answers "known but unusable" and the stale member's dial fails —
// the guest must report NotFound ("unknown or unusable share"),
// the same answer it gave when every member was alive, not
// Unavailable ("could not reach any peer").
func TestShareResolveDefinitiveUnusableBeatsDialError(t *testing.T) {
	svc, _, _ := testShareService(t)
	origin := core.PeerID{0x01}
	stale := core.PeerID{0x02}
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: origin}, {PeerID: stale}}, nil
	}
	svc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		if peer == stale {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("dial stale peer: timeout"))
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, share.ErrKnownUnusable)
	}}
	_, err := svc.ResolveShare(context.Background(), connect.NewRequest(&nexusv1.ResolveShareRequest{Token: "sh_00000000000000000000000000000000"}))
	if err == nil {
		t.Fatal("expected an error for an exhausted share")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (a definitive unusable answer beats a dial failure)", connect.CodeOf(err))
	}
	if !strings.Contains(err.Error(), "unknown or unusable") {
		t.Fatalf("error = %v, want the public 'unknown or unusable share' message", err)
	}
}

// TestShareResolveOriginDownStaysUnavailable (95886f1 guard, I5-D6):
// the mirror image of O1 — the share's origin is merely
// unreachable, and another peer answers plain NotFound ("not here").
// That NotFound is not evidence about the share: the origin may
// hold a live share. The answer must stay Unavailable (retryable),
// never a false NotFound. Only a definitive "known but unusable"
// answer from the origin beats a dial error.
func TestShareResolveOriginDownStaysUnavailable(t *testing.T) {
	svc, _, _ := testShareService(t)
	origin := core.PeerID{0x01}
	other := core.PeerID{0x02}
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: origin}, {PeerID: other}}, nil
	}
	svc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		if peer == origin {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("dial origin: timeout"))
		}
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no such share"))
	}}
	_, err := svc.ResolveShare(context.Background(), connect.NewRequest(&nexusv1.ResolveShareRequest{Token: "sh_00000000000000000000000000000000"}))
	if err == nil {
		t.Fatal("expected an error when the origin cannot be reached")
	}
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("code = %v, want Unavailable (a plain NotFound from a non-owner is not evidence the share is dead)", connect.CodeOf(err))
	}
}

// TestShareResolveExhaustedShareTwoDaemons (O1, I5-D6, end to end at
// the handler level): two real ShareServices — an origin whose
// max-uses=1 file share is exhausted, and a guest whose fan-out
// reaches the origin through the remote-marked handler and a stale
// peer through a dial failure. The guest's resolve and consume must
// both report NotFound, and the origin must answer its own exhausted
// share locally without fanning out at all (its dialer must never
// be called, even with a down roster member).
func TestShareResolveExhaustedShareTwoDaemons(t *testing.T) {
	originSvc, originEngine, _ := testShareService(t)
	guestSvc, _, _ := testShareService(t)
	ctx := context.Background()

	// A max-uses=1 file share on the origin, exhausted by one use.
	_, token, err := originSvc.store.Create(share.KindFile, t.TempDir(), 3600, 1, false)
	if err != nil {
		t.Fatalf("origin create: %v", err)
	}
	if _, err := originSvc.store.UseToken(token); err != nil {
		t.Fatalf("origin use: %v", err)
	}

	// The origin's remote-marked answer carries the definitive
	// signal: FailedPrecondition + ErrKnownUnusable.
	remoteReq := connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token})
	remoteReq.Header().Set(ShareRemoteHeader, "1")
	_, err = originSvc.ResolveShare(ctx, remoteReq)
	if err == nil {
		t.Fatal("origin remote-marked resolve of an exhausted share must fail")
	}
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("origin remote code = %v, want FailedPrecondition (the inter-daemon definitive signal)", connect.CodeOf(err))
	}
	if !strings.Contains(err.Error(), "known but unusable") {
		t.Fatalf("origin remote error = %v, want the known-but-unusable signal", err)
	}

	// The guest fans out: the origin answers definitively, the
	// stale member fails to dial. Resolve and consume must both
	// report the public NotFound, not Unavailable.
	stale := core.PeerID{0x99}
	guestSvc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: originEngine.Self}, {PeerID: stale}}, nil
	}
	guestSvc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		if peer == stale {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("dial stale peer: timeout"))
		}
		req := connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token})
		req.Header().Set(ShareRemoteHeader, "1")
		resp, rerr := originSvc.ResolveShare(ctx, req)
		if rerr != nil {
			return nil, rerr
		}
		return resp.Msg, nil
	}}
	_, err = guestSvc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token}))
	if err == nil {
		t.Fatal("guest resolve of an exhausted share must fail")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("guest resolve code = %v, want NotFound", connect.CodeOf(err))
	}
	_, err = guestSvc.ConsumeShare(ctx, connect.NewRequest(&nexusv1.ConsumeShareRequest{Token: token}))
	if err == nil {
		t.Fatal("guest consume of an exhausted share must fail")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("guest consume code = %v, want NotFound", connect.CodeOf(err))
	}

	// The origin itself resolves its own exhausted share locally
	// with no fan-out: the dialer must never be called, even
	// though a roster member is down.
	called := atomic.Bool{}
	originSvc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: core.PeerID{0x99}}}, nil
	}
	originSvc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		called.Store(true)
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("must not be called"))
	}}
	_, err = originSvc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token}))
	if err == nil {
		t.Fatal("origin local resolve of an exhausted share must fail")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("origin local resolve code = %v, want NotFound", connect.CodeOf(err))
	}
	if called.Load() {
		t.Fatal("origin fanned out for a share it owns and knows is dead — the fan-out must be skipped")
	}
}

// TestShareResolveRemoteHeaderNoFanout (I5 C1 live catch, 2026-12-10):
// a fan-out that recurses — each peer re-fanning to every other
// peer — explodes the in-flight RPC tree on a cold network and the
// resolve never returns inside the CLI deadline. A call already
// marked remote (ShareRemoteHeader) must answer locally only: the
// fake dialer must never be called, and the answer is NotFound
// even though a peer would have had the share.
func TestShareResolveRemoteHeaderNoFanout(t *testing.T) {
	svc, _, _ := testShareService(t)
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: core.PeerID{0x01}}, {PeerID: core.PeerID{0x02}}}, nil
	}
	var called atomic.Bool
	svc.Remote = &fakeRemoteShareDialer{resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
		called.Store(true)
		return &nexusv1.ResolveShareResponse{
			Share:        &nexusv1.Share{Id: "shr-remote", Kind: "tcp", Target: "vnc"},
			OriginDevice: "far-device",
		}, nil
	}}
	token := "sh_00000000000000000000000000000000"
	remoteReq := connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token})
	remoteReq.Header().Set(ShareRemoteHeader, "1")
	_, err := svc.ResolveShare(context.Background(), remoteReq)
	if err == nil {
		t.Fatal("expected NotFound for a remote-marked resolve of a share this daemon does not own")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound", connect.CodeOf(err))
	}
	if called.Load() {
		t.Fatal("remote-marked resolve fanned out — the recursion the header exists to kill")
	}
	// The same setup fans out for a local caller.
	res, err := svc.ResolveShare(context.Background(), connect.NewRequest(&nexusv1.ResolveShareRequest{Token: token}))
	if err != nil {
		t.Fatalf("local resolve: %v", err)
	}
	if res.Msg.GetOriginDevice() != "far-device" {
		t.Fatalf("origin = %q, want far-device", res.Msg.GetOriginDevice())
	}
}

// TestShareConsumeFansOutToOrigin (I5 C1 live catch, 2026-12-10):
// `nexus connect` on a terminal share failed NotFound while `share
// resolve` worked, because the CLI's ConsumeShare hit the guest
// daemon's store, which never owned the share. A local ConsumeShare
// must consume at the origin; a remote-marked one stays local.
func TestShareConsumeFansOutToOrigin(t *testing.T) {
	svc, _, _ := testShareService(t)
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: core.PeerID{0x01}}}, nil
	}
	token := "sh_00000000000000000000000000000000"
	remote := &nexusv1.Share{Id: "shr-remote", Kind: "terminal", Target: "far-device/sess-1", Uses: 1, MaxUses: 2}
	svc.Remote = &fakeRemoteShareDialer{
		resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
			return &nexusv1.ResolveShareResponse{Share: remote, OriginDevice: "far-device"}, nil
		},
		consume: func(peer core.PeerID, token string) (*nexusv1.ConsumeShareResponse, error) {
			return &nexusv1.ConsumeShareResponse{Share: remote}, nil
		},
	}
	// Local caller: consumes at the origin, returns the origin's
	// (incremented) share.
	resp, err := svc.ConsumeShare(context.Background(), connect.NewRequest(&nexusv1.ConsumeShareRequest{Token: token}))
	if err != nil {
		t.Fatalf("local ConsumeShare: %v", err)
	}
	if resp.Msg.GetShare().GetId() != "shr-remote" || resp.Msg.GetShare().GetUses() != 1 {
		t.Fatalf("consumed = %+v, want the origin's share (uses 1)", resp.Msg.GetShare())
	}
	// Remote-marked caller: local only — this daemon does not own
	// the share, so NotFound, and the fake must never be called.
	var called atomic.Bool
	svc.Remote = &fakeRemoteShareDialer{
		resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
			called.Store(true)
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no such share"))
		},
		consume: func(peer core.PeerID, token string) (*nexusv1.ConsumeShareResponse, error) {
			called.Store(true)
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no such share"))
		},
	}
	remoteReq := connect.NewRequest(&nexusv1.ConsumeShareRequest{Token: token})
	remoteReq.Header().Set(ShareRemoteHeader, "1")
	if _, err := svc.ConsumeShare(context.Background(), remoteReq); err == nil {
		t.Fatal("expected NotFound for a remote-marked consume of a share this daemon does not own")
	} else if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound", connect.CodeOf(err))
	}
	if called.Load() {
		t.Fatal("remote-marked consume fanned out — the origin must consume locally only")
	}
}

// TestFetchShareFileChunkBadPathSpendsNoUse (I5 fix waveC, M4): a
// download that fails path validation (escape, absolute, a
// directory, a missing file) must not consume one of the share's
// uses. Before the fix Use ran before ResolveRel, so even the
// first failing fetch spent the share's only use and a retry with
// the right path failed "no uses left".
func TestFetchShareFileChunkBadPathSpendsNoUse(t *testing.T) {
	svc, _, _ := testShareService(t)
	ctx := context.Background()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello share\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: root, TtlSeconds: 3600, MaxUses: 1,
	}))
	if err != nil {
		t.Fatalf("CreateShare (dir): %v", err)
	}
	token := created.Msg.Token
	bad := []string{"../escape.txt", "/abs.txt", "sub", "nope.txt"}
	for _, rel := range bad {
		if _, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{
			Token: token, RelPath: rel, Offset: 0, Length: 1 << 20,
		})); err == nil {
			t.Errorf("FetchShareFileChunk(%q) = nil error, want failure", rel)
		}
	}
	// The share still has its one use: a good fetch succeeds.
	resp, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{
		Token: token, RelPath: "hello.txt", Offset: 0, Length: 1 << 20,
	}))
	if err != nil {
		t.Fatalf("FetchShareFileChunk(hello.txt) after bad paths: %v", err)
	}
	if string(resp.Msg.Data) != "hello share\n" {
		t.Fatalf("data = %q, want the file contents", resp.Msg.Data)
	}
	// And the use is now spent: a second good fetch is refused.
	if _, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{
		Token: token, RelPath: "hello.txt", Offset: 0, Length: 1 << 20,
	})); err == nil {
		t.Fatal("second fetch after the only use was spent succeeded, want failure")
	}

	// Same for a single-file share: rel "" is the file itself, and
	// a bad rel spends nothing.
	single := filepath.Join(root, "hello.txt")
	created2, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: single, TtlSeconds: 3600, MaxUses: 1,
	}))
	if err != nil {
		t.Fatalf("CreateShare (file): %v", err)
	}
	if _, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{
		Token: created2.Msg.Token, RelPath: "hello.txt", Offset: 0, Length: 1 << 20,
	})); err == nil {
		t.Fatal("FetchShareFileChunk on a single-file share with a non-empty rel succeeded, want failure")
	}
	resp2, err := svc.FetchShareFileChunk(ctx, connect.NewRequest(&nexusv1.FetchShareFileChunkRequest{
		Token: created2.Msg.Token, RelPath: "", Offset: 0, Length: 1 << 20,
	}))
	if err != nil {
		t.Fatalf("FetchShareFileChunk(single, rel=\"\") after a bad rel: %v", err)
	}
	if string(resp2.Msg.Data) != "hello share\n" {
		t.Fatalf("single-file data = %q", resp2.Msg.Data)
	}
}

// TestResolveShareTargetIsFile (I5 fix waveC, M3): the resolve
// response says whether a file share's target is a single file,
// so the CLI can give --download a meaning for it.
func TestResolveShareTargetIsFile(t *testing.T) {
	svc, _, _ := testShareService(t)
	ctx := context.Background()
	root := t.TempDir()
	file := filepath.Join(root, "one.bin")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirShare, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: root, TtlSeconds: 3600, MaxUses: 5,
	}))
	if err != nil {
		t.Fatalf("CreateShare (dir): %v", err)
	}
	fileShare, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: file, TtlSeconds: 3600, MaxUses: 5,
	}))
	if err != nil {
		t.Fatalf("CreateShare (file): %v", err)
	}
	resDir, err := svc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: dirShare.Msg.Token}))
	if err != nil {
		t.Fatalf("ResolveShare (dir): %v", err)
	}
	if resDir.Msg.GetTargetIsFile() {
		t.Fatal("ResolveShare (dir share): TargetIsFile = true, want false")
	}
	resFile, err := svc.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: fileShare.Msg.Token}))
	if err != nil {
		t.Fatalf("ResolveShare (file): %v", err)
	}
	if !resFile.Msg.GetTargetIsFile() {
		t.Fatal("ResolveShare (single-file share): TargetIsFile = false, want true")
	}
}
