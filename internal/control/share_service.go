// Package control (ShareService): the temporary-share control plane
// (R73/R160/R161, I5 C1). Create/List/Revoke are local to the daemon
// that owns the share; Resolve/ListShareFiles/FetchShareFileChunk/
// ConsumeShare fan out to roster members, so a guest daemon can
// serve a share created on any device. OpenShare opens the byte
// stream to a tcp/http target — locally through the routing engine,
// remotely by proxying the origin's OpenShare (streaming works over
// DialRemoteConn).
//
// Enforcement always happens at the origin: the use is consumed
// there (Use, or ConsumeShare from a guest daemon), and read-only
// filtering runs there for OpenShare and in the guest daemon for
// the viewer proxy (which dials the target itself, so it consumes
// via ConsumeShare first). A guest daemon never enforces a share
// it does not own — it asks the origin.
package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/routing"
	"github.com/medivhc/nexus-go/internal/share"
)

// ShareRemoteHeader marks a ShareService call that already crossed
// the network: the receiving daemon answers from its own store
// only and never fans out again. Without it, a fan-out recurses
// (each peer re-fans to every other peer) and the in-flight RPC
// tree explodes on a cold network — observed live 2026-12-10 as a
// resolve that never returned inside the CLI's 30s deadline. The
// remote dialer (cmd/nexus) sets it on every call; the fan-out in
// resolveAnywhere only runs for local callers.
const ShareRemoteHeader = "X-Nexus-Share-Remote"

func isRemoteShareCall(h http.Header) bool { return h.Get(ShareRemoteHeader) == "1" }

// RemoteShareDialer dials one roster member's ShareService over the
// QUIC control plane. The daemon wires the DialRemoteConn-based
// implementation (cmd/nexus, mirroring remoteServiceLister); nil
// means no remote peers (tests, single-device daemons).
type RemoteShareDialer interface {
	ResolveShare(ctx context.Context, peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error)
	ConsumeShare(ctx context.Context, peer core.PeerID, token string) (*nexusv1.ConsumeShareResponse, error)
	ListShareFiles(ctx context.Context, peer core.PeerID, token, relPath string) (*nexusv1.ListShareFilesResponse, error)
	FetchShareFileChunk(ctx context.Context, peer core.PeerID, token, relPath string, offset, length int64) (*nexusv1.FetchShareFileChunkResponse, error)
	// OpenShare opens the origin's byte stream for token. The
	// returned stream is closed by the caller when done.
	OpenShare(ctx context.Context, peer core.PeerID, token string) (ShareStream, error)
}

// ShareStream is the origin side of an OpenShare bidi stream.
type ShareStream interface {
	Send(*nexusv1.OpenShareRequest) error
	Receive() (*nexusv1.OpenShareResponse, error)
	Close() error
}

// ShareService implements nexusv1connect.ShareServiceHandler.
type ShareService struct {
	store  *share.Store
	engine *routing.Engine
	device string
	self   core.PeerID
	// Roster lists the network's devices (for fan-out). Nil means
	// "this device only".
	Roster func() ([]core.Device, error)
	// Remote dials one peer's ShareService. Nil means no remotes.
	Remote RemoteShareDialer
	// SessionExists reports whether a terminal session exists.
	// Nil means "unknown — accept the target, fail at use time".
	SessionExists func(device, sessionID string) bool
}

// NewShareService builds the handler the daemon registers.
func NewShareService(store *share.Store, engine *routing.Engine, device string, self core.PeerID) *ShareService {
	return &ShareService{store: store, engine: engine, device: device, self: self}
}

func shareToProto(s *share.Share) *nexusv1.Share {
	return &nexusv1.Share{
		Id: s.ID, Kind: s.Kind, Target: s.Target, Device: s.Device,
		TtlSeconds: s.TTLSeconds, MaxUses: s.MaxUses, Uses: s.Uses,
		ReadOnly: s.ReadOnly, CreatedAtUnix: s.CreatedAt.Unix(),
		ExpiresAtUnix: s.ExpiresAt.Unix(), Status: s.Status(time.Now()),
	}
}

func (s *ShareService) CreateShare(ctx context.Context, req *connect.Request[nexusv1.CreateShareRequest]) (*connect.Response[nexusv1.CreateShareResponse], error) {
	msg := req.Msg
	target := msg.Target
	// Short service names mean "on this device", exactly like
	// `nexus publish`: expand to <name>.<device>.internal before
	// resolving, so a share can be created with "vnc" instead of
	// the full name. A dotted name that is not a full .internal
	// name is rejected, not guessed at.
	if msg.Kind == share.KindHTTP || msg.Kind == share.KindTCP {
		if parsed, ok := routing.ParseInternalName(target); ok {
			target = parsed.Full
		} else if !strings.Contains(target, ".") {
			target = strings.ToLower(target) + "." + strings.ToLower(s.device) + ".internal"
		} else {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: bad service name %q: want a service name like vnc, or a full <service>.<device>.internal name", target))
		}
	}
	if err := share.ValidateTarget(msg.Kind, target); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	// The target must exist now, not fail at first use: a service
	// must resolve, a terminal session must exist (locally; a
	// remote session is checked against the roster only — its
	// existence is confirmed when the guest attaches).
	switch msg.Kind {
	case share.KindHTTP, share.KindTCP:
		if s.engine != nil {
			if _, err := s.engine.Resolve(target); err != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: service %q does not resolve: %w", target, err))
			}
		}
	case share.KindTerminal:
		if s.SessionExists != nil {
			parts := strings.SplitN(target, "/", 2)
			if !s.SessionExists(parts[0], parts[1]) {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: terminal session %q does not exist", target))
			}
		}
	}
	sh, token, err := s.store.Create(msg.Kind, target, msg.TtlSeconds, msg.MaxUses, msg.ReadWrite)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.CreateShareResponse{Share: shareToProto(sh), Token: token}), nil
}

func (s *ShareService) ListShares(ctx context.Context, req *connect.Request[nexusv1.ListSharesRequest]) (*connect.Response[nexusv1.ListSharesResponse], error) {
	out := make([]*nexusv1.Share, 0)
	for _, sh := range s.store.List() {
		out = append(out, shareToProto(sh))
	}
	return connect.NewResponse(&nexusv1.ListSharesResponse{Shares: out}), nil
}

func (s *ShareService) RevokeShare(ctx context.Context, req *connect.Request[nexusv1.RevokeShareRequest]) (*connect.Response[nexusv1.RevokeShareResponse], error) {
	if err := s.store.Revoke(req.Msg.Id); err != nil {
		return nil, mapShareError(err)
	}
	return connect.NewResponse(&nexusv1.RevokeShareResponse{}), nil
}

// resolvedShare is a share plus where it lives.
type resolvedShare struct {
	share  *share.Share // local copy (nil when remote)
	peer   core.PeerID  // origin peer (self when local)
	device string       // origin device name
	remote bool
	// remoteResolve is the origin's ResolveShare response, for
	// remote shares (carries the proto share + guidance).
	remoteResolve *nexusv1.ResolveShareResponse
}

// resolveAnywhere resolves a token locally first, then by fan-out.
// Unknown, expired, exhausted, and revoked shares all answer
// NotFound — a guest cannot tell which.
func (s *ShareService) resolveAnywhere(ctx context.Context, token string, allowFanout bool) (*resolvedShare, error) {
	if sh, err := s.store.Resolve(token); err == nil {
		return &resolvedShare{share: sh, peer: s.self, device: s.device}, nil
	}
	if s.store.KnownUnusable(token) {
		// This daemon owns the token's share and knows it is dead
		// (expired, exhausted, or revoked) — no peer can revive
		// it, so there is nothing to fan out for. A local caller
		// gets the public NotFound at once, without a fan-out
		// whose dial failure could mask it (O1, I5-D6). A
		// remote-marked caller is another daemon's fan-out asking
		// the origin: it gets the definitive signal
		// (FailedPrecondition + ErrKnownUnusable), which its
		// fan-out maps back to NotFound — see isDefinitiveUnusable.
		if !allowFanout {
			return nil, connect.NewError(connect.CodeFailedPrecondition, share.ErrKnownUnusable)
		}
		return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	if !allowFanout {
		// A call that already crossed the network (ShareRemoteHeader
		// set) answers locally only — it never fans out again.
		return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	peers, err := s.rosterPeers()
	if err != nil || s.Remote == nil || len(peers) == 0 {
		return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	// Fan out to every peer CONCURRENTLY, first success wins. A
	// sequential fan-out with a 5s per-peer timeout turned one
	// slow dial into a 5s resolve — and, worse, a transient dial
	// failure into a false NotFound (observed live 2026-12-10:
	// a first download failed "unknown or unusable", the retry
	// worked). So the failure kinds stay apart, three ways:
	// a peer that answers "no such share" is a NotFound ("not
	// here"); a peer that cannot be reached at all is a dial
	// error; and a peer that definitively owns the share and
	// reports it unusable (isDefinitiveUnusable) is evidence
	// about the share itself. When every peer fails to answer
	// at all the caller gets Unavailable — retryable — never a
	// NotFound that claims the share is dead. But a definitive
	// "dead at the origin" outranks every dial error: a stale
	// member's unreachable dial must not re-label an exhausted
	// share as "could not reach any peer" (O1, I5-D6).
	// The per-peer budget is 30s, matching terminal.DialTimeout: a
	// cold QUIC dial to a NAT'd peer needs the relay-negotiation
	// budget, and a 5s cap turned cold starts into false
	// Unavailable (observed live 2026-12-10, right after a
	// daemon restart).
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		peer core.PeerID
		resp *nexusv1.ResolveShareResponse
		err  error
	}
	ch := make(chan result, len(peers))
	for _, peer := range peers {
		go func(peer core.PeerID) {
			pctx, pcancel := context.WithTimeout(ctx, 30*time.Second)
			defer pcancel()
			resp, rerr := s.Remote.ResolveShare(pctx, peer, token)
			if rerr != nil {
				ch <- result{peer: peer, err: rerr}
				return
			}
			if resp.GetShare() == nil {
				ch <- result{peer: peer, err: share.ErrNotFound}
				return
			}
			ch <- result{peer: peer, resp: resp}
		}(peer)
	}
	var dialErr error
	sawDefinitive := false
	for range peers {
		r := <-ch
		if r.resp != nil {
			return &resolvedShare{
				peer: r.peer, device: r.resp.GetOriginDevice(),
				remote: true, remoteResolve: r.resp,
			}, nil
		}
		// A peer that definitively owns the share and reports it
		// unusable outranks every dial error (O1): the share is
		// dead at its origin, whatever a stale member's dial did.
		if isDefinitiveUnusable(r.err) {
			sawDefinitive = true
			continue
		}
		// A peer answering NotFound means "not here" — keep
		// looking. Anything else means "could not be reached":
		// remember it, so a lookup that never reached any peer
		// reports Unavailable instead of a false NotFound.
		if connect.CodeOf(r.err) != connect.CodeNotFound && !errors.Is(r.err, share.ErrNotFound) {
			if dialErr == nil {
				dialErr = r.err
			}
		}
	}
	if sawDefinitive {
		return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	if dialErr != nil {
		return nil, connect.NewError(connect.CodeUnavailable,
			fmt.Errorf("share: could not reach any peer to resolve the share: %w", dialErr))
	}
	return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
}

// isDefinitiveUnusable reports whether a peer's resolve error is the
// origin's "this share is known but unusable" answer (O1, I5-D6):
// FailedPrecondition carrying share.ErrKnownUnusable. It is the only
// non-NotFound answer that is evidence about the share itself rather
// than about reachability, so the fan-out prefers it over dial
// errors. A plain NotFound ("not here") still does not win: when the
// origin is merely unreachable the answer stays Unavailable, never a
// false NotFound — the 95886f1 rule.
//
// The check is sentinel-based, never a substring of the error text
// (I5-E2, m10): in-process the chain still carries the sentinel
// (connect.Error unwraps to it), so errors.Is decides. Across the
// wire connect-go preserves only the code and the message text, not
// the chain — a decoded *connect.Error wraps a fresh error holding
// the message — so a remote answer is recognised by
// FailedPrecondition plus the sentinel's exact whole message.
// Matching the whole message (not a substring) is what keeps an
// unrelated FailedPrecondition that happens to contain the phrase
// from being misread as evidence about the share.
func isDefinitiveUnusable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, share.ErrKnownUnusable) {
		return true
	}
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		return false
	}
	var cerr *connect.Error
	if !errors.As(err, &cerr) {
		return false
	}
	return cerr.Message() == share.ErrKnownUnusable.Error()
}

// mapResolveError maps a resolve error for a follow-up call
// (ListShareFiles / FetchShareFileChunk / OpenShare) back to the
// public contract: a definitive-unusable answer from the origin is
// NotFound to the guest, never FailedPrecondition. Only ResolveShare
// itself passes the definitive signal through — its caller is the
// peer fan-out, which understands it. In practice this bites only in
// the resolve→use race (a share exhausting between the guest's
// resolve and its follow-up call); the guest's own resolveAnywhere
// never returns a definitive error to its callers.
func mapResolveError(err error) error {
	if isDefinitiveUnusable(err) {
		return connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	return err
}

func (s *ShareService) rosterPeers() ([]core.PeerID, error) {
	if s.Roster == nil {
		return nil, nil
	}
	roster, err := s.Roster()
	if err != nil {
		return nil, err
	}
	var out []core.PeerID
	for _, d := range roster {
		if d.PeerID != s.self {
			out = append(out, d.PeerID)
		}
	}
	return out, nil
}

func (s *ShareService) ResolveShare(ctx context.Context, req *connect.Request[nexusv1.ResolveShareRequest]) (*connect.Response[nexusv1.ResolveShareResponse], error) {
	token := req.Msg.Token
	if token == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: token must not be empty"))
	}
	res, err := s.resolveAnywhere(ctx, token, !isRemoteShareCall(req.Header()))
	if err != nil {
		return nil, err
	}
	if res.remote {
		return connect.NewResponse(res.remoteResolve), nil
	}
	g := share.Guide(res.share, token)
	// M3: tell the guest whether the file target is a single file
	// (the CLI's --download semantics depend on it). A stat
	// failure leaves it false — the download then fails the same
	// way a directory share with a bad path does.
	targetIsFile := false
	if res.share.Kind == share.KindFile {
		if fi, err := os.Stat(res.share.Target); err == nil {
			targetIsFile = !fi.IsDir()
		}
	}
	return connect.NewResponse(&nexusv1.ResolveShareResponse{
		Share: shareToProto(res.share), OriginDevice: res.device,
		BrowserPath: g.BrowserPath, ConnectCommand: g.ConnectCommand,
		NativeHint: g.NativeHint, TargetIsFile: targetIsFile,
	}), nil
}

func (s *ShareService) ConsumeShare(ctx context.Context, req *connect.Request[nexusv1.ConsumeShareRequest]) (*connect.Response[nexusv1.ConsumeShareResponse], error) {
	if isRemoteShareCall(req.Header()) {
		// Already at the origin: consume locally only, never
		// fan out again.
		sh, err := s.store.UseToken(req.Msg.Token)
		if err != nil {
			return nil, mapShareError(err)
		}
		// The token resolves to this share only while it is
		// usable: Use already checked that, so the consumed
		// share is returned with its incremented count.
		return connect.NewResponse(&nexusv1.ConsumeShareResponse{Share: shareToProto(sh)}), nil
	}
	// A local caller (the CLI, the console) consumes at the
	// origin, whichever device that is — a local-only consume
	// broke remote terminal shares (observed live 2026-12-10:
	// `nexus connect` on a terminal share failed NotFound while
	// `share resolve` worked, because the CLI's ConsumeShare hit
	// the guest daemon's store, which never owned the share).
	sh, err := s.consumeAnywhere(ctx, req.Msg.Token)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&nexusv1.ConsumeShareResponse{Share: shareToProto(sh)}), nil
}

// consumeAnywhere consumes one use at the origin, whichever device
// that is. It returns the share as the origin reports it (with the
// incremented use count).
func (s *ShareService) consumeAnywhere(ctx context.Context, token string) (*share.Share, error) {
	if sh, err := s.store.UseToken(token); err == nil {
		return sh, nil
	}
	res, err := s.resolveAnywhere(ctx, token, true)
	if err != nil {
		return nil, err
	}
	if !res.remote {
		return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, rerr := s.Remote.ConsumeShare(pctx, res.peer, token)
	if rerr != nil {
		return nil, mapShareError(rerr)
	}
	if resp.GetShare() == nil {
		return nil, connect.NewError(connect.CodeNotFound, share.ErrNotFound)
	}
	return protoToShare(resp.GetShare()), nil
}

func (s *ShareService) DiscoverDesktop(ctx context.Context, req *connect.Request[nexusv1.DiscoverDesktopRequest]) (*connect.Response[nexusv1.DiscoverDesktopResponse], error) {
	servers := share.DiscoverDesktop(ctx)
	// Mark already-published servers from the local registry.
	published := map[int]string{}
	if s.engine != nil {
		if local, err := s.engine.ListServices(); err == nil {
			for _, svc := range local {
				if svc.Proto != "tcp" {
					continue
				}
				name := strings.ToLower(svc.Name)
				base := strings.SplitN(name, ".", 2)[0]
				if base == "vnc" || base == "rdp" {
					published[svc.Port] = svc.Name
				}
			}
		}
	}
	out := make([]*nexusv1.DesktopServer, 0, len(servers))
	for _, srv := range servers {
		ds := &nexusv1.DesktopServer{Kind: srv.Kind, Port: int32(srv.Port), Banner: srv.Banner}
		if name, ok := published[srv.Port]; ok {
			ds.Published = true
			ds.ServiceName = name
		}
		out = append(out, ds)
	}
	return connect.NewResponse(&nexusv1.DiscoverDesktopResponse{Servers: out}), nil
}

func (s *ShareService) ListShareFiles(ctx context.Context, req *connect.Request[nexusv1.ListShareFilesRequest]) (*connect.Response[nexusv1.ListShareFilesResponse], error) {
	res, err := s.resolveAnywhere(ctx, req.Msg.Token, !isRemoteShareCall(req.Header()))
	if err != nil {
		return nil, mapResolveError(err)
	}
	if res.remote {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		resp, rerr := s.Remote.ListShareFiles(pctx, res.peer, req.Msg.Token, req.Msg.RelPath)
		if rerr != nil {
			return nil, mapShareError(rerr)
		}
		return connect.NewResponse(resp), nil
	}
	if res.share.Kind != share.KindFile {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: ListShareFiles needs a file share, got %q", res.share.Kind))
	}
	path, err := share.ResolveRel(res.share.Target, req.Msg.RelPath)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	ents, err := share.ListDir(path)
	if err != nil {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	out := make([]*nexusv1.ShareFileEntry, 0, len(ents))
	for _, e := range ents {
		out = append(out, &nexusv1.ShareFileEntry{Name: e.Name, IsDir: e.IsDir, Size: e.Size})
	}
	return connect.NewResponse(&nexusv1.ListShareFilesResponse{Entries: out}), nil
}

func (s *ShareService) FetchShareFileChunk(ctx context.Context, req *connect.Request[nexusv1.FetchShareFileChunkRequest]) (*connect.Response[nexusv1.FetchShareFileChunkResponse], error) {
	res, err := s.resolveAnywhere(ctx, req.Msg.Token, !isRemoteShareCall(req.Header()))
	if err != nil {
		return nil, mapResolveError(err)
	}
	if res.remote {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		resp, rerr := s.Remote.FetchShareFileChunk(pctx, res.peer, req.Msg.Token, req.Msg.RelPath, req.Msg.Offset, req.Msg.Length)
		if rerr != nil {
			return nil, mapShareError(rerr)
		}
		return connect.NewResponse(resp), nil
	}
	if res.share.Kind != share.KindFile {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: FetchShareFileChunk needs a file share, got %q", res.share.Kind))
	}
	// Validate the path BEFORE spending a use (M4): a path that
	// fails validation (escape, absolute, a directory, a missing
	// file) must not consume one of the share's uses. Only a
	// request that reaches the read can spend one; a file that
	// vanishes between this stat and the read below is a genuine
	// read failure, not a validation failure.
	path, err := share.ResolveRel(res.share.Target, req.Msg.RelPath)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if fi, err := os.Stat(path); err != nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("share: path %q: %w", req.Msg.RelPath, err))
	} else if fi.IsDir() {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: path %q is a directory", req.Msg.RelPath))
	}
	// Downloading consumes one use; the check and the increment
	// are atomic in the store.
	if _, err := s.store.Use(res.share.ID); err != nil {
		return nil, mapShareError(err)
	}
	data, total, err := share.ReadChunk(path, req.Msg.Offset, req.Msg.Length)
	if err != nil {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	return connect.NewResponse(&nexusv1.FetchShareFileChunkResponse{Data: data, TotalSize: total}), nil
}

// OpenShare opens a byte stream to a tcp/http share's target. The
// first message must carry the token; later messages carry upstream
// bytes. Read-only shares filter upstream bytes (RFB-aware for VNC,
// GET/HEAD-only for HTTP, dropped for other TCP). Opening consumes
// one use at the origin.
func (s *ShareService) OpenShare(ctx context.Context, stream *connect.BidiStream[nexusv1.OpenShareRequest, nexusv1.OpenShareResponse]) error {
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	token := first.GetToken()
	if token == "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: OpenShare needs a token in its first message"))
	}
	res, err := s.resolveAnywhere(ctx, token, !isRemoteShareCall(stream.RequestHeader()))
	if err != nil {
		return mapResolveError(err)
	}
	var sh *share.Share
	if res.remote {
		sh = protoToShare(res.remoteResolve.GetShare())
	} else {
		sh = res.share
	}
	if sh.Kind != share.KindTCP && sh.Kind != share.KindHTTP {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("share: OpenShare needs a tcp or http share, got %q", sh.Kind))
	}
	if res.remote {
		return s.openShareRemote(ctx, stream, res, sh, first)
	}
	return s.openShareLocal(ctx, stream, sh, first)
}

func (s *ShareService) openShareLocal(ctx context.Context, stream *connect.BidiStream[nexusv1.OpenShareRequest, nexusv1.OpenShareResponse], sh *share.Share, first *nexusv1.OpenShareRequest) error {
	// Consume the use at the origin (here) before dialing.
	if _, err := s.store.Use(sh.ID); err != nil {
		return mapShareError(err)
	}
	conn, err := s.dialShareTarget(ctx, sh)
	if err != nil {
		return err
	}
	defer conn.Close()
	pump := newSharePump(sh)
	return pump.run(ctx, stream, conn, first.GetData())
}

func (s *ShareService) openShareRemote(ctx context.Context, stream *connect.BidiStream[nexusv1.OpenShareRequest, nexusv1.OpenShareResponse], res *resolvedShare, sh *share.Share, first *nexusv1.OpenShareRequest) error {
	if s.Remote == nil {
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("share: no remote dialer for share on %s", res.device))
	}
	// The origin enforces and consumes (its OpenShare does Use);
	// this daemon only proxies bytes between the two streams.
	remote, err := s.Remote.OpenShare(ctx, res.peer, first.GetToken())
	if err != nil {
		return mapShareError(err)
	}
	defer remote.Close()
	return proxyShareStreams(ctx, stream, remote, first.GetData())
}

// dialShareTarget dials a share's target service through the routing
// engine (local or remote — DialService resolves network-wide).
func (s *ShareService) dialShareTarget(ctx context.Context, sh *share.Share) (io.ReadWriteCloser, error) {
	if s.engine == nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("share: no routing engine"))
	}
	res, err := s.engine.Resolve(sh.Target)
	if err != nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("share: service %q does not resolve: %w", sh.Target, err))
	}
	proto := "tcp"
	if sh.Kind == share.KindHTTP {
		proto = "http"
	}
	conn, err := s.engine.DialService(ctx, sh.Target, res.Service.Port, proto)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("share: dial %q: %w", sh.Target, err))
	}
	return conn, nil
}

func protoToShare(p *nexusv1.Share) *share.Share {
	if p == nil {
		return nil
	}
	sh := &share.Share{
		ID: p.GetId(), Kind: p.GetKind(), Target: p.GetTarget(), Device: p.GetDevice(),
		TTLSeconds: p.GetTtlSeconds(), MaxUses: p.GetMaxUses(), Uses: p.GetUses(),
		ReadOnly: p.GetReadOnly(), CreatedAt: time.Unix(p.GetCreatedAtUnix(), 0),
	}
	if p.GetExpiresAtUnix() != 0 {
		sh.ExpiresAt = time.Unix(p.GetExpiresAtUnix(), 0)
	}
	return sh
}

func mapShareError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case errors.Is(err, share.ErrNotFound) || strings.Contains(msg, "unknown or unusable"):
		return connect.NewError(connect.CodeNotFound, err)
	case strings.Contains(msg, "already revoked"):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	default:
		// A connect error from a remote peer already carries its
		// code; do not re-wrap it as Internal.
		var ce *connect.Error
		if errors.As(err, &ce) {
			return err
		}
		return connect.NewError(connect.CodeInternal, err)
	}
}

var _ nexusv1connect.ShareServiceHandler = (*ShareService)(nil)
