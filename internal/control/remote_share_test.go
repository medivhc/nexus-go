package control

import (
	"context"
	"net"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/relay"
)

// TestOpenShareOverDialRemoteConn (I5 C1 live catch, 2026-12-10):
// a guest's `nexus connect --share` opens OpenShare on the guest's
// own daemon, which fans out to the origin over DialRemoteConn.
// Live (NU->xc, VPS->xc) the stream died at once: the guest saw
// EOF before any VNC byte. Unary RPCs over the same DialRemoteConn
// work, so this test pins the bidi leg specifically: a client
// built over the in-memory bridge opens OpenShare, sends a token
// and a payload, and must get the echo back.
func TestOpenShareOverDialRemoteConn(t *testing.T) {
	svc, _, ln := testShareService(t)
	// Echo service: whatever the client sends comes back.
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go echoConn(conn)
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
	// Bridge the server's control plane to a DialRemoteConn client.
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	ctrlSrv := New()
	ctrlSrv.RegisterShare(svc)
	clientConn, relaySrv := newBridgePeer(t, store, self, self, func(s relay.Stream) {
		ctrlSrv.ServeStream(s)
	}, nil)
	go func() { _ = relaySrv.Serve(ctx) }()
	client, err := DialRemoteConn(clientConn)
	if err != nil {
		t.Fatalf("DialRemoteConn: %v", err)
	}
	// Sanity: a unary call over the same client works.
	if _, err := client.Share.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: created.Msg.Token})); err != nil {
		t.Fatalf("ResolveShare over remote conn: %v", err)
	}
	stream := client.Share.OpenShare(ctx)
	if err := stream.Send(&nexusv1.OpenShareRequest{Token: created.Msg.Token}); err != nil {
		t.Fatalf("OpenShare send token: %v", err)
	}
	if err := stream.Send(&nexusv1.OpenShareRequest{Data: []byte("hello-remote")}); err != nil {
		t.Fatalf("OpenShare send data: %v", err)
	}
	resp, err := stream.Receive()
	if err != nil {
		t.Fatalf("OpenShare receive: %v", err)
	}
	if string(resp.GetData()) != "hello-remote" {
		t.Fatalf("OpenShare echo = %q, want hello-remote", resp.GetData())
	}
	_ = stream.CloseRequest()
	_ = stream.CloseResponse()
}

func echoConn(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			if _, werr := c.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
