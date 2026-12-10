package control

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
)

// TestSharePumpStopsDownstreamOnClientClose (I5 fix waveC, M1):
// the downstream pump must be stopped before OpenShare returns.
// The target streams 32 KiB frames continuously, so when the
// client closes the request half the downstream pump is (nearly)
// always inside stream.Send at that moment. Before the fix run()
// returned on the upstream EOF while the downstream pump was
// still sending, and its Send raced the stream Close the
// handler's return triggers — caught by -race as a DATA RACE on
// connect's bufio.Writer. After the fix run() joins the
// downstream pump first, so no Send can be in flight when the
// handler returns. Run with -race; without it the test passes on
// both versions (the race is only visible to the detector).
func TestSharePumpStopsDownstreamOnClientClose(t *testing.T) {
	svc, _, ln := testShareService(t)
	// Fake service: streams 32 KiB frames forever.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				frame := make([]byte, 32*1024)
				for i := range frame {
					frame[i] = 'x'
				}
				for {
					if _, err := conn.Write(frame); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	for i := 0; i < 10; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
			Kind: "tcp", Target: "vnc", TtlSeconds: 3600, MaxUses: 0, ReadWrite: true,
		}))
		if err != nil {
			cancel()
			t.Fatalf("iter %d CreateShare: %v", i, err)
		}
		client := testShareClient(t, svc)
		stream := client.OpenShare(ctx)
		if err := stream.Send(&nexusv1.OpenShareRequest{Token: created.Msg.Token}); err != nil {
			cancel()
			t.Fatalf("iter %d send token: %v", i, err)
		}
		// One downstream frame proves the pump is running, then
		// drop the request half: the upstream pump sees EOF and
		// run() must stop the downstream pump before OpenShare
		// returns.
		if _, err := stream.Receive(); err != nil {
			cancel()
			t.Fatalf("iter %d receive: %v", i, err)
		}
		if err := stream.CloseRequest(); err != nil {
			cancel()
			t.Fatalf("iter %d CloseRequest: %v", i, err)
		}
		// Drain until the server closes the stream (i.e. the
		// handler has returned).
		for {
			if _, err := stream.Receive(); err != nil {
				break
			}
		}
		cancel()
	}
}

// streamingFakeShareStream is a ShareStream that delivers 32 KiB
// frames forever (until Close), for the proxy-pump race test.
type streamingFakeShareStream struct {
	frames chan []byte
	done   chan struct{}
	closed atomic.Bool
}

func newStreamingFakeShareStream() *streamingFakeShareStream {
	s := &streamingFakeShareStream{frames: make(chan []byte, 4), done: make(chan struct{})}
	go func() {
		frame := make([]byte, 32*1024)
		for i := range frame {
			frame[i] = 'y'
		}
		for {
			select {
			case <-s.done:
				return
			case s.frames <- frame:
			}
		}
	}()
	return s
}

func (s *streamingFakeShareStream) Send(*nexusv1.OpenShareRequest) error { return nil }

func (s *streamingFakeShareStream) Receive() (*nexusv1.OpenShareResponse, error) {
	select {
	case <-s.done:
		return nil, io.EOF
	case b := <-s.frames:
		return &nexusv1.OpenShareResponse{Data: b}, nil
	}
}

func (s *streamingFakeShareStream) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		close(s.done)
	}
	return nil
}

// TestProxyShareStreamsStopsDownstreamOnClientClose (I5 fix waveC,
// M1, proxy leg): the same Send-vs-Close race in proxyShareStreams
// — the origin streams continuously, the guest closes the request
// half, and the proxy must stop its downstream pump (the one
// calling local.Send) before its OpenShare handler returns.
func TestProxyShareStreamsStopsDownstreamOnClientClose(t *testing.T) {
	svc, _, _ := testShareService(t)
	peer := core.PeerID{0x01}
	svc.Roster = func() ([]core.Device, error) {
		return []core.Device{{PeerID: peer}}, nil
	}
	svc.Remote = &fakeRemoteShareDialer{
		resolve: func(peer core.PeerID, token string) (*nexusv1.ResolveShareResponse, error) {
			return &nexusv1.ResolveShareResponse{
				Share:        &nexusv1.Share{Id: "shr-remote", Kind: "tcp", Target: "vnc"},
				OriginDevice: "far-device",
			}, nil
		},
		openShare: func(ctx context.Context, peer core.PeerID, token string) (ShareStream, error) {
			return newStreamingFakeShareStream(), nil
		},
	}
	for i := 0; i < 10; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		client := testShareClient(t, svc)
		stream := client.OpenShare(ctx)
		if err := stream.Send(&nexusv1.OpenShareRequest{Token: "sh_00000000000000000000000000000000"}); err != nil {
			cancel()
			t.Fatalf("iter %d send token: %v", i, err)
		}
		if _, err := stream.Receive(); err != nil {
			cancel()
			t.Fatalf("iter %d receive: %v", i, err)
		}
		if err := stream.CloseRequest(); err != nil {
			cancel()
			t.Fatalf("iter %d CloseRequest: %v", i, err)
		}
		for {
			if _, err := stream.Receive(); err != nil {
				break
			}
		}
		cancel()
	}
}
