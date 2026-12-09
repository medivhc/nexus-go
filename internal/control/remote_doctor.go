// Remote diagnosis (P4, I4): dial a roster peer's DoctorService over
// the QUIC control plane and stream its checks back. This file is
// M12-owned: the DoctorService handler calls it, the daemon wires it
// with the transport + relay pool + roster store it already has.
//
// Path: direct dial first (transport.Dial over the peer's roster
// addresses), relay fallback via the pool's candidates — the same
// shape as the terminal dialer (cmd/nexus/terminal_wire.go). The
// control stream is kind 0x01 with the kind byte written first, then
// a plain HTTP/1.1 exchange served by the peer's control.Server mux
// (the same mux its loopback listener serves, without the R158 token
// — network peers authenticate by certificate PeerID, D4, and a
// non-member never reaches ControlHTTP, B1).
//
// No new auth surface: only roster members can be dialled (the
// lookup is roster-only), and the peer's DoctorService runs its own
// local checks — it reports health, it never gates an action.
package control

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// RosterStore is the read side of the roster a remote dial needs:
// name/peer lookup for resolving the dial target.
type RosterStore interface {
	Roster() ([]core.Device, error)
}

// RemoteDoctor dials a peer's DoctorService. The DoctorService
// handler depends on this interface, not on the concrete dialer, so
// tests can substitute a fake client.
type RemoteDoctor interface {
	// DialDoctor resolves peer (roster name or peer-id hex) and
	// returns a DoctorService client for the peer plus a close
	// function for the underlying stream/connection. The caller
	// must call the close function when done.
	DialDoctor(ctx context.Context, peer string) (nexusv1connect.DoctorServiceClient, func(), error)
}

// DefaultRemoteDialTimeout bounds one dial attempt (direct or one
// relay candidate). The handler bounds the whole remote run at 60s.
const DefaultRemoteDialTimeout = 10 * time.Second

// RemoteDoctorDialer implements RemoteDoctor over a relay.Transport,
// a relay pool and the roster store. Any of Transport/Store may be
// nil only in tests that never dial; Pool may be nil (no relay
// fallback, direct only).
type RemoteDoctorDialer struct {
	Transport relay.Transport
	Pool      *relay.PoolImpl
	Store     RosterStore
	// DialTimeout bounds one dial attempt; zero means
	// DefaultRemoteDialTimeout.
	DialTimeout time.Duration
}

// NewRemoteDoctorDialer builds a RemoteDoctorDialer. The daemon
// passes its adapted transport, relay pool and identity store.
func NewRemoteDoctorDialer(tr relay.Transport, pool *relay.PoolImpl, store RosterStore) *RemoteDoctorDialer {
	return &RemoteDoctorDialer{Transport: tr, Pool: pool, Store: store}
}

func (d *RemoteDoctorDialer) dialTimeout() time.Duration {
	if d.DialTimeout > 0 {
		return d.DialTimeout
	}
	return DefaultRemoteDialTimeout
}

// lookup resolves a peer argument to a roster device: exact name
// first, then exact peer-id hex, then a unique hex prefix (the
// 8-char prefix `nexus devices` prints). Anything else is an
// explicit "unknown device" error — never a dial to an unlisted
// address.
func (d *RemoteDoctorDialer) lookup(peer string) (core.Device, error) {
	if d.Store == nil {
		return core.Device{}, fmt.Errorf("control: remote diagnosis needs the roster store (not wired)")
	}
	roster, err := d.Store.Roster()
	if err != nil {
		return core.Device{}, fmt.Errorf("control: read roster for remote diagnosis: %w", err)
	}
	for _, dev := range roster {
		if string(dev.Name) == peer {
			return dev, nil
		}
	}
	hexID := strings.ToLower(peer)
	for _, dev := range roster {
		if hex.EncodeToString(dev.PeerID[:]) == hexID {
			return dev, nil
		}
	}
	var prefixed []core.Device
	for _, dev := range roster {
		if strings.HasPrefix(hex.EncodeToString(dev.PeerID[:]), hexID) {
			prefixed = append(prefixed, dev)
		}
	}
	if len(prefixed) == 1 {
		return prefixed[0], nil
	}
	if len(prefixed) > 1 {
		return core.Device{}, fmt.Errorf("control: peer id prefix %q matches %d devices; use the full peer id or a device name", peer, len(prefixed))
	}
	return core.Device{}, fmt.Errorf("control: unknown device %q (use a roster device name or peer id)", peer)
}

// DialDoctor implements RemoteDoctor.
func (d *RemoteDoctorDialer) DialDoctor(ctx context.Context, peer string) (nexusv1connect.DoctorServiceClient, func(), error) {
	dev, err := d.lookup(peer)
	if err != nil {
		return nil, nil, err
	}
	if len(dev.Addrs) == 0 && d.Transport == nil {
		return nil, nil, fmt.Errorf("control: device %q has no addresses to dial", peer)
	}
	if d.Transport == nil {
		return nil, nil, fmt.Errorf("control: remote diagnosis needs a transport (not wired)")
	}
	// Direct first.
	dctx, cancel := context.WithTimeout(ctx, d.dialTimeout())
	defer cancel()
	conn, err := d.Transport.Dial(dctx, dev.PeerID, dev.Addrs)
	if err == nil {
		return d.clientFor(conn)
	}
	directErr := err
	// Relay fallback, one candidate at a time.
	if d.Pool != nil {
		for _, cand := range d.Pool.Candidates(dev.PeerID) {
			rctx, rcancel := context.WithTimeout(ctx, d.dialTimeout())
			rconn, rerr := d.Pool.DialViaContext(rctx, cand.Peer, dev.PeerID)
			rcancel()
			if rerr == nil {
				return d.clientFor(rconn)
			}
		}
	}
	return nil, nil, fmt.Errorf("control: dial %q (%s) failed: direct: %v; relay fallback failed too", peer, peerLabel(dev), directErr)
}

// clientFor opens the 0x01 control stream on conn and builds a
// DoctorService client over it. The stream carries a raw HTTP/1.1
// exchange: the kind byte is written first, then the request — the
// peer's relay dispatcher peeks the method byte and hands the
// stream to ControlHTTP with the byte pushed back.
func (d *RemoteDoctorDialer) clientFor(conn relay.Conn) (nexusv1connect.DoctorServiceClient, func(), error) {
	closeAll := func() { _ = conn.Close() }
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("control: open control stream: %w", err)
	}
	closeAll = func() {
		_ = stream.Close()
		_ = conn.Close()
	}
	if _, err := stream.Write([]byte{byte(transport.StreamControl)}); err != nil {
		closeAll()
		return nil, nil, fmt.Errorf("control: write control stream kind: %w", err)
	}
	client := NewClient("http://quic-stream", &http.Client{Transport: &streamRoundTripper{conn: stream}})
	return client.Doctor, closeAll, nil
}

// peerLabel renders a device for error messages.
func peerLabel(d core.Device) string {
	if d.Name != "" {
		return string(d.Name)
	}
	return fmt.Sprintf("%x…", d.PeerID[:4])
}

// streamRoundTripper is an http.RoundTripper that speaks HTTP/1.1 over
// a single pre-connected stream (a QUIC control stream). One reader
// is kept for the connection's lifetime: a fresh bufio.Reader per
// call would drop buffered bytes. Calls are serialised — a
// connection carries one request at a time.
//
// (Production copy of the test helper pipeRoundTripper in
// helpers_test.go, which is now an alias for this type.)
type streamRoundTripper struct {
	conn io.ReadWriteCloser
	mu   sync.Mutex
	br   *bufio.Reader
}

func (rt *streamRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.br == nil {
		rt.br = bufio.NewReader(rt.conn)
	}
	if err := req.Write(rt.conn); err != nil {
		return nil, err
	}
	return http.ReadResponse(rt.br, req)
}

// Ensure the dialer satisfies the handler's interface.
var _ RemoteDoctor = (*RemoteDoctorDialer)(nil)
