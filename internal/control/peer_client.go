package control

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/medivhc/nexus-go/internal/vault"
)

// DialPeer dials a roster peer's control plane over a QUIC 0x01
// control stream and returns a Client speaking Connect over it — the
// same Client (and the same VaultService/NodeService/...) the local
// CLI uses, only carried by a stream instead of loopback TCP. It is
// how the vault syncer (and any future peer-to-peer control call)
// reaches another device: the peer is already authenticated by the
// QUIC handshake (D4: certificate == PeerID) and admitted by the
// relay dispatcher's membership check before any RPC is served, so no
// loopback token is involved on this face.
//
// The returned close func closes the underlying stream (and then the
// connection); call it when done. A Client built this way speaks
// HTTP/1.1 only — Connect unary RPCs work over it, and the server
// side (control.Server.ServeStream) keeps the stream alive across
// sequential calls, exactly as TestQUICBridgeListDevices proves.
//
// Limitation (inherited from I2, not introduced here): HTTP over a
// relayed stream is not possible — relayed payloads are framed, so
// raw HTTP cannot ride them. DialPeer dials direct only; a peer
// reachable only via relay cannot be synced until the m6 track lands
// HTTP-over-QUIC via relay (I4 legacy 18). In the mesh the direct
// path is the normal case (both ends hold TUN addresses).
func DialPeer(ctx context.Context, tr relay.Transport, peer core.PeerID, addrs []netip.AddrPort) (*Client, func(), error) {
	conn, err := tr.Dial(ctx, peer, addrs)
	if err != nil {
		// M-1 observability: count the failure by reason (see
		// relay/dial_errors.go); the error itself is unchanged.
		relay.RecordDialFailure(err)
		return nil, nil, fmt.Errorf("control: dial peer %x: %w", peer, err)
	}
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("control: open control stream to %x: %w", peer, err)
	}
	if _, err := stream.Write([]byte{byte(transport.StreamControl)}); err != nil {
		stream.Close()
		conn.Close()
		return nil, nil, fmt.Errorf("control: write stream kind to %x: %w", peer, err)
	}
	client := NewClient("http://quic-stream", &http.Client{Transport: &streamRoundTripper{conn: stream}})
	closeFn := func() {
		stream.Close()
		conn.Close()
	}
	return client, closeFn, nil
}

// The single streamRoundTripper definition (in remote_doctor.go)
// serves both call sites.

// RemoteVault adapts this Client's VaultService to vault.RemoteVault,
// the interface the vault syncer dials through. The syncer never sees
// the Client (or the other services on it): it only ever calls the
// three Vault RPCs.
func (c *Client) RemoteVault() vault.RemoteVault {
	return clientVault{c: c}
}

type clientVault struct {
	c *Client
}

func (v clientVault) ListSecrets(ctx context.Context) ([]string, error) {
	resp, err := v.c.Vault.ListSecrets(ctx, connect.NewRequest(&nexusv1.ListSecretsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetNames(), nil
}

func (v clientVault) GetSecret(ctx context.Context, name string) ([]byte, vault.Version, error) {
	resp, err := v.c.Vault.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: name}))
	if err != nil {
		return nil, vault.Version{}, err
	}
	ver, err := vault.VersionFromProto(resp.Msg.GetVersionCounter(), resp.Msg.GetVersionOrigin())
	if err != nil {
		return nil, vault.Version{}, err
	}
	return resp.Msg.GetSecret(), ver, nil
}

// PutSecret carries the version the value was stored under (I5-E1):
// the origin is always sent (32 bytes, even when the counter is 0),
// so the receiver can tell a sync push from a local write, which
// carries no version fields at all.
func (v clientVault) PutSecret(ctx context.Context, name string, secret []byte, ver vault.Version) error {
	_, err := v.c.Vault.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:           name,
		Secret:         secret,
		VersionCounter: ver.Counter,
		VersionOrigin:  ver.Origin[:],
	}))
	return err
}
