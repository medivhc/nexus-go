package control

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"connectrpc.com/connect"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
	"golang.org/x/net/http2"
)

// Client is the shared Connect client for the local daemon (M3): one
// struct carrying all nine services, built once and handed to the
// CLI commands. M4/M5's CLI uses this helper — it reads daemon.json,
// it does not reach into any module's internals — so the loopback
// address lives in exactly one place.
//
// A Client talks to one daemon over one base URL. For the local daemon
// that URL comes from DialLocal; for a remote peer the caller builds
// one with NewClient over a QUIC-stream HTTP transport (I3 work —
// DialLocal is loopback-only in I2).
type Client struct {
	Node      nexusv1connect.NodeServiceClient
	Terminal  nexusv1connect.TerminalServiceClient
	Directory nexusv1connect.DirectoryServiceClient
	Routing   nexusv1connect.RoutingServiceClient
	Doctor    nexusv1connect.DoctorServiceClient
	Vault     nexusv1connect.VaultServiceClient
	Agent     nexusv1connect.AgentServiceClient
	Upgrade   nexusv1connect.UpgradeServiceClient
	Share     nexusv1connect.ShareServiceClient

	baseURL string
}

// BaseURL returns the base URL this client talks to (e.g.
// "http://127.0.0.1:4434").
func (c *Client) BaseURL() string { return c.baseURL }

// NewClient builds a Client for baseURL (e.g. "http://127.0.0.1:4434").
// A nil httpClient uses http.DefaultClient. All nine service clients
// share the one HTTP client, so one Client is one daemon connection.
func NewClient(baseURL string, httpClient connect.HTTPClient) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		Node:      nexusv1connect.NewNodeServiceClient(httpClient, baseURL),
		Terminal:  nexusv1connect.NewTerminalServiceClient(httpClient, baseURL),
		Directory: nexusv1connect.NewDirectoryServiceClient(httpClient, baseURL),
		Routing:   nexusv1connect.NewRoutingServiceClient(httpClient, baseURL),
		Doctor:    nexusv1connect.NewDoctorServiceClient(httpClient, baseURL),
		Vault:     nexusv1connect.NewVaultServiceClient(httpClient, baseURL),
		Agent:     nexusv1connect.NewAgentServiceClient(httpClient, baseURL),
		Upgrade:   nexusv1connect.NewUpgradeServiceClient(httpClient, baseURL),
		Share:     nexusv1connect.NewShareServiceClient(httpClient, baseURL),
		baseURL:   baseURL,
	}
}

// NewClientWithToken is NewClient with the R158 loopback token attached
// to every request as header X-Nexus-Loopback-Token. Use it when the
// caller already holds the token (M11's `nexus ui` reads the token
// file itself to inject it into the browser session); DialLocal reads
// the file for callers that don't. An empty token behaves exactly
// like NewClient (no header is sent). The token is never logged.
func NewClientWithToken(baseURL string, httpClient connect.HTTPClient, token string) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if token != "" {
		httpClient = tokenHTTPClient{base: httpClient, token: token}
	}
	return NewClient(baseURL, httpClient)
}

// tokenHTTPClient adds the R158 loopback token header to every
// request. It only ever runs on loopback clients (DialLocal /
// NewClientWithToken); the QUIC bridge builds its client over a raw
// stream transport and never sees a token.
type tokenHTTPClient struct {
	base  connect.HTTPClient
	token string
}

func (t tokenHTTPClient) Do(req *http.Request) (*http.Response, error) {
	// Clone the request: the client must not mutate the caller's.
	r := req.Clone(req.Context())
	r.Header.Set(LoopbackTokenHeader, t.token)
	return t.base.Do(r)
}

// DialLocal builds a Client for the local daemon: it reads the control
// plane address the daemon wrote into daemon.json (control_addr) and
// dials the loopback listener there. It never guesses an address.
//
// The client speaks h2c (cleartext HTTP/2): TerminalService.AttachStream
// is a server-streaming RPC and a plain HTTP/1.1 client gets 505 from the
// server for it. Unary calls work over h2c too, so one transport serves all
// five services (integration fix, 2026-12-09).
//
// R158: DialLocal reads the loopback token from ~/.nexus/control-token
// (when the file exists) and sends it on every request. A daemon that
// predates R158 writes no token file, and then no header is sent —
// the server only enforces the token when one was set. A token file
// that exists but is malformed is an explicit error, not a silent
// fallback: a half-written token must never look like "no token".
// Callers that already hold the token (M11's `nexus ui`) use
// DialLocalWithToken instead of re-reading the file.
//
// Errors are explicit, never a nil client or a nil-pointer panic:
//   - no daemon.json: the daemon is not running.
//   - daemon.json without control_addr: the daemon predates the
//     control plane (or the file is stale); restart it.
//   - unreadable or malformed daemon.json: the file says so.
func DialLocal() (*Client, error) {
	token, err := ReadLocalLoopbackToken()
	if err != nil {
		// No token file: pre-R158 daemon, or the daemon has not
		// written it yet. Dial without a token; the server decides.
		// Any other read failure (malformed file) is explicit.
		if !errors.Is(err, ErrNoLoopbackToken) {
			return nil, err
		}
		token = ""
	}
	return DialLocalWithToken(token)
}

// DialLocalWithToken is DialLocal with an explicit R158 token: the
// caller already holds it (M11's `nexus ui` reads the token file to
// inject it into the browser session). An empty token dials without
// the header.
func DialLocalWithToken(token string) (*Client, error) {
	addr, err := ReadControlAddr()
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	return NewClientWithToken("http://"+addr, &http.Client{Transport: tr}, token), nil
}

// DialRemoteConn builds a Client that talks to a peer daemon's
// control plane over one QUIC connection (I4, 遗留 13 / P3). Each
// HTTP connection the client opens becomes one 0x01 control stream
// on conn: the kind byte is written first (the relay dispatcher
// peeks the HTTP method byte after it), then the HTTP/2 exchange.
// The server side is control.Server.ServeStream (h2c over the
// stream, same mux as loopback). The transport is h2c — streaming RPCs
// (TerminalService.AttachStream, ShareService.OpenShare) need HTTP/2:
// a plain HTTP/1.1 client gets 505 for them (integration catch,
// 2026-12-09 on the loopback side; the remote side had the same
// gap until I5 C1, when a guest's `nexus connect --share` died
// at once with "write envelope: EOF" — unary RPCs over the same
// client worked, which is exactly the HTTP/1.1 bidi signature).
// The h2c preface starts with "PRI", whose first byte 'P' is an
// uppercase letter, so the relay dispatcher still takes the HTTP
// branch and pushes the byte back; unary and server-streaming
// calls keep working over h2c unchanged.
// No loopback token is sent: the QUIC face never checks R158 (the
// peer is authenticated by its TLS certificate, D4). Admission on
// the far side is roster membership + revocation, enforced by the
// relay dispatcher before ControlHTTP runs. The caller owns conn
// and must close it when the client is done; closing conn aborts
// in-flight calls. A relayed conn works too (the 0x01 stream rides
// the relay frame like any other stream) — that is the HTTP-over-
// QUIC-via-relay path (遗留 18, m6-multipath owns the relay side).
func DialRemoteConn(conn relay.Conn) (*Client, error) {
	if conn == nil {
		return nil, errors.New("control: DialRemoteConn needs a connection")
	}
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			st, err := conn.OpenStream(transport.StreamControl)
			if err != nil {
				return nil, fmt.Errorf("control: open remote control stream: %w", err)
			}
			if err := relay.WriteKind(st, byte(transport.StreamControl)); err != nil {
				st.Close()
				return nil, fmt.Errorf("control: write control kind: %w", err)
			}
			return newStreamConn(st, func() error { return nil }), nil
		},
	}
	return NewClient("http://nexus-remote", &http.Client{Transport: tr}), nil
}

// ReadControlAddr returns the loopback control address from daemon.json
// (the control_addr the running daemon wrote). It is exported so
// commands that need the raw address (doctor probes, nexus ui) can
// share the same read instead of re-parsing the file.
func ReadControlAddr() (string, error) {
	st, err := readDaemonStatusFile()
	if err != nil {
		return "", err
	}
	if st.ControlAddr == "" {
		return "", fmt.Errorf("control: daemon.json has no control_addr (the daemon predates the control plane; restart it with `nexus daemon`)")
	}
	return st.ControlAddr, nil
}

// ReadDaemonListenAddr returns the QUIC listen address from daemon.json
// (the listen_addr the running daemon wrote, e.g. ":14433"). It is the
// same file ReadControlAddr reads; commands that print the manager
// address (nexus invite) use it so a non-default --listen port is
// reported correctly instead of the :4433 default.
func ReadDaemonListenAddr() (string, error) {
	st, err := readDaemonStatusFile()
	if err != nil {
		return "", err
	}
	if st.ListenAddr == "" {
		return "", fmt.Errorf("control: daemon.json has no listen_addr (the daemon predates the status file; restart it with `nexus daemon`)")
	}
	return st.ListenAddr, nil
}

// ReadDaemonPid returns the pid from daemon.json (the pid the running
// daemon wrote). nexus ui uses it to tell a daemon it started itself
// from one somebody else started.
func ReadDaemonPid() (int, error) {
	st, err := readDaemonStatusFile()
	if err != nil {
		return 0, err
	}
	if st.PID == 0 {
		return 0, fmt.Errorf("control: daemon.json has no pid (the daemon predates the status file; restart it with `nexus daemon`)")
	}
	return st.PID, nil
}

// daemonStatusFile mirrors the daemon.json fields cmd/nexus/daemon.go
// writes (daemonStatus there). Only the fields control-plane readers
// need are listed here.
type daemonStatusFile struct {
	PID         int    `json:"pid"`
	ListenAddr  string `json:"listen_addr"`
	ControlAddr string `json:"control_addr"`
}

// readDaemonStatusFile parses daemon.json once for the ReadDaemon*
// accessors above, so the file format lives in one place.
func readDaemonStatusFile() (*daemonStatusFile, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return nil, fmt.Errorf("control: cannot locate state directory: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "daemon.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("control: daemon is not running (no daemon.json in %s; start it with `nexus daemon`)", dir)
		}
		return nil, fmt.Errorf("control: cannot read daemon.json: %w", err)
	}
	var st daemonStatusFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("control: daemon.json is malformed: %w", err)
	}
	return &st, nil
}
