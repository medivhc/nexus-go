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
	"golang.org/x/net/http2"
)

// Client is the shared Connect client for the local daemon (M3): one
// struct carrying all five I2/I3 services, built once and handed to the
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

	baseURL string
}

// BaseURL returns the base URL this client talks to (e.g.
// "http://127.0.0.1:4434").
func (c *Client) BaseURL() string { return c.baseURL }

// NewClient builds a Client for baseURL (e.g. "http://127.0.0.1:4434").
// A nil httpClient uses http.DefaultClient. All five service clients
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
		baseURL:   baseURL,
	}
}

// DialLocal builds a Client for the local daemon: it reads the control
// plane address the daemon wrote into daemon.json (control_addr) and
// dials the loopback listener there. It never guesses an address.
//
// The client speaks h2c (cleartext HTTP/2): TerminalService.Attach is
// a bidi stream and a plain HTTP/1.1 client gets 505 from the server
// for it. Unary calls work over h2c too, so one transport serves all
// five services (integration fix, 2026-12-09).
//
// Every request also carries the R158 loopback token (header
// X-Nexus-Loopback-Token) when the daemon wrote one: the token is
// read best-effort from <state-dir>/control-token, so a client
// against a pre-token daemon keeps working — the server, once M3
// enforces the token, answers unauthenticated and that error
// surfaces per call instead of breaking DialLocal. The token value
// is never logged.
//
// Errors are explicit, never a nil client or a nil-pointer panic:
//   - no daemon.json: the daemon is not running.
//   - daemon.json without control_addr: the daemon predates the
//     control plane (or the file is stale); restart it.
//   - unreadable or malformed daemon.json: the file says so.
func DialLocal() (*Client, error) {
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
	var rt http.RoundTripper = tr
	if dir, derr := identity.DefaultDir(); derr == nil {
		if token, terr := ReadLoopbackToken(dir); terr == nil {
			rt = &loopbackTokenTransport{base: tr, token: token}
		}
	}
	return NewClient("http://"+addr, &http.Client{Transport: rt}), nil
}

// ReadControlAddr returns the loopback control address from daemon.json
// (the control_addr the running daemon wrote). It is exported so
// commands that need the raw address (doctor probes, nexus ui) can
// share the same read instead of re-parsing the file.
func ReadControlAddr() (string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return "", fmt.Errorf("control: cannot locate state directory: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "daemon.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("control: daemon is not running (no daemon.json in %s; start it with `nexus daemon`)", dir)
		}
		return "", fmt.Errorf("control: cannot read daemon.json: %w", err)
	}
	var st struct {
		ControlAddr string `json:"control_addr"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", fmt.Errorf("control: daemon.json is malformed: %w", err)
	}
	if st.ControlAddr == "" {
		return "", fmt.Errorf("control: daemon.json has no control_addr (the daemon predates the control plane; restart it with `nexus daemon`)")
	}
	return st.ControlAddr, nil
}
