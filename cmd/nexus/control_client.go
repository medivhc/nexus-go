package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/identity"
	"golang.org/x/net/http2"
)

// readControlAddr reads the control plane address M3's daemon writes
// into ~/.nexus/daemon.json (NEXUS_HOME-aware). The two failure modes
// are spelled out, because the fix for each is different: no file
// means no daemon is running; a file without control_addr means the
// daemon is running but was built/started without the control plane.
func readControlAddr() (string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("no daemon.json in %s: the daemon does not appear to be running; start it with `nexus daemon` first", dir)
		}
		return "", fmt.Errorf("read daemon.json: %w", err)
	}
	var st struct {
		ControlAddr string `json:"control_addr"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", fmt.Errorf("daemon.json is malformed: %w", err)
	}
	if st.ControlAddr == "" {
		return "", fmt.Errorf("daemon.json has no control_addr: this daemon was started without the control plane; restart the daemon")
	}
	return st.ControlAddr, nil
}

// newTerminalClient dials the local daemon's TerminalService over the
// loopback Connect endpoint. The client speaks h2c (HTTP/2
// cleartext): Attach is a bidi stream and connect-go needs HTTP/2
// for it — a plain HTTP/1.1 client gets a 505 from the server. The
// loopback server must serve h2c for the same reason (M3's side);
// unary calls work over HTTP/1.1 either way.
func newTerminalClient() (nexusv1connect.TerminalServiceClient, error) {
	addr, err := readControlAddr()
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	return nexusv1connect.NewTerminalServiceClient(&http.Client{Transport: tr}, "http://"+addr), nil
}
