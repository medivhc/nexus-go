package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/medivhc/nexus-go/internal/identity"
)

// Control-plane client helper (M3's server is the other end; the CLI
// only ever talks to the daemon over the loopback Connect API, never
// to module internals directly).
//
// The daemon writes ~/.nexus/daemon.json while it runs; the
// control_addr field in it is filled by the M3 control server (I2
// Phase 2). Until the daemon reports a control address, these
// commands fail with a plain-language error instead of dialing
// something that is not there.

// readControlAddr returns the daemon's loopback control address
// (host:port, e.g. 127.0.0.1:4434) from ~/.nexus/daemon.json.
func readControlAddr() (string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(dir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("no daemon status file (%s): start the daemon first with `nexus daemon`", filepath.Join(dir, "daemon.json"))
		}
		return "", fmt.Errorf("read daemon status: %w", err)
	}
	var st struct {
		ControlAddr string `json:"control_addr"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return "", fmt.Errorf("daemon status file is corrupt: %w", err)
	}
	if st.ControlAddr == "" {
		return "", fmt.Errorf("daemon is running but reports no control address (control_addr is empty in daemon.json); the control plane is not up yet — make sure the daemon is the current build and running")
	}
	return st.ControlAddr, nil
}

// controlBaseURL returns the base URL for Connect clients talking to
// the local daemon.
func controlBaseURL() (string, error) {
	addr, err := readControlAddr()
	if err != nil {
		return "", err
	}
	return "http://" + addr, nil
}

// controlHTTPClient is the HTTP client for loopback Connect calls.
// Proxy env is disabled on purpose: the daemon is on the loopback,
// and a sandbox-wide http_proxy would send the request to the egress
// proxy instead (the same false-pass trap SPK-3 caught in curl).
func controlHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil}}
}
