package mobile

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// DNS probing under the VPN (R155). The probe resolves a name
// through an explicit DNS server reached via the tunnel — not the
// system resolver — so a success proves the VPN carries DNS, and a
// failure proves it does not, instead of silently falling back to
// the cellular resolver and reporting a false "connected".
//
// The Kotlin side passes the server it configured on the
// VpnService interface (the daemon's internal DNS, or a public
// resolver via the exit). The Go side dials it over UDP with a
// 5s timeout and reports the first answer plus the round-trip.

// ProbeDNS resolves host through the configured DNS server
// (SetDNSServer). Returns e.g. "example.com=93.184.216.34 rtt=12ms"
// on success, or "" plus an error string. The result is also fed
// to RecordProbe, so the VPN state machine (R147) sees it.
func (n *Node) ProbeDNS(host string) (string, error) {
	// Read the server under the lock, then probe without it:
	// probeDNSVia feeds the result back through RecordProbe,
	// which takes the lock itself.
	n.mu.Lock()
	server := n.dnsServer
	n.mu.Unlock()
	return n.probeDNSVia(host, server)
}

// ProbeDNSWithServer resolves host through an explicit server
// ("1.1.1.1:53" or "10.0.0.53:53"), without changing the
// configured server. Used by the diagnostics screen.
func (n *Node) ProbeDNSWithServer(host, server string) (string, error) {
	return n.probeDNSVia(host, server)
}

func (n *Node) probeDNSVia(host, server string) (string, error) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	if server == "" {
		return "", fmt.Errorf("no DNS server configured for the VPN")
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	start := nowUnixMilli()
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "udp", server)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := r.LookupHost(ctx, host)
	rtt := nowUnixMilli() - start
	if err != nil {
		n.RecordProbe(false, rtt)
		return "", fmt.Errorf("DNS probe via %s failed: %s", server, err.Error())
	}
	if len(addrs) == 0 {
		n.RecordProbe(false, rtt)
		return "", fmt.Errorf("DNS probe via %s: no answer for %s", server, host)
	}
	n.RecordProbe(true, rtt)
	return fmt.Sprintf("%s=%s rtt=%dms", host, strings.Join(addrs, ","), rtt), nil
}
