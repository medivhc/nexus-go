package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/routing"
)

func init() {
	Register("services", cmdServices)
	Register("publish", cmdPublish)
	Register("unpublish", cmdUnpublish)
}

const servicesUsage = `usage: nexus services [--all] [--group <name>]

List the services published on this device: name, protocol, port and
health. With --all, list every published service in the network
(P3): services on other devices are fetched over the QUIC control
plane, and devices that cannot be reached are named instead of
failing the call.

With --group <name>, list only the local services in one R159 port
group (groups are a local publish attribute; the list comes from the
daemon's /web/services endpoint, which carries the group the frozen
proto Service message cannot).
`

const publishUsage = `usage: nexus publish <name> <port> [--proto tcp|udp|http] [--group <name>]

Publish a service running on this device so other devices in the
network can reach it by name: <name>.<this-device>.internal.

  <name>    service name, short (code-server) or full
            (code-server.xc-pc-linux.internal)
  <port>    local port the service listens on
  --proto   tcp (default), udp or http
  --group   R159 port-group label (e.g. dev-stack): services
            published with the same group form one multi-port group,
            listed together with nexus services --group <name>.
            The group is stored by the daemon; a grouped publish
            goes through the daemon's /web/services endpoint because
            the frozen proto Service message has no group field.

Only services listening on this device may be published here (R37).
The daemon probes the port first (TCP + application layer: http gets
a real GET /) and refuses a port nothing answers on — start the
service, then publish it. Port 18081 is reserved for the daemon's
internal hand-off listener (B8) and can never be published.
`

const unpublishUsage = `usage: nexus unpublish <name>

Withdraw a service published on this device (the reverse of
nexus publish, R37): the name stops resolving and disappears from
nexus services.

  <name>    service name, short (code-server) or full
            (code-server.xc-pc-linux.internal)
`

func cmdServices(args []string) error {
	if hasHelp(args) {
		fmt.Print(servicesUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "all", "group"); err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus services [--all] [--group <name>]")
	}
	// --group lists one local R159 port group via /web/services
	// (the only list that carries groups; see servicesUsage).
	if group := flags["group"]; group != "" {
		svcs, err := fetchWebServices()
		if err != nil {
			return err
		}
		shown := 0
		for _, s := range svcs {
			if s.Group != group {
				continue
			}
			if shown == 0 {
				fmt.Printf("%-42s %-6s %-6s %-8s %s\n", "NAME", "PROTO", "PORT", "HEALTH", "GROUP")
			}
			fmt.Printf("%-42s %-6s %-6d %-8s %s\n", s.Name, s.Proto, s.Port, s.Health, s.Group)
			shown++
		}
		if shown == 0 {
			fmt.Printf("no published service in group %q\n", group)
		}
		return nil
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := c.Directory
	if _, all := flags["all"]; all {
		resp, err := client.ListAllServices(ctx, connect.NewRequest(&nexusv1.ListAllServicesRequest{}))
		if err != nil {
			return fmt.Errorf("list all services: %w", err)
		}
		svcs := resp.Msg.GetServices()
		if len(svcs) == 0 {
			fmt.Println("no services published anywhere in the network")
		} else {
			fmt.Printf("%-42s %-16s %-6s %-6s %s\n", "NAME", "DEVICE", "PROTO", "PORT", "HEALTH")
			for _, s := range svcs {
				fmt.Printf("%-42s %-16s %-6s %-6d %s\n", s.GetName(), s.GetDevice(), s.GetProto(), s.GetPort(), healthLabel(s.GetHealth()))
			}
		}
		for _, d := range resp.Msg.GetUnreachableDevices() {
			fmt.Printf("unreachable: %s (its services are not listed)\n", d)
		}
		return nil
	}
	resp, err := client.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if err != nil {
		return fmt.Errorf("list services: %w", err)
	}
	svcs := resp.Msg.GetServices()
	if len(svcs) == 0 {
		fmt.Println("no services published on this device (publish one with `nexus publish <name> <port>`)")
		return nil
	}
	fmt.Printf("%-42s %-6s %-6s %s\n", "NAME", "PROTO", "PORT", "HEALTH")
	for _, s := range svcs {
		fmt.Printf("%-42s %-6s %-6d %s\n", s.GetName(), s.GetProto(), s.GetPort(), healthLabel(s.GetHealth()))
	}
	return nil
}

// healthLabel renders a proto Health with a text label (never colour
// alone, per the proto contract).
func healthLabel(h nexusv1.Health) string {
	switch h {
	case nexusv1.Health_HEALTH_OK:
		return "ok"
	case nexusv1.Health_HEALTH_DEGRADED:
		return "degraded"
	case nexusv1.Health_HEALTH_DOWN:
		return "down"
	default:
		return "unknown"
	}
}

func cmdPublish(args []string) error {
	if hasHelp(args) {
		fmt.Print(publishUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "proto", "group"); err != nil {
		return err
	}
	if len(pos) != 2 {
		return fmt.Errorf("usage: nexus publish <name> <port> [--proto tcp|udp|http]")
	}
	name, portStr := pos[0], pos[1]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("bad port %q: want 1-65535", portStr)
	}
	proto := flags["proto"]
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" && proto != "http" {
		return fmt.Errorf("bad --proto %q: want tcp, udp or http", proto)
	}
	// The full .internal name needs this device's roster name. The
	// CLI reads the local store directly for that (same as `nexus
	// devices`); the publish itself still goes through the daemon's
	// Connect API.
	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	selfName := ""
	if self, _ := store.Self(); true {
		if roster, rerr := store.Roster(); rerr == nil {
			for _, d := range roster {
				if d.PeerID == self {
					selfName = string(d.Name)
				}
			}
		}
	}
	if selfName == "" {
		return fmt.Errorf("this device has no name in the roster yet; run `nexus init <name>` or `nexus join <code>` first")
	}
	fullName := name
	if parsed, ok := routing.ParseInternalName(name); ok {
		if parsed.Service == "" {
			return fmt.Errorf("bad name %q: it names a device, not a service", name)
		}
		fullName = parsed.Full
	} else if strings.Contains(name, ".") {
		return fmt.Errorf("bad name %q: want a service name like code-server, or a full <service>.<device>.internal name", name)
	} else {
		fullName = strings.ToLower(name) + "." + strings.ToLower(selfName) + ".internal"
	}
	// A grouped publish goes through the daemon's /web/services
	// endpoint: the frozen proto Service message has no group
	// field, so the RPC path would silently drop it.
	if group := flags["group"]; group != "" {
		if err := publishWebService(fullName, selfName, proto, port, group); err != nil {
			return err
		}
		fmt.Printf("published %s (%s :%d) in group %q\n", fullName, proto, port, strings.ToLower(group))
		return nil
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := c.Directory
	_, err = client.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: fullName, Device: selfName, Proto: proto, Port: int32(port)},
	}))
	if err != nil {
		return fmt.Errorf("publish service: %w", err)
	}
	fmt.Printf("published %s (%s :%d)\n", fullName, proto, port)
	return nil
}

// webService mirrors webnode.ServiceInfo (the /web/services shape):
// the local service list with the R159 group the proto cannot carry.
type webService struct {
	Name   string `json:"name"`
	Device string `json:"device"`
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	Health string `json:"health"`
	Group  string `json:"group"`
}

// webClient returns an HTTP client for the daemon's loopback
// /web/* endpoints, authenticated with the R158 loopback token.
func webClient() (*http.Client, string, string, error) {
	addr, err := control.ReadControlAddr()
	if err != nil {
		return nil, "", "", err
	}
	token, err := control.ReadLocalLoopbackToken()
	if err != nil {
		return nil, "", "", fmt.Errorf("daemon is running but the loopback token is missing or malformed: %v", err)
	}
	return &http.Client{Timeout: 15 * time.Second}, "http://" + addr, token, nil
}

func fetchWebServices() ([]webService, error) {
	client, base, token, err := webClient()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, base+"/web/services", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Nexus-Loopback-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list web services: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list web services: daemon answered %d (is this daemon new enough to serve /web/services?)", resp.StatusCode)
	}
	var out struct {
		Services []webService `json:"services"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("list web services: %w", err)
	}
	return out.Services, nil
}

func publishWebService(fullName, device, proto string, port int, group string) error {
	client, base, token, err := webClient()
	if err != nil {
		return err
	}
	body, err := json.Marshal(webService{Name: fullName, Device: device, Proto: proto, Port: port, Group: group})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, base+"/web/services/publish", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Nexus-Loopback-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("publish service: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		if errBody.Error != "" {
			return fmt.Errorf("publish service: %s", errBody.Error)
		}
		return fmt.Errorf("publish service: daemon answered %d", resp.StatusCode)
	}
	return nil
}

// cmdUnpublish withdraws a published service through the daemon's
// DirectoryService (R37), symmetric with cmdPublish: a short name
// is expanded to <name>.<this-device>.internal the same way.
func cmdUnpublish(args []string) error {
	if hasHelp(args) {
		fmt.Print(unpublishUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: nexus unpublish <name>")
	}
	name := pos[0]
	fullName := name
	if parsed, ok := routing.ParseInternalName(name); ok {
		if parsed.Service == "" {
			return fmt.Errorf("bad name %q: it names a device, not a service", name)
		}
		fullName = parsed.Full
	} else if strings.Contains(name, ".") {
		return fmt.Errorf("bad name %q: want a service name like code-server, or a full <service>.<device>.internal name", name)
	} else {
		selfName, err := localDeviceName()
		if err != nil {
			return err
		}
		fullName = strings.ToLower(name) + "." + strings.ToLower(selfName) + ".internal"
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.Directory.RevokeService(ctx, connect.NewRequest(&nexusv1.RevokeServiceRequest{Name: fullName}))
	if err != nil {
		return fmt.Errorf("unpublish service: %w", err)
	}
	fmt.Printf("unpublished %s\n", fullName)
	return nil
}

// localDeviceName returns this device's roster name from the local
// store (shared by publish and unpublish for short-name expansion).
func localDeviceName() (string, error) {
	store, err := identity.DefaultStore()
	if err != nil {
		return "", err
	}
	self, _ := store.Self()
	if roster, rerr := store.Roster(); rerr == nil {
		for _, d := range roster {
			if d.PeerID == self {
				return string(d.Name), nil
			}
		}
	}
	return "", fmt.Errorf("this device has no name in the roster yet; run `nexus init <name>` or `nexus join <code>` first")
}
