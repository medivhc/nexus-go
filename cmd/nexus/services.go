package main

import (
	"context"
	"fmt"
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
   or: nexus services discover

List the services published on this device: name, protocol, port and
health. With --all, list every published service in the network
(P3): services on other devices are fetched over the QUIC control
plane, and devices that cannot be reached are named instead of
failing the call.

With --group <name>, list only the local services in one R159 port
group (groups are a local publish attribute, carried by the proto
Service message since I5-C2b).

discover probes this machine for a local VNC/RDP server (R77): if
one is listening it is listed with its banner, ready to publish
with nexus publish; if none is, it says so honestly — Nexus never
installs or configures a desktop server for you.
`

// cmdServicesDiscover probes this machine for a VNC/RDP server
// (I5 C1, R77) and prints what it found, with the publish command
// for each unpublished server.
func cmdServicesDiscover(args []string) error {
	if hasHelp(args) {
		fmt.Print(servicesUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus services discover")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.Share.DiscoverDesktop(ctx, connect.NewRequest(&nexusv1.DiscoverDesktopRequest{}))
	if err != nil {
		return fmt.Errorf("discover desktop: %w", err)
	}
	servers := resp.Msg.GetServers()
	if len(servers) == 0 {
		fmt.Println("no VNC or RDP server listening on this device (nothing to publish)")
		fmt.Println("start a VNC/RDP server first, then run `nexus services discover` again")
		return nil
	}
	fmt.Printf("%-6s %-6s %-16s %-10s %s\n", "KIND", "PORT", "BANNER", "PUBLISHED", "SERVICE")
	for _, s := range servers {
		published := "no"
		if s.GetPublished() {
			published = "yes"
		}
		fmt.Printf("%-6s %-6d %-16s %-10s %s\n", s.GetKind(), s.GetPort(), s.GetBanner(), published, s.GetServiceName())
	}
	for _, s := range servers {
		if !s.GetPublished() {
			fmt.Printf("publish it: nexus publish %s %d\n", s.GetKind(), s.GetPort())
			fmt.Printf("then share it: nexus share create --kind tcp --target %s\n", s.GetKind())
		}
	}
	return nil
}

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
            The group travels in the proto Service message (I5-C2b).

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
	// `nexus services discover` probes this machine for a local
	// VNC/RDP server and reports it (I5 C1, R77): publish what it
	// finds, or say honestly that there is nothing to publish.
	if len(args) > 0 && args[0] == "discover" {
		return cmdServicesDiscover(args[1:])
	}
	// --all is a bare boolean flag; parseMixedArgs expects every
	// flag to carry a value, so strip it before parsing (the
	// --refresh pattern from devices.go). Without this, the
	// documented `nexus services --all` fails with "flag --all
	// needs a value" (pre-existing: the parser is untouched since
	// I2, only the --all branch ever read the flag).
	all := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--all" {
			all = true
			continue
		}
		rest = append(rest, a)
	}
	pos, flags, err := parseMixedArgs(rest)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "all", "group"); err != nil {
		return err
	}
	if _, v := flags["all"]; v {
		all = true // --all=<anything> also counts
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus services [--all] [--group <name>]")
	}
	// --group lists one local R159 port group: the proto Service
	// message carries the group since I5-C2b, so the filter runs
	// over the RPC list (ListServices), not /web/services.
	if group := flags["group"]; group != "" {
		c, err := control.DialLocal()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := c.Directory.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
		if err != nil {
			return fmt.Errorf("list services: %w", err)
		}
		shown := 0
		for _, s := range resp.Msg.GetServices() {
			if s.GetGroup() != group {
				continue
			}
			if shown == 0 {
				fmt.Printf("%-42s %-6s %-6s %-8s %s\n", "NAME", "PROTO", "PORT", "HEALTH", "GROUP")
			}
			fmt.Printf("%-42s %-6s %-6d %-8s %s\n", s.GetName(), s.GetProto(), s.GetPort(), healthLabel(s.GetHealth()), s.GetGroup())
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
	if all {
		resp, err := client.ListAllServices(ctx, connect.NewRequest(&nexusv1.ListAllServicesRequest{}))
		if err != nil {
			return fmt.Errorf("list all services: %w", err)
		}
		svcs := resp.Msg.GetServices()
		if len(svcs) == 0 {
			fmt.Println("no services published anywhere in the network")
		} else {
			fmt.Printf("%-42s %-16s %-6s %-6s %-8s %s\n", "NAME", "DEVICE", "PROTO", "PORT", "HEALTH", "GROUP")
			for _, s := range svcs {
				fmt.Printf("%-42s %-16s %-6s %-6d %-8s %s\n", s.GetName(), s.GetDevice(), s.GetProto(), s.GetPort(), healthLabel(s.GetHealth()), s.GetGroup())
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
	fmt.Printf("%-42s %-6s %-6s %-8s %s\n", "NAME", "PROTO", "PORT", "HEALTH", "GROUP")
	for _, s := range svcs {
		fmt.Printf("%-42s %-6s %-6d %-8s %s\n", s.GetName(), s.GetProto(), s.GetPort(), healthLabel(s.GetHealth()), s.GetGroup())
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
	// The group travels in the proto Service message (I5-C2b), so a
	// grouped publish is the same RPC call: lower-cased first, as
	// ValidateGroup requires a lower-case label.
	group := strings.ToLower(flags["group"])
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := c.Directory
	_, err = client.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: fullName, Device: selfName, Proto: proto, Port: int32(port), Group: group},
	}))
	if err != nil {
		return fmt.Errorf("publish service: %w", err)
	}
	if group != "" {
		fmt.Printf("published %s (%s :%d) in group %q\n", fullName, proto, port, group)
		return nil
	}
	fmt.Printf("published %s (%s :%d)\n", fullName, proto, port)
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
