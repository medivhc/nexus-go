package main

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("route", cmdRoute) }

const routeUsage = `usage: nexus route explain <dst>
       nexus route set ... (not implemented in I2)

Explain where a destination goes and why (R41).

  nexus route explain code-server.xc-pc-linux.internal
  nexus route explain example.com

The answer is one of direct, relay or blocked, with the reason. The
explanation is computed from the roster and the candidate paths; a
remote roster device is dialled once to measure the RTT (3s budget,
same as the doctor peer-dial), while local, blocked, public and
IP-literal destinations are never dialled. Setting rules (nexus route set) is the I4 rule engine
and is not implemented in I2 — asking for it fails with that message
instead of pretending to work.
`

func cmdRoute(args []string) error {
	if hasHelp(args) {
		fmt.Print(routeUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) == 0 {
		return fmt.Errorf("usage: nexus route explain <dst>")
	}
	switch pos[0] {
	case "explain":
		if len(pos) != 2 {
			return fmt.Errorf("usage: nexus route explain <dst>")
		}
		return cmdRouteExplain(pos[1])
	case "set":
		// Honest non-implementation: the rule engine (R150) is I4.
		// Do not offer a flag surface that suggests otherwise.
		return fmt.Errorf("nexus route set is not implemented in I2: the rule engine (R150) lands in I4")
	default:
		return fmt.Errorf("unknown route subcommand %q (want explain)", pos[0])
	}
}

func cmdRouteExplain(dst string) error {
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := c.Routing
	resp, err := client.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: dst}))
	if err != nil {
		return fmt.Errorf("explain route: %w", err)
	}
	msg := resp.Msg
	fmt.Printf("destination: %s\n", msg.GetDestination())
	fmt.Printf("via:         %s\n", msg.GetVia())
	fmt.Printf("reason:      %s\n", msg.GetReason())
	if msg.GetRttMs() > 0 {
		fmt.Printf("rtt:         %d ms\n", msg.GetRttMs())
	}
	return nil
}
