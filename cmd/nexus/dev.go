package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/sim"
)

func init() { Register("dev", cmdDev) }

const devUsage = `usage: nexus dev [--seed N] [--nodes 2|3] [--count N] [--latency 10ms]

Local simulation network (G13/R26): run a minimal 2-3 node network
on virtual time — no sockets, no daemon, no network access. The
nodes exchange ping/pong over the virtual network; the printed
transcript is a pure function of --seed, so the same seed twice
prints byte-identical output (seed replay).

  --seed <n>     RNG seed (default 42)
  --nodes <n>    2 or 3 simulated nodes (default 2)
  --count <n>    ping/pong exchanges (default 5)
  --latency <d>  one-way virtual latency per link (default 10ms)

Full virtual-network simulation (the real QUIC/relay stack running
inside the sim) is wave D work; this command runs the minimum tier:
the sim harness plus the core send/deliver/reply flow.
`

func cmdDev(args []string) error {
	if hasHelp(args) {
		fmt.Print(devUsage)
		return nil
	}
	seed := int64(42)
	nodes := 2
	count := 5
	latency := 10 * time.Millisecond
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(name string) (string, error) {
			if strings.HasPrefix(a, name+"=") {
				return strings.TrimPrefix(a, name+"="), nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", name)
			}
			i++
			return args[i], nil
		}
		var err error
		switch {
		case a == "--seed" || strings.HasPrefix(a, "--seed="):
			var s string
			if s, err = val("--seed"); err == nil {
				seed, err = strconv.ParseInt(s, 10, 64)
			}
		case a == "--nodes" || strings.HasPrefix(a, "--nodes="):
			var s string
			if s, err = val("--nodes"); err == nil {
				nodes, err = strconv.Atoi(s)
			}
		case a == "--count" || strings.HasPrefix(a, "--count="):
			var s string
			if s, err = val("--count"); err == nil {
				count, err = strconv.Atoi(s)
			}
		case a == "--latency" || strings.HasPrefix(a, "--latency="):
			var s string
			if s, err = val("--latency"); err == nil {
				latency, err = time.ParseDuration(s)
			}
		default:
			return fmt.Errorf("unknown flag %q\n%s", a, devUsage)
		}
		if err != nil {
			return err
		}
	}
	if nodes != 2 && nodes != 3 {
		return fmt.Errorf("--nodes must be 2 or 3")
	}
	if count < 1 {
		return fmt.Errorf("--count must be >= 1")
	}
	ids := []string{"a", "b"}
	if nodes == 3 {
		ids = append(ids, "c")
	}
	net := sim.PingPong(seed, ids, count, latency)
	fmt.Printf("nexus dev: %d-node simulation, seed=%d\n", nodes, seed)
	fmt.Print(string(net.Bytes()))
	return nil
}
