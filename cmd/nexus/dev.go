package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/sim"
)

func init() { Register("dev", cmdDev) }

const devUsage = `usage: nexus dev [--seed N] [--nodes N] [--count N] [--latency 10ms] [--real] [--scenario NAME] [--loss F] [--transcript FILE]

Local simulation network (G13/R26): run a virtual network on
virtual time — no sockets, no daemon, no network access. The
printed transcript is a pure function of --seed, so the same seed
twice prints byte-identical output (seed replay).

Two tiers share this command:

  Minimum tier (default): the sim harness plus the core
  send/deliver/reply flow. Nodes exchange ping/pong; the transcript
  is a per-packet log and is a pure function of the seed, because
  the whole run is single-threaded. 2-3 nodes, scenario ping only.

  Real tier (--real): the production QUIC/relay stack
  (internal/transport + internal/relay) runs inside the sim over
  virtual UDP, driven by the pump. Real handshakes, real relayed
  streams, real roster admission — nothing in the stack is stubbed.
  The transcript reports application outcomes and fault lines only:
  per-packet counts and virtual-clock stamps are NOT reproducible
  with a real concurrent stack (quic-go's delayed ACK may
  piggyback or go standalone, a PTO retransmit may or may not fire,
  frame packing varies), so they are deliberately not printed.
  Packet counters stay available to tests as invariants, not as
  transcript lines. Approximations: quic-go's timers run on wall
  clock, so a virtual clock jump does not age a connection; the
  roster is shared (a revoke is visible to every node at once —
  roster sync itself is not under test); stamps are signed with
  wall-clock time, as in production.

  --seed <n>       RNG seed (default 42)
  --nodes <n>      simulated nodes: 2-3 (minimum tier) or 2-8
                   (real tier, mesh only; other real scenarios fix
                   their node count — see below). Default 2, or the
                   scenario's natural count when --real is set.
  --count <n>      ping/pong exchanges (minimum-tier ping, default
                   5) or pings (real lossy, default 3); ignored by
                   other real scenarios
  --latency <d>    one-way virtual latency per link (default 10ms)
  --real           run the real QUIC/relay stack (see above)
  --scenario NAME  real-tier scenario (default ping):
                     ping        2-node handshake + echo, both ways
                     mesh        full-mesh handshake + echo, 2-8 nodes
                     relay       direct echo + relayed echo (3 nodes)
                     partition   echoes, partition, failing echo,
                                 heal, working echo (2 nodes)
                     relay-down  relayed echo fails when the relay
                                 goes down, direct still works (3 nodes)
                     roster      revoke: dial fails fast (revoked),
                                 relayed stream refused (3 nodes)
                     clock-jump  echo, +30s timer, +1h jump, echo
                                 again on the same stream (2 nodes)
                     lossy       sequential pings on a lossy link
                                 (2 nodes, --loss, --count)
  --loss <f>       loss probability per packet for real lossy
                   (default 0.2, range 0-1)
  --transcript <f> write the full transcript to file <f> as well
                   as printing it
`

var devNodeIDs = []string{"a", "b", "c", "d", "e", "f", "g", "h"}

func cmdDev(args []string) error {
	if hasHelp(args) {
		fmt.Print(devUsage)
		return nil
	}
	seed := int64(42)
	nodes := 2
	nodesSet := false
	count := 5
	countSet := false
	latency := 10 * time.Millisecond
	real := false
	scenario := "ping"
	loss := 0.2
	transcript := ""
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
				nodesSet = true
			}
		case a == "--count" || strings.HasPrefix(a, "--count="):
			var s string
			if s, err = val("--count"); err == nil {
				count, err = strconv.Atoi(s)
				countSet = true
			}
		case a == "--latency" || strings.HasPrefix(a, "--latency="):
			var s string
			if s, err = val("--latency"); err == nil {
				latency, err = time.ParseDuration(s)
			}
		case a == "--real":
			real = true
		case a == "--scenario" || strings.HasPrefix(a, "--scenario="):
			var s string
			if s, err = val("--scenario"); err == nil {
				scenario = s
			}
		case a == "--loss" || strings.HasPrefix(a, "--loss="):
			var s string
			if s, err = val("--loss"); err == nil {
				loss, err = strconv.ParseFloat(s, 64)
			}
		case a == "--transcript" || strings.HasPrefix(a, "--transcript="):
			var s string
			if s, err = val("--transcript"); err == nil {
				transcript = s
			}
		default:
			return fmt.Errorf("unknown flag %q\n%s", a, devUsage)
		}
		if err != nil {
			return err
		}
	}
	if count < 1 {
		return fmt.Errorf("--count must be >= 1")
	}
	if loss < 0 || loss > 1 {
		return fmt.Errorf("--loss must be between 0 and 1")
	}
	if !real {
		return cmdDevMin(seed, nodes, count, latency, scenario, transcript)
	}
	return cmdDevReal(seed, nodes, nodesSet, count, countSet, latency, scenario, loss, transcript)
}

// cmdDevMin runs the minimum tier: ping/pong over the sim harness.
// Output bytes are unchanged from wave C (the --seed 42 --nodes 3
// --count 3 transcript md5 is pinned by the sim tests).
func cmdDevMin(seed int64, nodes, count int, latency time.Duration, scenario, transcript string) error {
	if scenario != "ping" {
		return fmt.Errorf("scenario %q needs --real (minimum tier runs ping only)", scenario)
	}
	if nodes != 2 && nodes != 3 {
		return fmt.Errorf("--nodes must be 2 or 3 (4-8 need --real)")
	}
	ids := devNodeIDs[:nodes]
	net := sim.PingPong(seed, ids, count, latency)
	fmt.Printf("nexus dev: %d-node simulation, seed=%d\n", nodes, seed)
	out := net.Bytes()
	fmt.Print(string(out))
	return writeTranscript(transcript, out)
}

// cmdDevReal runs the real tier: the production QUIC/relay stack
// inside the sim. Each scenario fixes its node count except mesh,
// which takes 2-8 nodes; when --nodes is not given, the scenario's
// natural count is used (mesh defaults to 5).
func cmdDevReal(seed int64, nodes int, nodesSet bool, count int, countSet bool, latency time.Duration, scenario string, loss float64, transcript string) error {
	// Natural node count per scenario; mesh is the only one that
	// takes a range.
	natural := map[string]int{
		"ping": 2, "mesh": 5, "relay": 3, "partition": 2,
		"relay-down": 3, "roster": 3, "clock-jump": 2, "lossy": 2,
	}
	want, ok := natural[scenario]
	if !ok {
		return fmt.Errorf("unknown scenario %q (try --help)", scenario)
	}
	if !nodesSet {
		nodes = want
	} else if scenario == "mesh" {
		if nodes < 2 || nodes > 8 {
			return fmt.Errorf("--nodes must be 2-8 for scenario mesh")
		}
	} else if nodes != want {
		return fmt.Errorf("scenario %s needs %d nodes (got %d)", scenario, want, nodes)
	}
	ids := devNodeIDs[:nodes]
	var res *sim.RealResult
	switch scenario {
	case "ping":
		res = sim.RealHandshake(seed, latency)
	case "mesh":
		res = sim.RealMesh(seed, ids, latency)
	case "relay":
		res = sim.RealRelay(seed, latency)
	case "partition":
		res = sim.RealPartition(seed, latency)
	case "relay-down":
		res = sim.RealRelayDown(seed, latency)
	case "roster":
		res = sim.RealRosterChange(seed, latency)
	case "clock-jump":
		res = sim.RealClockJump(seed, latency)
	case "lossy":
		// --count defaults to 5 on the flag parser; lossy uses 3
		// unless the user set it explicitly.
		if !countSet {
			count = 3
		}
		res = sim.RealLossy(seed, latency, loss, count)
	}
	fmt.Printf("nexus dev: %d-node simulation, seed=%d, scenario=%s, stack=real-quic\n", nodes, seed, scenario)
	out := res.Bytes()
	fmt.Print(string(out))
	return writeTranscript(transcript, out)
}

// writeTranscript writes the transcript bytes to file when --transcript
// was given; it is a no-op otherwise.
func writeTranscript(path string, out []byte) error {
	if path == "" {
		return nil
	}
	return os.WriteFile(path, out, 0o644)
}
