// Command bench-multipath is the R61 automation benchmark: it
// measures multipath behaviour on the deterministic sim (internal/sim,
// seed-reproducible) and prints a comparable record — failover
// interruption, latency under loss, and single- vs dual-path
// throughput. Run it with:
//
//	go run ./tools/bench-multipath [--seed N] [--out results.json]
//
// The numbers are virtual-time numbers (the sim has no wall clock):
// they measure the modelled behaviour exactly, not wall-clock noise,
// so two runs with the same seed print identical values and runs
// with different seeds are comparable distributions. Real-machine
// numbers (xc↔NU over the mesh) are the same scenarios replayed
// against live daemons and are recorded separately.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/medivhc/nexus-go/internal/sim"
)

type record struct {
	Seed            int64   `json:"seed"`
	FailoverMs      float64 `json:"failover_interruption_ms"`
	FailoverLost    int     `json:"failover_lost_msgs"`
	FailoverDeliver int     `json:"failover_delivered_msgs"`
	LossP50Ms       float64 `json:"loss_p50_ms"`
	LossP99Ms       float64 `json:"loss_p99_ms"`
	LossRetransmits int     `json:"loss_retransmits"`
	LossDelivered   int     `json:"loss_delivered"`
	Throughput1     float64 `json:"throughput_1path_bytes_per_sec"`
	Throughput2     float64 `json:"throughput_2path_bytes_per_sec"`
	ThroughputRatio float64 `json:"throughput_ratio_2_over_1"`
}

func main() {
	seed := flag.Int64("seed", 42, "RNG seed (same seed => identical numbers)")
	out := flag.String("out", "", "optional JSON record file")
	flag.Parse()

	// Failover (R57): primary 10ms, backup 40ms, detection 50ms,
	// one message every 10ms, primary cut at 100ms, run to 500ms.
	fo := sim.Failover(*seed, 10*time.Millisecond, 40*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond, 100*time.Millisecond, 500*time.Millisecond)
	// Latency under loss (R61): 50 pings, 10ms legs, 20% loss,
	// 100ms retransmit timeout.
	lat := sim.LossyLatency(*seed, 50, 10*time.Millisecond, 100*time.Millisecond, 0.2, 3)
	// Throughput (R59/R61): 100 KiB in 1 KiB chunks, 10ms legs,
	// one path vs two parallel paths.
	th1 := sim.Throughput(*seed, 100*1024, 1024, 10*time.Millisecond, false)
	th2 := sim.Throughput(*seed, 100*1024, 1024, 10*time.Millisecond, true)

	rec := record{
		Seed:            *seed,
		FailoverMs:      float64(fo.Interruption.Microseconds()) / 1000,
		FailoverLost:    fo.Lost,
		FailoverDeliver: fo.Delivered,
		LossP50Ms:       float64(lat.P50.Microseconds()) / 1000,
		LossP99Ms:       float64(lat.P99.Microseconds()) / 1000,
		LossRetransmits: lat.Retransmits,
		LossDelivered:   lat.Delivered,
		Throughput1:     th1.BytesPerSec,
		Throughput2:     th2.BytesPerSec,
	}
	if th1.BytesPerSec > 0 {
		rec.ThroughputRatio = th2.BytesPerSec / th1.BytesPerSec
	}

	fmt.Printf("multipath benchmark (seed=%d, virtual time)\n", *seed)
	fmt.Printf("  failover interruption: %.0f ms (lost %d, delivered %d)\n", rec.FailoverMs, rec.FailoverLost, rec.FailoverDeliver)
	fmt.Printf("  latency under 20%% loss: p50 %.0f ms, p99 %.0f ms (retransmits %d, delivered %d/50)\n", rec.LossP50Ms, rec.LossP99Ms, rec.LossRetransmits, rec.LossDelivered)
	fmt.Printf("  throughput: 1 path %.0f B/s, 2 paths %.0f B/s (ratio %.2fx)\n", rec.Throughput1, rec.Throughput2, rec.ThroughputRatio)

	if *out != "" {
		data, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "marshal:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write:", err)
			os.Exit(1)
		}
		fmt.Printf("  record: %s\n", *out)
	}
}
