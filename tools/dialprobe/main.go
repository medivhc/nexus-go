// Command dialprobe measures the accept-queue saturation threshold
// of a running daemon (I5-D2, M-1).
//
// `nexus run` cannot measure it: one run is one dial round amortised
// over the CLI + daemon round-trip, so its concurrency never
// approaches the queue depth. This probe dials the target peer's
// control plane directly (control.DialPeer + ListSecrets, the same
// QUIC + application handshake Server.Serve drains) from N goroutines
// released at once, and counts outcomes by reason
// (relay.ClassifyDialError): ok / refused (CONNECTION_REFUSED — the
// queue-full signal) / timeout / other.
//
// Usage:
//
//	dialprobe -home /tmp/nexus-i5d2-xc -peer nu-d2 -n 40
//	dialprobe -home /tmp/nexus-i5d2-xc -peer nu-d2 -ramp
//
// -ramp runs N = 5, 10, 20, 40, 80, 160 with a 2s settle between
// levels. The threshold is the first N with refused > 0. The probe
// only reads the local state dir and dials the named peer; it writes
// nothing to the network's roster.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

func main() {
	home := flag.String("home", "", "NEXUS_HOME state dir (default: identity.DefaultDir())")
	peerName := flag.String("peer", "", "target device name from `nexus devices` (required)")
	n := flag.Int("n", 20, "parallel dials in one burst")
	ramp := flag.Bool("ramp", false, "run N = 5, 10, 20, 40, 80, 160 with a 2s settle between levels")
	timeout := flag.Duration("timeout", 30*time.Second, "per-dial timeout")
	flag.Parse()
	if *peerName == "" {
		fmt.Fprintln(os.Stderr, "dialprobe: -peer is required")
		os.Exit(2)
	}
	dir := *home
	if dir == "" {
		var err error
		dir, err = identity.DefaultDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "dialprobe: state dir: %v\n", err)
			os.Exit(1)
		}
	}
	store, err := identity.Open(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dialprobe: open store %s: %v\n", dir, err)
		os.Exit(1)
	}
	self, _ := store.Self()
	roster, err := store.Roster()
	if err != nil {
		fmt.Fprintf(os.Stderr, "dialprobe: read roster: %v\n", err)
		os.Exit(1)
	}
	var target core.Device
	var names []string
	for _, d := range roster {
		names = append(names, string(d.Name))
		if string(d.Name) == *peerName {
			target = d
		}
	}
	if target.PeerID == (core.PeerID{}) {
		fmt.Fprintf(os.Stderr, "dialprobe: no device %q in roster (have: %v)\n", *peerName, names)
		os.Exit(1)
	}
	selfName := "dialprobe"
	for _, d := range roster {
		if d.PeerID == self {
			selfName = string(d.Name)
		}
	}
	tr, err := transport.New(transport.Options{
		Credentials: store.Credentials(),
		DeviceName:  selfName,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "dialprobe: build transport: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = tr.Close() }()
	adapted := relay.AdaptTransport(tr)
	fmt.Printf("probe: %s -> %s (%d addrs: %v) timeout=%s\n", selfName, *peerName, len(target.Addrs), target.Addrs, *timeout)
	levels := []int{*n}
	if *ramp {
		levels = []int{5, 10, 20, 40, 80, 160}
	}
	for i, level := range levels {
		if i > 0 {
			time.Sleep(2 * time.Second)
		}
		runBurst(adapted, target, level, *timeout)
	}
}

// runBurst releases n parallel DialPeer + ListSecrets rounds at once
// and prints one PROBE line with the outcome counts.
func runBurst(tr relay.Transport, target core.Device, n int, timeout time.Duration) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	counts := map[string]int{}
	var okLat []time.Duration
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			t0 := time.Now()
			client, closeFn, err := control.DialPeer(ctx, tr, target.PeerID, target.Addrs)
			reason := ""
			if err != nil {
				reason = relay.ClassifyDialError(err)
			} else {
				if _, err := client.RemoteVault().ListSecrets(ctx); err != nil {
					reason = "other"
				} else {
					reason = "ok"
					mu.Lock()
					okLat = append(okLat, time.Since(t0))
					mu.Unlock()
				}
				closeFn()
			}
			mu.Lock()
			counts[reason]++
			mu.Unlock()
		}()
	}
	t0 := time.Now()
	close(start)
	wg.Wait()
	elapsed := time.Since(t0)
	sort.Slice(okLat, func(i, j int) bool { return okLat[i] < okLat[j] })
	p50, max := time.Duration(0), time.Duration(0)
	if len(okLat) > 0 {
		p50 = okLat[len(okLat)/2]
		max = okLat[len(okLat)-1]
	}
	fmt.Printf("PROBE N=%d ok=%d refused=%d timeout=%d other=%d elapsed=%s ok_p50=%s ok_max=%s\n",
		n, counts["ok"], counts["refused"], counts["timeout"], counts["other"], elapsed.Round(time.Millisecond), p50.Round(time.Millisecond), max.Round(time.Millisecond))
}
