// Local-address change detection (I5 D1, M3 Migrator wiring).
//
// The daemon's long-lived client connections (terminal attach pumps)
// are bound, through the OS routing table, to one of this machine's
// local addresses as their egress. When that address disappears — a
// DHCP renewal with a new address, an interface going down, a VPN
// connecting — the QUIC connection stalls until the client migrates
// it (transport.Migrator) or the terminal layer re-dials. This file
// is the detection half: it polls the assigned addresses and reports
// the set whenever it changes.
//
// Why polling, not an event API: Go's standard library has no
// cross-platform address-change notification (Linux would want a
// netlink RTMGRP_IPV4_IFADDR subscription, macOS a System
// Configuration callback, Windows NotifyUnicastIpAddressChange).
// Polling net.InterfaceAddrs every DefaultAddrPollInterval is
// portable, dependency-free, and cheap (one netlink dump); a 1s
// cadence bounds detection well inside the terminal liveness timeout
// (3s), so a migration can land before the redial fallback fires.
// A route-only change (same addresses, different gateway) is NOT
// visible here — that case still falls back to re-dial, and is
// recorded as a known limitation in internal/terminal/migrate.go.
//
// Layering (DESIGN §2): address facts are a driver-layer concern.
// This watcher lives in internal/platform; internal/core never
// imports it (tools/check.go enforces that). Consumers take the
// narrow AddressChangeSource interface, never the concrete watcher.
package platform

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// DefaultAddrPollInterval bounds address-change detection: a change
// is reported at most this long after it happens (plus one
// InterfaceAddrs round trip). 1s keeps detection inside the terminal
// liveness timeout (3s) with margin for the migration probe itself
// (milliseconds on a live path, 5s worst case on a dead one — the
// probe runs off the watcher's goroutine, so a slow probe never
// delays the next poll).
const DefaultAddrPollInterval = time.Second

// AddrChange is one observed change of the assigned-address set.
// Addrs is the full current set (sorted, de-duplicated); Added and
// Removed are the deltas against the previous set. The watcher only
// emits when the set actually changed — an unchanged poll is silent.
type AddrChange struct {
	Addrs   []netip.Addr
	Added   []netip.Addr
	Removed []netip.Addr
}

// AddressChangeSource is what a consumer of address changes needs:
// a channel of changes, closed when the source stops. The concrete
// AddrWatcher satisfies it; tests substitute a stub channel.
type AddressChangeSource interface {
	Changes() <-chan AddrChange
}

// AddrWatcher polls the machine's assigned addresses and reports
// changes. Start takes a baseline snapshot silently (a daemon that
// starts after a change needs no migration: its fresh dials already
// use the current addresses) and emits only later changes. Stop is
// idempotent; the Changes channel closes when the watcher stops.
type AddrWatcher struct {
	interval time.Duration
	listFn   func() ([]netip.Addr, error)

	mu      sync.Mutex
	changes chan AddrChange
	done    chan struct{}
	started bool
	stopped bool
}

// NewAddrWatcher builds a watcher polling every interval (zero means
// DefaultAddrPollInterval). The watcher is inert until Start.
func NewAddrWatcher(interval time.Duration) *AddrWatcher {
	if interval <= 0 {
		interval = DefaultAddrPollInterval
	}
	return &AddrWatcher{interval: interval, listFn: listAddrs, changes: make(chan AddrChange), done: make(chan struct{})}
}

// Changes returns the channel of address changes. It is valid before
// Start (no events flow until Start runs).
func (w *AddrWatcher) Changes() <-chan AddrChange { return w.changes }

// Start begins polling in its own goroutine; the passed context (or
// Stop) ends it. Calling Start twice is a no-op for the second call:
// there is exactly one poller per watcher.
func (w *AddrWatcher) Start(ctx context.Context) {
	w.mu.Lock()
	if w.started || w.stopped {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.mu.Unlock()
	go w.poll(ctx)
}

// Stop ends polling and closes the Changes channel. Idempotent.
func (w *AddrWatcher) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	w.stopped = true
	close(w.done)
}

// poll is the polling loop: baseline, then one InterfaceAddrs round
// trip per tick, emitting only when the set changed. The send blocks
// until the consumer receives (or the context ends): the change
// carries the full current set, so a slow consumer delays the next
// poll instead of losing an event — the next snapshot is always
// fresh, and it is compared against the last EMITTED set, so no
// intermediate state is ever skipped.
func (w *AddrWatcher) poll(ctx context.Context) {
	defer close(w.changes)
	last, err := w.listFn()
	if err != nil {
		// A baseline failure is not fatal: retry on the next tick
		// with an empty baseline, so the first successful list
		// reports every address as Added (the consumer treats an
		// Added-only change as "nothing removed", which is the
		// safe direction — see internal/terminal/migrate.go).
		last = nil
	}
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-ticker.C:
		}
		cur, err := w.listFn()
		if err != nil {
			continue
		}
		added, removed := diffAddrs(last, cur)
		if len(added) == 0 && len(removed) == 0 {
			continue
		}
		change := AddrChange{Addrs: cur, Added: added, Removed: removed}
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case w.changes <- change:
			last = cur
		}
	}
}

// listAddrs returns the machine's currently assigned unicast
// addresses, sorted and de-duplicated. The watcher reports facts —
// every assigned address, loopback and link-local included — and
// leaves policy (which address is a usable egress for a given peer)
// to the consumer: the consumer derives the egress from the routing
// table (internal/terminal/migrate.go), so an address that can never
// be an egress simply never triggers a migration.
func listAddrs() ([]netip.Addr, error) {
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]struct{}{}
	var out []netip.Addr
	for _, a := range ifaces {
		ip, ok := addrFromInterfaceAddr(a)
		if !ok {
			continue
		}
		if ip.IsUnspecified() || !ip.IsValid() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out, nil
}

// addrFromInterfaceAddr extracts the IP from one net.InterfaceAddrs
// entry. InterfaceAddrs returns *net.IPNet (and, on some platforms,
// *net.IPAddr); anything else is ignored, never fatal.
func addrFromInterfaceAddr(a net.Addr) (netip.Addr, bool) {
	switch v := a.(type) {
	case *net.IPNet:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip, ok
	case *net.IPAddr:
		ip, ok := netip.AddrFromSlice(v.IP)
		return ip, ok
	default:
		return netip.Addr{}, false
	}
}

// diffAddrs returns (added, removed) between two sorted,
// de-duplicated sets. Both results are sorted.
func diffAddrs(old, new []netip.Addr) (added, removed []netip.Addr) {
	oldSet := make(map[netip.Addr]struct{}, len(old))
	for _, a := range old {
		oldSet[a] = struct{}{}
	}
	newSet := make(map[netip.Addr]struct{}, len(new))
	for _, a := range new {
		newSet[a] = struct{}{}
		if _, ok := oldSet[a]; !ok {
			added = append(added, a)
		}
	}
	for _, a := range old {
		if _, ok := newSet[a]; !ok {
			removed = append(removed, a)
		}
	}
	return added, removed
}
