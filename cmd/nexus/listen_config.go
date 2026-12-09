package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/medivhc/nexus-go/internal/identity"
)

// N-1 (scheme A): the configured QUIC listen address, persisted
// across daemon runs.
//
// The problem: `nexus init --listen :15447` prints a join code whose
// --via points at :15447, but a bare `nexus daemon` listened on the
// :4433 default, so the printed code was a dead address. The roster
// self-corrected by re-advertise, but a printed code never follows.
//
// daemon.json cannot be the record: it only exists while a daemon
// runs (it is removed on graceful shutdown), so a stopped daemon
// leaves nothing for the next bare start to inherit. The record is
// therefore a small durable file, listen.json, in the state
// directory:
//
//   - init/join write it with their --listen address (default
//     :4433);
//   - a daemon that successfully listens writes it with the
//     address it actually listens on, so the last explicit
//     --listen wins over the init/join one;
//   - a bare `nexus daemon` reads it (and the Windows service,
//     which starts the daemon with no flags, inherits through the
//     same path).
//
// Stores created before this file existed have no listen.json; for
// them the daemon falls back to the port init/join recorded in the
// roster's own-device entry (localAddrs always carried the --listen
// port), so upgrading does not strand them either. A store with
// neither record gets the :4433 default.
//
// The address is not a secret (it is printed in join codes), so the
// file is 0644 like daemon.json, not 0600.
const configuredListenFile = "listen.json"

// configuredListen is the on-disk form of listen.json.
type configuredListen struct {
	ListenAddr string `json:"listen_addr"`
}

// writeConfiguredListenAddr records addr as the configured listen
// address, atomically (temp file + rename, as the identity store
// does) so a crash mid-write never leaves a half-written record.
func writeConfiguredListenAddr(dir string, addr netip.AddrPort) error {
	data, err := json.Marshal(configuredListen{ListenAddr: addr.String()})
	if err != nil {
		return fmt.Errorf("marshal listen address: %w", err)
	}
	tmp := filepath.Join(dir, configuredListenFile+".tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write listen address: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, configuredListenFile)); err != nil {
		return fmt.Errorf("install listen address: %w", err)
	}
	return nil
}

// readConfiguredListenAddr reads listen.json. It returns ok=false
// with a nil error when the file is absent (a store that predates
// the record); a malformed file or an unparsable address is an
// error, and the caller falls back to the roster/default instead
// of failing the start over a config record.
func readConfiguredListenAddr(dir string) (addr netip.AddrPort, ok bool, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, configuredListenFile))
	if err != nil {
		if os.IsNotExist(err) {
			return netip.AddrPort{}, false, nil
		}
		return netip.AddrPort{}, false, fmt.Errorf("read listen address: %w", err)
	}
	var rec configuredListen
	if err := json.Unmarshal(raw, &rec); err != nil {
		return netip.AddrPort{}, false, fmt.Errorf("parse listen address: %w", err)
	}
	if rec.ListenAddr == "" {
		return netip.AddrPort{}, false, nil
	}
	addr, err = normalizeListenAddr(rec.ListenAddr)
	if err != nil {
		return netip.AddrPort{}, false, fmt.Errorf("parse listen address %q: %w", rec.ListenAddr, err)
	}
	return addr, true, nil
}

// rosterListenPort returns the port the roster's own-device entry
// advertises — the --listen port init/join recorded there. The
// entry's addresses are all written with one port, so the first
// usable one decides. It reports false when the store has no
// roster entry for this device (or the entry carries no address).
func rosterListenPort(store *identity.FileStore) (uint16, bool) {
	self, _ := store.Self()
	roster, err := store.Roster()
	if err != nil {
		return 0, false
	}
	for _, d := range roster {
		if d.PeerID != self {
			continue
		}
		for _, a := range d.Addrs {
			if a.IsValid() {
				return a.Port(), true
			}
		}
		return 0, false
	}
	return 0, false
}

// defaultListenAddr is the :4433 default, the last resort when no
// record exists anywhere.
func defaultListenAddr() netip.AddrPort {
	addr, err := normalizeListenAddr(":4433")
	if err != nil {
		// ":4433" is a constant that always parses; unreachable.
		panic(err)
	}
	return addr
}

// configuredListenAddr resolves the listen address a bare daemon
// (no --listen flag) must use, from the durable records: listen.json
// first, the roster's own entry second. It reports false when
// neither record exists. A malformed listen.json warns on stderr
// and falls through to the roster instead of failing the start.
func configuredListenAddr(store *identity.FileStore) (netip.AddrPort, bool) {
	if addr, ok, err := readConfiguredListenAddr(store.Dir()); err != nil {
		fmt.Fprintf(os.Stderr, "nexus: ignoring malformed %s: %v (falling back to roster/default)\n", filepath.Join(store.Dir(), configuredListenFile), err)
	} else if ok {
		return addr, true
	}
	if port, ok := rosterListenPort(store); ok {
		return netip.AddrPortFrom(netip.IPv6Unspecified(), port), true
	}
	return netip.AddrPort{}, false
}

// resolveDaemonListen resolves the `nexus daemon` listen address:
// an explicit --listen flag wins (a bad one is an error, as before);
// without a flag the configured address is inherited, and with no
// record anywhere the :4433 default applies. A store that cannot be
// opened (e.g. never initialised) also yields the default —
// runDaemonCore reports the real problem ("run init/join first")
// instead of this resolver failing the start early.
func resolveDaemonListen(listenFlag string) (netip.AddrPort, error) {
	if listenFlag != "" {
		addr, err := normalizeListenAddr(listenFlag)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("bad --listen %q: %w", listenFlag, err)
		}
		return addr, nil
	}
	store, err := identity.DefaultStore()
	if err != nil {
		return defaultListenAddr(), nil
	}
	if addr, ok := configuredListenAddr(store); ok {
		return addr, nil
	}
	return defaultListenAddr(), nil
}
