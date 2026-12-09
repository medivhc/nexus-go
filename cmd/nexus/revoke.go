package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

func init() { Register("revoke", cmdRevoke) }

func cmdRevoke(args []string) error {
	if hasHelpFlag(args) {
		fmt.Println("usage: nexus revoke <peer>")
		fmt.Println()
		fmt.Println("Remove a device from the roster and record its PeerID as")
		fmt.Println("revoked (R18). Revocation takes effect immediately for")
		fmt.Println("roster membership, relay forwarding, and re-adding: the")
		fmt.Println("device is removed from the roster, the relay refuses it,")
		fmt.Println("and it cannot be re-added, even with a valid signature.")
		fmt.Println("The connection layer (QUIC handshake) does not yet check")
		fmt.Println("revocation, so a revoked device's certificate is still")
		fmt.Println("accepted at dial time; that check is an I4 follow-up.")
		fmt.Println()
		fmt.Println("What revocation does NOT do: it does not kill processes")
		fmt.Println("running on the revoked device itself. Sessions this")
		fmt.Println("daemon opened there are marked dead here, and the")
		fmt.Println("revoked daemon refuses the next attach to them, but a")
		fmt.Println("process already running over there keeps running until")
		fmt.Println("it exits or its owner kills it — revocation is a local")
		fmt.Println("refusal, not remote power over another device (see")
		fmt.Println("terminal.Manager.TerminatePeer).")
		fmt.Println()
		fmt.Println("<peer> is the PeerID in hex, or a unique prefix of it")
		fmt.Println("(at least 8 hex characters, e.g. the PEERID column of")
		fmt.Println("'nexus devices').")
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: nexus revoke <peer>")
	}
	peer, err := resolvePeer(args[0])
	if err != nil {
		return err
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	if err := s.Revoke(peer); err != nil {
		return err
	}
	fmt.Printf("revoked %s\n", hex.EncodeToString(peer[:]))
	return nil
}

// resolvePeer turns a full hex PeerID, or a unique prefix of at least 8
// hex characters, into a PeerID. Prefixes are matched against the local
// roster; a full 64-character hex string is accepted even when the peer
// is not in the roster (so an unknown device can be pre-revoked).
func resolvePeer(arg string) (core.PeerID, error) {
	var zero core.PeerID
	arg = strings.ToLower(strings.TrimSpace(arg))
	if arg == "" {
		return zero, fmt.Errorf("empty peer id")
	}
	for _, c := range arg {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return zero, fmt.Errorf("peer id %q is not hex", arg)
		}
	}
	if len(arg) == 64 {
		b, err := hex.DecodeString(arg)
		if err != nil {
			return zero, fmt.Errorf("peer id %q is not hex: %v", arg, err)
		}
		var id core.PeerID
		copy(id[:], b)
		return id, nil
	}
	if len(arg) < 8 {
		return zero, fmt.Errorf("peer prefix %q is too short (need at least 8 hex characters)", arg)
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return zero, err
	}
	devices, err := s.Roster()
	if err != nil {
		return zero, err
	}
	var match core.PeerID
	matches := 0
	for _, d := range devices {
		if strings.HasPrefix(hex.EncodeToString(d.PeerID[:]), arg) {
			match = d.PeerID
			matches++
		}
	}
	switch matches {
	case 0:
		return zero, fmt.Errorf("no device in the roster matches prefix %q", arg)
	case 1:
		return match, nil
	default:
		return zero, fmt.Errorf("prefix %q matches %d devices; give more characters", arg, matches)
	}
}
