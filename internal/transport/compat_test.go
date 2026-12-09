// Rolling-upgrade compatibility (R65, I5-C3): a fleet upgrades one
// device at a time, so an old daemon (pre-I5: version 0.0.9, no
// capability advertisement, no machine id) must keep working against
// a new daemon — and vice versa. The old side is simulated with an
// empty LocalCaps set and no MachineID, which is exactly what a
// pre-I5 handshake carries: the capability map and the machine-id
// field are both absent, never a zero value that could be mistaken
// for support.
//
// What "keeps working" means here, concretely: the QUIC connection
// establishes, the version is visible on both sides, capability
// absence reads as a downgrade (never silent support), the machine
// id reads as empty (never a fabricated value), and a control stream
// opens and carries bytes in both directions. Anything the old side
// cannot do (multipath, files) is a clean "no" the new side can
// branch on — not a handshake failure.
package transport

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

func TestRollingUpgradeOldClientNewServer(t *testing.T) {
	server, client, srvConn, cliConn := twoNodes(t,
		Options{Version: "0.1.0", DeviceName: "new-manager", MachineID: "machine-new"},
		Options{Version: "0.0.9", DeviceName: "old-member", LocalCaps: core.CapabilitySet{}},
	)
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()

	// The new side sees the old peer exactly as it is: old version,
	// no capabilities, no machine id.
	if srvConn.PeerVersion() != "0.0.9" {
		t.Fatalf("server peer version = %q, want 0.0.9", srvConn.PeerVersion())
	}
	if srvConn.PeerSupports("multipath") || srvConn.PeerSupports("datagram") || srvConn.PeerSupports("files") {
		t.Fatal("server sees capabilities on an old peer that advertises none")
	}
	if srvConn.PeerMachineID() != "" {
		t.Fatalf("server peer machine id = %q, want empty (old peer advertises none)", srvConn.PeerMachineID())
	}
	// The old side sees the new peer's version and capabilities.
	if cliConn.PeerVersion() != "0.1.0" {
		t.Fatalf("client peer version = %q, want 0.1.0", cliConn.PeerVersion())
	}
	if !cliConn.PeerSupports("multipath") || !cliConn.PeerSupports("datagram") {
		t.Fatal("old client should see the new server's multipath/datagram caps")
	}
	if cliConn.PeerSupports("files") {
		t.Fatal("old client should see files=0 on the new server")
	}
	if cliConn.PeerMachineID() != "machine-new" {
		t.Fatalf("client peer machine id = %q, want machine-new", cliConn.PeerMachineID())
	}
	// A control stream still opens and carries bytes.
	assertStreamRoundTrip(t, cliConn, srvConn, "old->new")
}

func TestRollingUpgradeNewClientOldServer(t *testing.T) {
	server, client, srvConn, cliConn := twoNodes(t,
		Options{Version: "0.0.9", DeviceName: "old-manager", LocalCaps: core.CapabilitySet{}},
		Options{Version: "0.1.0", DeviceName: "new-member", MachineID: "machine-new"},
	)
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()

	if cliConn.PeerVersion() != "0.0.9" {
		t.Fatalf("client peer version = %q, want 0.0.9", cliConn.PeerVersion())
	}
	if cliConn.PeerSupports("multipath") || cliConn.PeerSupports("datagram") {
		t.Fatal("new client sees capabilities on an old server that advertises none")
	}
	if cliConn.PeerMachineID() != "" {
		t.Fatalf("client peer machine id = %q, want empty", cliConn.PeerMachineID())
	}
	if srvConn.PeerVersion() != "0.1.0" {
		t.Fatalf("server peer version = %q, want 0.1.0", srvConn.PeerVersion())
	}
	if srvConn.PeerMachineID() != "machine-new" {
		t.Fatalf("server peer machine id = %q, want machine-new", srvConn.PeerMachineID())
	}
	assertStreamRoundTrip(t, cliConn, srvConn, "new->old")
}

// assertStreamRoundTrip opens a terminal stream from a to b, sends a
// line, and expects the echo back. The stream kind byte is the
// caller's convention (see TestStreamKindRoundTrip).
func assertStreamRoundTrip(t *testing.T, a, b *quicConn, dir string) {
	t.Helper()
	st, err := a.OpenStream(StreamTerminal)
	if err != nil {
		t.Fatalf("%s: open stream: %v", dir, err)
	}
	defer st.Close()
	if _, err := st.Write([]byte{byte(StreamTerminal)}); err != nil {
		t.Fatalf("%s: write kind: %v", dir, err)
	}
	if _, err := st.Write([]byte("ping-compat\n")); err != nil {
		t.Fatalf("%s: write: %v", dir, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srvSt, err := b.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("%s: accept stream: %v", dir, err)
	}
	defer srvSt.Close()
	var kb [1]byte
	if _, err := io.ReadFull(srvSt, kb[:]); err != nil {
		t.Fatalf("%s: read kind: %v", dir, err)
	}
	if StreamKind(kb[0]) != StreamTerminal {
		t.Fatalf("%s: accepted kind = 0x%02x, want terminal", dir, kb[0])
	}
	buf := make([]byte, 64)
	n, err := srvSt.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("%s: server read: %v", dir, err)
	}
	if string(buf[:n]) != "ping-compat\n" {
		t.Fatalf("%s: server got %q", dir, buf[:n])
	}
}
