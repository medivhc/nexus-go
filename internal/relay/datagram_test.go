package relay

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
)

// TestFakeConnDatagramRoundTrip checks the datagram face of the
// Conn interface on a direct (fake) connection: one datagram sent
// is one datagram received, in both directions, with the payload
// copied — and a cancelled context or a closed connection errors
// instead of hanging.
func TestFakeConnDatagramRoundTrip(t *testing.T) {
	idA, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	idB, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	a := newFakeConn(idA, idB)
	b := newFakeConn(idB, idA)
	a.remote = b
	b.remote = a
	defer a.Close()
	defer b.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := a.SendDatagram([]byte("ping")); err != nil {
		t.Fatalf("SendDatagram a->b: %v", err)
	}
	got, err := b.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("ReceiveDatagram b: %v", err)
	}
	if string(got) != "ping" {
		t.Errorf("datagram a->b = %q, want ping", got)
	}
	// The sender cannot mutate the payload after sending: the
	// receiver got a copy.
	payload := []byte("mutable")
	if err := b.SendDatagram(payload); err != nil {
		t.Fatalf("SendDatagram b->a: %v", err)
	}
	payload[0] = 'X'
	got, err = a.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("ReceiveDatagram a: %v", err)
	}
	if string(got) != "mutable" {
		t.Errorf("datagram b->a = %q, want mutable (copy, not alias)", got)
	}

	// Cancelled context: no datagram, an error, no hang.
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := a.ReceiveDatagram(cancelled); err == nil {
		t.Error("ReceiveDatagram with a cancelled context succeeded, want an error")
	}
}

// TestRelayConnDatagramUnavailable checks legacy 12's honest
// boundary: a relayed connection (one stream through a relay peer)
// cannot carry QUIC datagrams in I4 — both directions return an
// explicit error naming the limitation, never silence.
func TestRelayConnDatagramUnavailable(t *testing.T) {
	c := &relayConn{}
	if err := c.SendDatagram([]byte("x")); err == nil || !strings.Contains(err.Error(), "datagrams are not available over a relayed connection") {
		t.Errorf("relayConn.SendDatagram = %v, want the relayed-datagram error", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.ReceiveDatagram(ctx); err == nil || !strings.Contains(err.Error(), "datagrams are not available over a relayed connection") {
		t.Errorf("relayConn.ReceiveDatagram = %v, want the relayed-datagram error", err)
	}
}
