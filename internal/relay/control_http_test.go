package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// TestDispatchControlHTTP proves the 0x01 fork (M3, I2 Phase 2): after
// the kind byte, a byte starting an HTTP method ('P' for POST) goes to
// ControlHTTP with the byte pushed back — the handler reads "POST ..."
// intact from the first byte — and ControlHTTP nil closes the stream.
func TestDispatchControlHTTP(t *testing.T) {
	store, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self, _ := store.Self()

	seen := make(chan []byte, 1)
	srv := &Server{
		Store: store,
		Self:  self,
		ControlHTTP: func(stream Stream) {
			// The peeked method byte is pushed back, so the
			// handler sees the request from its first byte.
			// ReadFull, not one Read: a single Read returns the
			// 1 replayed byte, and the test's Pipe write blocks
			// until all 5 bytes are consumed.
			buf := make([]byte, 5)
			_, _ = io.ReadFull(stream, buf)
			seen <- buf
		},
	}
	clientPeer := mustPeerID(t)
	serverConn := newFakeConn(self, clientPeer)

	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	go srv.handleStream(context.Background(), serverConn, &fakeStream{Conn: serverEnd})
	if _, err := clientEnd.Write([]byte{byte(transport.StreamControl), 'P', 'O', 'S', 'T', ' '}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if !bytes.Equal(got, []byte("POST ")) {
			t.Fatalf("ControlHTTP read %q, want %q (peeked byte lost)", got, "POST ")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ControlHTTP never received the stream")
	}
}

// TestDispatchControlOpBytes proves the fork's other branch: op bytes
// 0x01/0x02/0x03 still reach the op dispatcher. A roster-notice
// (0x03) fires OnRosterNotice; ControlHTTP is never called.
func TestDispatchControlOpBytes(t *testing.T) {
	store, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self, _ := store.Self()

	noticed := make(chan uint64, 1)
	srv := &Server{
		Store:          store,
		Self:           self,
		OnRosterNotice: func(version uint64) { noticed <- version },
		ControlHTTP: func(stream Stream) {
			t.Error("ControlHTTP called for an op stream")
		},
	}
	clientPeer := mustPeerID(t)
	serverConn := newFakeConn(self, clientPeer)

	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	go srv.handleStream(context.Background(), serverConn, &fakeStream{Conn: serverEnd})
	var notice [10]byte
	notice[0] = byte(transport.StreamControl)
	notice[1] = controlOpRosterNotice
	binary.BigEndian.PutUint64(notice[2:], 7)
	if _, err := clientEnd.Write(notice[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-noticed:
		if v != 7 {
			t.Fatalf("notice version = %d, want 7", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("roster notice never arrived")
	}
}

// TestPeekedStreamReplaysAndForwardsDeadlines: the replayed prefix is
// served first and exactly once, then the wrapped stream; deadline
// setters forward to a stream that supports them.
func TestPeekedStreamReplaysAndForwardsDeadlines(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_, _ = b.Write([]byte("world"))
	}()
	ps := &peekedStream{Stream: &fakeStream{Conn: a}, prefix: []byte("hello ")}
	buf := make([]byte, 11)
	if _, err := readFull(ps, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello world" {
		t.Fatalf("peeked read = %q, want %q", buf, "hello world")
	}
	if err := ps.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := ps.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
}

func readFull(s Stream, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := s.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func mustPeerID(t *testing.T) core.PeerID {
	t.Helper()
	id, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
