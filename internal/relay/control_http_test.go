package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
// mustSelf returns a fresh self identity (PeerID + private key) for
// building a memStore-based roster in dispatch tests.
func mustSelf(t *testing.T) (core.PeerID, ed25519.PrivateKey) {
	t.Helper()
	id, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return id, priv
}

func TestDispatchControlHTTP(t *testing.T) {
	self, priv := mustSelf(t)
	root := newRootKey(t)
	clientPeer := mustPeerID(t)
	store := rosterStore(t, self, priv, root,
		core.Device{PeerID: self, Name: "self", Version: Version, LastSeen: time.Now(), Online: true},
		core.Device{PeerID: clientPeer, Name: "client", Version: Version, LastSeen: time.Now(), Online: true},
	)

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

// TestDispatchControlHTTPRefusesNonMember (B1): an HTTP control stream
// from a stranger never reaches ControlHTTP, and the stream closes.
func TestDispatchControlHTTPRefusesNonMember(t *testing.T) {
	self, priv := mustSelf(t)
	root := newRootKey(t)
	clientPeer := mustPeerID(t)
	// The roster holds self only: the client peer is a stranger.
	store := rosterStore(t, self, priv, root,
		core.Device{PeerID: self, Name: "self", Version: Version, LastSeen: time.Now(), Online: true},
	)

	called := make(chan struct{}, 1)
	srv := &Server{
		Store: store,
		Self:  self,
		ControlHTTP: func(stream Stream) {
			called <- struct{}{}
		},
	}
	serverConn := newFakeConn(self, clientPeer)

	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	go srv.handleStream(context.Background(), serverConn, &fakeStream{Conn: serverEnd})
	// The write may fail outright (the server closes the stream on
	// refusal): either way ControlHTTP must not run.
	_, _ = clientEnd.Write([]byte{byte(transport.StreamControl), 'P', 'O', 'S', 'T', ' '})
	select {
	case <-called:
		t.Fatal("ControlHTTP was called for a non-member")
	case <-time.After(500 * time.Millisecond):
	}
	_ = clientEnd.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := clientEnd.Read(buf); err == nil {
		t.Fatal("non-member HTTP stream stayed open and delivered a byte")
	}
}

// TestDispatchControlOpBytes proves the fork's other branch: op bytes
// 0x01/0x02/0x03 still reach the op dispatcher. A roster-notice
// (0x03) fires OnRosterNotice; ControlHTTP is never called. The
// sender is a roster member: a non-member notice is refused (Mn1,
// covered at the Server level by
// TestQUICBridgeRosterNoticeRefusesNonMember).
func TestDispatchControlOpBytes(t *testing.T) {
	self, priv := mustSelf(t)
	root := newRootKey(t)
	clientPeer := mustPeerID(t)
	store := rosterStore(t, self, priv, root,
		core.Device{PeerID: self, Name: "self", Version: Version, LastSeen: time.Now(), Online: true},
		core.Device{PeerID: clientPeer, Name: "client", Version: Version, LastSeen: time.Now(), Online: true},
	)

	noticed := make(chan uint64, 1)
	srv := &Server{
		Store:          store,
		Self:           self,
		OnRosterNotice: func(version uint64) { noticed <- version },
		ControlHTTP: func(stream Stream) {
			t.Error("ControlHTTP called for an op stream")
		},
	}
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
