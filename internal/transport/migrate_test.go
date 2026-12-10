package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Migration tests need real UDP. The sandbox blocks UDP at the OS level
// (sendto EPERM, even loopback), so these tests skip there and run on
// real machines (xc/NU/racknerd) — the same split the SPK-1 spike used.
// A skip is honest: it says "could not run here", never "passed".
func requireRealUDP(t *testing.T) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("real UDP unavailable in this environment (%v); run on xc/NU", err)
	}
	_ = pc.Close()
	// A bound socket is not proof packets flow: the sandbox binds fine
	// and fails on send. Probe with one real packet.
	a, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("real UDP unavailable (%v)", err)
	}
	defer a.Close()
	b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("real UDP unavailable (%v)", err)
	}
	defer b.Close()
	_ = a.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := a.WriteToUDP([]byte("ping"), b.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Skipf("real UDP send blocked (%v); run on xc/NU", err)
	}
}

func echoConn(t *testing.T, c Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func(st Stream) {
			defer st.Close()
			buf := make([]byte, 1024)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					if _, werr := st.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(st)
	}
}

// TestMigrateSwitchesPathKeepsStream (legacy 10): after AddPath+Probe+
// Switch to a second loopback address, a new stream on the same
// connection still echoes — the session survives the migration — and
// the server sees the client on the new egress address.
func TestMigrateSwitchesPathKeepsStream(t *testing.T) {
	requireRealUDP(t)
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, Version: "0.1.0", DeviceName: "server"})
	if err != nil {
		t.Fatalf("new server transport: %v", err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, Version: "0.1.0", DeviceName: "client"})
	if err != nil {
		t.Fatalf("new client transport: %v", err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	srvAddr := server.Addr()
	accepted := make(chan *quicConn, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err != nil {
			return
		}
		accepted <- c.(*quicConn)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialed, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{srvAddr})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	cliConn := dialed.(*quicConn)
	defer cliConn.Close()
	var srvConn *quicConn
	select {
	case srvConn = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("server accept timed out")
	}
	defer srvConn.Close()
	// Echo loop on the server side.
	go echoConn(t, srvConn)

	ping := func(want string) {
		t.Helper()
		st, err := cliConn.OpenStream(StreamControl)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		defer st.Close()
		_ = st.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := st.Write([]byte(want)); err != nil {
			t.Fatalf("write %q: %v", want, err)
		}
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("read echo %q: %v", want, err)
		}
		if string(buf) != want {
			t.Fatalf("echo = %q, want %q", buf, want)
		}
	}

	ping("ping-1")
	// Migrate to a second loopback address (127.0.0.2, port 0).
	newLocal := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 2}), 0)
	bound, err := cliConn.Migrate(ctx, newLocal)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if bound.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 2}) {
		t.Fatalf("Migrate bound %s, want 127.0.0.2:*", bound)
	}
	// quic-go applies the switch in the connection run loop
	// (ShouldSwitchPath), so the new path becomes visible
	// asynchronously: poll until the server sees the client on the
	// new egress (the SPK-1 ground truth), instead of asserting
	// immediately after Switch returns.
	// NOTE (I5-A2, review (a)): do NOT poll cliConn.LocalAddr()
	// here. quic-go's Conn.LocalAddr() reads c.conn with no lock
	// while switchToNewPath reassigns it in the run loop, so
	// polling it across the switch window is a data race inside
	// quic-go (v0.54.0 connection.go:2639 vs :791; v0.66.0 same
	// pattern, so upgrading would not fix it). The server side
	// never switches paths — c.conn is only reassigned in
	// switchToNewPath — so its RemoteAddr is race-free and is the
	// ground truth for "migration visible".
	deadline := time.Now().Add(5 * time.Second)
	for {
		peerSeen := srvConn.RemoteAddr().String()
		if strings.HasPrefix(peerSeen, "127.0.0.2:") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("migration not visible: server sees %s, want 127.0.0.2:*", peerSeen)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The session survives: a new stream on the SAME connection echoes.
	ping("ping-2")
}

// TestMigrateFailureLeavesConnectionUsable: a migration that cannot
// validate (unroutable egress) fails, and the connection keeps working
// on its old path.
func TestMigrateFailureLeavesConnectionUsable(t *testing.T) {
	requireRealUDP(t)
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, Version: "0.1.0"})
	if err != nil {
		t.Fatalf("new server transport: %v", err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, Version: "0.1.0"})
	if err != nil {
		t.Fatalf("new client transport: %v", err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	accepted := make(chan *quicConn, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err == nil {
			accepted <- c.(*quicConn)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialed, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{server.Addr()})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	cliConn := dialed.(*quicConn)
	defer cliConn.Close()
	var srvConn *quicConn
	select {
	case srvConn = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("server accept timed out")
	}
	defer srvConn.Close()
	go echoConn(t, srvConn)

	// 192.0.2.0/24 is TEST-NET: bind succeeds, but no route back to the
	// server exists, so Probe must time out and Migrate must fail.
	// (If this environment routes it anyway, the test still proves the
	// connection stays usable — it only asserts usability, not failure.)
	mctx, mcancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer mcancel()
	_, merr := cliConn.Migrate(mctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), 0))
	if merr == nil {
		t.Logf("Migrate to TEST-NET unexpectedly succeeded; asserting usability only")
	} else if !errors.Is(merr, context.DeadlineExceeded) && !strings.Contains(merr.Error(), "probe") && !strings.Contains(merr.Error(), "Probe") {
		t.Logf("Migrate failed as expected with: %v", merr)
	}
	// Either way the connection must still carry a stream.
	st, err := cliConn.OpenStream(StreamControl)
	if err != nil {
		t.Fatalf("open stream after failed migration: %v", err)
	}
	defer st.Close()
	_ = st.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := st.Write([]byte("still-alive")); err != nil {
		t.Fatalf("write after failed migration: %v", err)
	}
	buf := make([]byte, len("still-alive"))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("read echo after failed migration: %v", err)
	}
}

// TestMigrateCloseRaceNoLeak (review M3附带, fix-i4-review1): Close
// racing Migrate must never leak a migration transport. The window
// (Switch returns, then the append under c.mu) is microseconds, so no
// single run can force the interleaving — instead the test asserts
// the post-condition invariant over 20 iterations: after both
// Migrate and Close have returned, extraTransports must be empty.
// The old code could leave exactly one entry behind when Close's
// drain ran between Switch and the append (the drain had already
// passed, the append still recorded the transport, and nothing ever
// closed it); the re-check under c.mu makes the invariant hold on
// every run. A Migrate that reports success means the transport was
// recorded before Close drained it; one that reports "closed during
// migration" closed the triple itself.
func TestMigrateCloseRaceNoLeak(t *testing.T) {
	requireRealUDP(t)
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, Version: "0.1.0", DeviceName: "server"})
	if err != nil {
		t.Fatalf("new server transport: %v", err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, Version: "0.1.0", DeviceName: "client"})
	if err != nil {
		t.Fatalf("new client transport: %v", err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	srvAddr := server.Addr()

	for i := 0; i < 20; i++ {
		accepted := make(chan *quicConn, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			c, err := server.Accept(ctx)
			if err == nil {
				accepted <- c.(*quicConn)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		dialed, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{srvAddr})
		cancel()
		if err != nil {
			t.Fatalf("iteration %d: client dial: %v", i, err)
		}
		cliConn := dialed.(*quicConn)
		var srvConn *quicConn
		select {
		case srvConn = <-accepted:
		case <-time.After(10 * time.Second):
			t.Fatalf("iteration %d: server accept timed out", i)
		}
		defer srvConn.Close()

		// Migrate and Close concurrently; the close fires at a
		// staggered delay so the two interleave differently each
		// iteration (probe takes ~ms, so a 0–3ms close usually
		// lands mid-migration).
		migrateDone := make(chan error, 1)
		go func() {
			mctx, mcancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer mcancel()
			_, merr := cliConn.Migrate(mctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 2}), 0))
			migrateDone <- merr
		}()
		time.Sleep(time.Duration(i%4) * time.Millisecond)
		_ = cliConn.Close()
		merr := <-migrateDone
		if merr != nil && !strings.Contains(merr.Error(), "closed during migration") && !strings.Contains(merr.Error(), "closed connection") && !strings.Contains(merr.Error(), "probe") {
			t.Fatalf("iteration %d: unexpected Migrate error: %v", i, merr)
		}
		cliConn.mu.Lock()
		leaked := len(cliConn.extraTransports)
		cliConn.mu.Unlock()
		if leaked != 0 {
			t.Fatalf("iteration %d: %d migration transport(s) left after Close (leaked)", i, leaked)
		}
	}
}

// TestMigratePeerCloseDuringProbeNoPanic (I5 A1, known limitation
// (b)): the peer closes while a probe is in flight. Probe never
// watches the connection — it returns only on validation, abandon, or
// its own timeout — so if the peer close runs the connection run loop
// to completion while a PATH_CHALLENGE is still pending, the failure
// branch's path.Close() panics in quic-go v0.54.0 ("connection ID
// manager is closed"). Migrate must never let that panic escape.
//
// What this test pins down is the liveness property: Migrate returns
// (never hangs, never panics) when the peer dies mid-probe. No single
// outcome is asserted — success is legitimate if validation won, a
// probe error is legitimate if the challenge never went out, and
// "closed during migration" is the contained-panic outcome — because
// the interleaving is timing-dependent.
//
// Honest scope note: on loopback this test NEVER enters the panic
// window, so it cannot prove the recover works. Measured on xc:
// close-first 0/10 panics, immediate-close 0/10, and a delay sweep
// (0/1/2/5/10/50ms, 3 reps each) flips straight from "probe timeout"
// at 0ms to "migration succeeded" at >=1ms — the run loop's
// receive-before-send ordering plus the sub-millisecond loopback RTT
// leave no room between "challenge never sent" and "validation won".
// The panic itself was reproduced, and the recover verified, in a
// cross-machine experiment (xc client -> NU server over the mesh,
// ~10ms RTT, 2ms stagger between the "go" signal and Migrate):
// pre-fix it panics with "connection ID manager is closed", post-fix
// it returns "connection closed during migration" (2/2 runs). See
// I5-fix-a1.md for the full evidence. This test stays as the
// loopback liveness guard for the same scenario; it is not claimed
// to be the panic repro.
func TestMigratePeerCloseDuringProbeNoPanic(t *testing.T) {
	requireRealUDP(t)
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, Version: "0.1.0", DeviceName: "server"})
	if err != nil {
		t.Fatalf("new server transport: %v", err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, Version: "0.1.0", DeviceName: "client"})
	if err != nil {
		t.Fatalf("new client transport: %v", err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	srvAddr := server.Addr()
	accepted := make(chan *quicConn, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err == nil {
			accepted <- c.(*quicConn)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialed, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{srvAddr})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	cliConn := dialed.(*quicConn)
	defer cliConn.Close()
	var srvConn *quicConn
	select {
	case srvConn = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("server accept timed out")
	}

	// Migrate first, then kill the peer immediately: the close races
	// the probe's validation round trip.
	migrateDone := make(chan error, 1)
	go func() {
		mctx, mcancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer mcancel()
		_, merr := cliConn.Migrate(mctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 2}), 0))
		migrateDone <- merr
	}()
	_ = srvConn.Close()
	select {
	case merr := <-migrateDone:
		// Any outcome is a legitimate interleaving (see above);
		// the assertion is that Migrate returned at all — a
		// panic in the failure branch would fail the test here.
		t.Logf("Migrate with peer closed mid-probe: err=%v", merr)
	case <-time.After(20 * time.Second):
		t.Fatal("Migrate did not return after peer closed during probe")
	}
}

// TestMigrateProbeFailureCloseRaceNoPanic (I5 A1, N2): local Close
// racing a failing Probe must never panic and never leak a migration
// transport. The probe is failed fast by cancelling the caller's ctx
// (Probe returns on ctx done), while Close fires at a staggered delay
// so it lands at different points relative to the failure branch on
// each iteration — before the closed re-check, between the check and
// the path close, or after it. Like TestMigrateCloseRaceNoLeak this
// asserts the post-condition invariant over 20 iterations (no single
// run can force the interleaving); the panic-with-pending-challenge
// case itself is covered by TestMigratePeerCloseDuringProbeNoPanic,
// which enters the same path.Close() call with the connection already
// dead (probabilistically — see its comment).
func TestMigrateProbeFailureCloseRaceNoPanic(t *testing.T) {
	requireRealUDP(t)
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, Version: "0.1.0", DeviceName: "server"})
	if err != nil {
		t.Fatalf("new server transport: %v", err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, Version: "0.1.0", DeviceName: "client"})
	if err != nil {
		t.Fatalf("new client transport: %v", err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	srvAddr := server.Addr()

	for i := 0; i < 20; i++ {
		accepted := make(chan *quicConn, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			c, err := server.Accept(ctx)
			if err == nil {
				accepted <- c.(*quicConn)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		dialed, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{srvAddr})
		cancel()
		if err != nil {
			t.Fatalf("iteration %d: client dial: %v", i, err)
		}
		cliConn := dialed.(*quicConn)
		var srvConn *quicConn
		select {
		case srvConn = <-accepted:
		case <-time.After(10 * time.Second):
			t.Fatalf("iteration %d: server accept timed out", i)
		}
		defer srvConn.Close()

		// The probe is failed fast by a pre-cancelled caller ctx
		// (Probe returns on ctx done), so validation can never win
		// the race; Close fires at a staggered delay so it lands at
		// different points relative to the failure branch. The
		// egress is a valid loopback address (TEST-NET does not bind
		// on xc) — the cancel, not the address, is what fails the
		// probe. The panic-with-pending-challenge case is covered by
		// TestMigratePeerCloseDuringProbeNoPanic; this test covers
		// the local-Close interleaving itself.
		mctx, mcancel := context.WithCancel(context.Background())
		mcancel()
		migrateDone := make(chan error, 1)
		go func() {
			_, merr := cliConn.Migrate(mctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 2}), 0))
			migrateDone <- merr
		}()
		time.Sleep(time.Duration(i%4) * time.Millisecond)
		_ = cliConn.Close()
		merr := <-migrateDone
		if merr == nil {
			t.Fatalf("iteration %d: Migrate with cancelled ctx succeeded, want an error", i)
		}
		// "closed connection" is the entry guard firing when Close
		// landed before Migrate's goroutine even started (iteration
		// 0, zero sleep) — a legitimate outcome of the race, same
		// as TestMigrateCloseRaceNoLeak accepts it.
		if !strings.Contains(merr.Error(), "closed during migration") &&
			!strings.Contains(merr.Error(), "closed connection") &&
			!strings.Contains(merr.Error(), "probe") &&
			!strings.Contains(merr.Error(), "canceled") {
			t.Fatalf("iteration %d: unexpected Migrate error: %v", i, merr)
		}
		cliConn.mu.Lock()
		leaked := len(cliConn.extraTransports)
		cliConn.mu.Unlock()
		if leaked != 0 {
			t.Fatalf("iteration %d: %d migration transport(s) left after failed Migrate + Close (leaked)", i, leaked)
		}
	}
}
