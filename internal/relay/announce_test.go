package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
)

// Address re-advertisement tests (I4 m5-rules, the :4433/:14533 fix):
// a daemon that listens on a different port than init/join recorded
// must get its roster entry corrected at start, or every cross-device
// dial goes to the recorded (dead) port.

func managerEntry(t *testing.T, store *memStore, peer core.PeerID) core.Device {
	t.Helper()
	roster, err := store.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	for _, d := range roster {
		if d.PeerID == peer {
			return d
		}
	}
	t.Fatalf("peer %x not in roster", peer)
	return core.Device{}
}

func TestAnnounceUpdatesRosterEntry(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	before := n.managerVersion(t) // 3: manager + A + B joined

	// Member A moves its daemon from :14501 to :14601 and announces.
	want := []netip.AddrPort{mustAddr("127.0.0.1:14601")}
	version, err := AnnounceAddrs(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, n.memberATr.self, n.memberATr.priv)
	if err != nil {
		t.Fatalf("AnnounceAddrs: %v", err)
	}
	if version != before+1 {
		t.Fatalf("announce version = %d, want %d", version, before+1)
	}
	if got := managerEntry(t, n.mgrStore, n.memberATr.self); !addrsEqual(got.Addrs, want) {
		t.Fatalf("manager entry for A = %v, want %v", got.Addrs, want)
	}
	if got := n.managerVersion(t); got != before+1 {
		t.Fatalf("manager version = %d, want %d", got, before+1)
	}
}

func TestAnnounceNoOpWhenUnchanged(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	before := n.managerVersion(t)

	// Announcing the addresses the roster already holds changes
	// nothing: no write, no version bump.
	version, err := AnnounceAddrs(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, []netip.AddrPort{n.memberAAddr}, n.memberATr.self, n.memberATr.priv)
	if err != nil {
		t.Fatalf("AnnounceAddrs: %v", err)
	}
	if version != before {
		t.Fatalf("announce version = %d, want unchanged %d", version, before)
	}
}

func TestAnnounceRejectsForgedSignature(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	before := n.managerVersion(t)

	// A announces, but signs with B's key: the manager verifies
	// against A's PeerID (its public key) and must refuse.
	want := []netip.AddrPort{mustAddr("127.0.0.1:14601")}
	if _, err := AnnounceAddrs(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, n.memberATr.self, n.memberBTr.priv); err == nil {
		t.Fatal("AnnounceAddrs with a forged signature succeeded, want refusal")
	}
	if got := n.managerVersion(t); got != before {
		t.Fatalf("manager version = %d, want unchanged %d", got, before)
	}
	if got := managerEntry(t, n.mgrStore, n.memberATr.self); !addrsEqual(got.Addrs, []netip.AddrPort{n.memberAAddr}) {
		t.Fatalf("manager entry for A changed to %v after a refused announce", got.Addrs)
	}
}

func TestAnnounceRejectsOtherPeer(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()

	// A opens the stream but the frame names B (signed by B's own
	// key, so the signature itself is valid): the handler must still
	// refuse, because the frame's PeerID is not the authenticated peer.
	addrs := []netip.AddrPort{mustAddr("127.0.0.1:14602")}
	var frame bytes.Buffer
	frame.Write(n.memberBTr.self[:])
	var tmp [binary.MaxVarintLen64]byte
	m := binary.PutUvarint(tmp[:], uint64(len(addrs)))
	frame.Write(tmp[:m])
	for _, a := range addrs {
		s := a.String()
		m := binary.PutUvarint(tmp[:], uint64(len(s)))
		frame.Write(tmp[:m])
		frame.WriteString(s)
	}
	frame.Write(ed25519.Sign(n.memberBTr.priv, AnnounceSigningBytes(n.memberBTr.self, addrs)))

	conn, err := n.memberATr.Dial(ctx, n.mgrTr.self, []netip.AddrPort{n.mgrAddr})
	if err != nil {
		t.Fatalf("dial manager: %v", err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	if err := writeControlOp(stream, controlOpAnnounceAddrs); err != nil {
		t.Fatalf("write op: %v", err)
	}
	if err := WriteRawFrame(stream, frame.Bytes()); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	if _, err := ReadStatusFrame(stream); err == nil {
		t.Fatal("announce for another peer succeeded, want refusal")
	}
	clearReadDeadline(stream)
	if got := managerEntry(t, n.mgrStore, n.memberBTr.self); !addrsEqual(got.Addrs, []netip.AddrPort{n.memberBAddr}) {
		t.Fatalf("manager entry for B changed to %v after a refused announce", got.Addrs)
	}
}

func TestAnnounceRejectsNonMember(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()

	// A stranger (never joined) announces its own addresses with a
	// valid signature for its own key: membership must refuse it.
	stranger := newFakeTransport(t, n.hub)
	if err := stranger.Listen(mustAddr("127.0.0.1:14509")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stranger.Close() })
	want := []netip.AddrPort{mustAddr("127.0.0.1:14509")}
	if _, err := AnnounceAddrs(ctx, stranger, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, stranger.self, stranger.priv); err == nil {
		t.Fatal("AnnounceAddrs from a non-member succeeded, want refusal")
	}
}

func TestAnnounceRejectsMalformedFrame(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()

	// A truncated frame (PeerID only, no count/signature) must be a
	// format error, never a panic.
	conn, err := n.memberATr.Dial(ctx, n.mgrTr.self, []netip.AddrPort{n.mgrAddr})
	if err != nil {
		t.Fatalf("dial manager: %v", err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	if err := writeControlOp(stream, controlOpAnnounceAddrs); err != nil {
		t.Fatalf("write op: %v", err)
	}
	if err := WriteRawFrame(stream, n.memberATr.self[:]); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	if _, err := ReadStatusFrame(stream); err == nil {
		t.Fatal("malformed announce succeeded, want refusal")
	}
	clearReadDeadline(stream)
}

func TestRefreshOwnEntry(t *testing.T) {
	n := setupSyncNet(t)
	before := n.managerVersion(t) // 3

	// The manager moves its own daemon to a new port: its entry is
	// rewritten and the version bumps.
	want := []netip.AddrPort{mustAddr("127.0.0.1:14600")}
	changed, version, err := RefreshOwnEntry(n.mgrStore, n.mgrTr.self, want)
	if err != nil {
		t.Fatalf("RefreshOwnEntry: %v", err)
	}
	if !changed || version != before+1 {
		t.Fatalf("RefreshOwnEntry = changed=%v version=%d, want changed=true version=%d", changed, version, before+1)
	}
	if got := managerEntry(t, n.mgrStore, n.mgrTr.self); !addrsEqual(got.Addrs, want) {
		t.Fatalf("manager own entry = %v, want %v", got.Addrs, want)
	}
	// Repeating with the same addresses is a no-op.
	changed, version, err = RefreshOwnEntry(n.mgrStore, n.mgrTr.self, want)
	if err != nil || changed || version != before+1 {
		t.Fatalf("second RefreshOwnEntry = changed=%v version=%d err=%v, want changed=false version=%d", changed, version, err, before+1)
	}
	// A member store has no root key: no-op, not an error.
	changed, version, err = RefreshOwnEntry(n.memberAStore, n.memberATr.self, want)
	if err != nil || changed || version != 0 {
		t.Fatalf("member RefreshOwnEntry = changed=%v version=%d err=%v, want a silent no-op", changed, version, err)
	}
}

func TestResolveManagerAddrsMerges(t *testing.T) {
	n := setupSyncNet(t)
	// The roster's manager entry holds the stale :4433 address; the
	// recorded manager addresses hold the --via address that worked
	// at join time. Both must be dial candidates: the stale roster
	// must not shadow the working address.
	stale := mustAddr("10.144.144.4:4433")
	setAddrs(t, n.memberAStore, n.mgrTr.self, []netip.AddrPort{stale})
	if err := n.memberAStore.SetManager(n.mgrTr.self, []netip.AddrPort{mustAddr("10.144.144.4:14533"), stale}); err != nil {
		t.Fatalf("SetManager: %v", err)
	}
	rec, err := n.memberAStore.Manager()
	if err != nil {
		t.Fatalf("Manager: %v", err)
	}
	got := ResolveManagerAddrs(n.memberAStore, rec)
	want := []netip.AddrPort{stale, mustAddr("10.144.144.4:14533")}
	if !addrsEqual(got, want) || len(got) != 2 {
		t.Fatalf("ResolveManagerAddrs = %v, want %v (deduped, roster first)", got, want)
	}
}

func TestSyncerAnnouncesAfterPull(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()

	// Member A is stale (version 2); its daemon now listens on
	// :14601, not the :14501 join-time address. The syncer pulls,
	// then announces: the manager updates A, and the next pull
	// brings the corrected roster back.
	syncer := &Syncer{
		Transport:      n.memberATr,
		Store:          n.memberAStore,
		Self:           n.memberATr.self,
		AdvertiseAddrs: []netip.AddrPort{mustAddr("127.0.0.1:14601")},
		SelfKey:        n.memberATr.priv,
	}
	syncer.SyncOnce(ctx)
	if got := managerEntry(t, n.mgrStore, n.memberATr.self); !addrsEqual(got.Addrs, []netip.AddrPort{mustAddr("127.0.0.1:14601")}) {
		t.Fatalf("manager entry for A after sync = %v, want :14601", got.Addrs)
	}
	syncer.SyncOnce(ctx)
	roster, err := n.memberAStore.Roster()
	if err != nil {
		t.Fatalf("member Roster: %v", err)
	}
	for _, d := range roster {
		if d.PeerID == n.memberATr.self && !addrsEqual(d.Addrs, []netip.AddrPort{mustAddr("127.0.0.1:14601")}) {
			t.Fatalf("member local entry for self after second pull = %v, want :14601", d.Addrs)
		}
	}
}
