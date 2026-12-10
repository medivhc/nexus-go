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
	// I5-E2, m4: the announce refreshes the per-address stamps —
	// the new address is stamped with this announcement (LastSeen
	// ~now), so the manager's prune can tell it is live.
	if got := managerEntry(t, n.mgrStore, n.memberATr.self); got.AddrStamps == nil {
		t.Fatal("manager entry for A has no AddrStamps after announce")
	} else if stamp, ok := got.AddrStamps[want[0]]; !ok || time.Since(stamp.LastSeen) > time.Minute {
		t.Fatalf("manager entry stamp for %v = %+v, want LastSeen ~now", want[0], stamp)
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
	changed, version, err := RefreshOwnEntry(n.mgrStore, n.mgrTr.self, want, SelfDesc{Version: Version, Caps: DefaultCaps()})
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
	changed, version, err = RefreshOwnEntry(n.mgrStore, n.mgrTr.self, want, SelfDesc{Version: Version, Caps: DefaultCaps()})
	if err != nil || changed || version != before+1 {
		t.Fatalf("second RefreshOwnEntry = changed=%v version=%d err=%v, want changed=false version=%d", changed, version, err, before+1)
	}
	// A member store has no root key: no-op, not an error.
	changed, version, err = RefreshOwnEntry(n.memberAStore, n.memberATr.self, want, SelfDesc{Version: Version, Caps: DefaultCaps()})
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

// --- self-description announce (op 0x0A, R148) and v1/v2
// compatibility (R65, I5-C3) ---

// TestAnnounceSelfUpdatesRosterEntry: a new member's self-description
// announce updates version, caps and machine id on the new manager,
// and re-announcing the same description is a no-op (no version bump).
func TestAnnounceSelfUpdatesRosterEntry(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	before := n.managerVersion(t)

	desc := SelfDesc{
		Version:   "0.2.0",
		MachineID: "machine-a",
		Caps:      map[string]string{"terminal": "1", "service": "1", "exit": "0", "files": "0"},
	}
	want := []netip.AddrPort{mustAddr("127.0.0.1:14601")}
	version, err := AnnounceSelf(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, desc, n.memberATr.self, n.memberATr.priv)
	if err != nil {
		t.Fatalf("AnnounceSelf: %v", err)
	}
	if version != before+1 {
		t.Fatalf("announce version = %d, want %d", version, before+1)
	}
	got := managerEntry(t, n.mgrStore, n.memberATr.self)
	if !addrsEqual(got.Addrs, want) {
		t.Fatalf("manager entry addrs = %v, want %v", got.Addrs, want)
	}
	if got.Version != "0.2.0" || got.MachineID != "machine-a" {
		t.Fatalf("manager entry version/machine = %q/%q, want 0.2.0/machine-a", got.Version, got.MachineID)
	}
	if got.Caps["exit"] != "0" || got.Caps["terminal"] != "1" {
		t.Fatalf("manager entry caps = %v, want exit=0 terminal=1", got.Caps)
	}
	// Same description again: no write, no version bump.
	version, err = AnnounceSelf(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, desc, n.memberATr.self, n.memberATr.priv)
	if err != nil {
		t.Fatalf("AnnounceSelf again: %v", err)
	}
	if version != before+1 {
		t.Fatalf("repeat announce version = %d, want unchanged %d", version, before+1)
	}
}

// TestAnnounceSelfRejectsForgedSignature: a self-description signed
// with another member's key is refused and the roster is untouched.
func TestAnnounceSelfRejectsForgedSignature(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	before := n.managerVersion(t)

	desc := SelfDesc{Version: "9.9.9", MachineID: "machine-evil", Caps: map[string]string{"exit": "1"}}
	want := []netip.AddrPort{mustAddr("127.0.0.1:14601")}
	if _, err := AnnounceSelf(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, desc, n.memberATr.self, n.memberBTr.priv); err == nil {
		t.Fatal("AnnounceSelf with a forged signature succeeded, want refusal")
	}
	if got := n.managerVersion(t); got != before {
		t.Fatalf("manager version = %d, want unchanged %d", got, before)
	}
	if got := managerEntry(t, n.mgrStore, n.memberATr.self); got.Version == "9.9.9" || got.MachineID == "machine-evil" {
		t.Fatalf("manager entry changed after a refused announce: %+v", got)
	}
}

// TestAnnounceV1AcceptedByNewManager: an old member (op 0x09,
// addresses only) is accepted by the new manager: the addresses
// update, and the version/caps/machine it never sent stay exactly
// as the join recorded them — the manager never invents a
// self-description for a peer that did not send one.
func TestAnnounceV1AcceptedByNewManager(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	before := n.managerVersion(t)
	joinEntry := managerEntry(t, n.mgrStore, n.memberATr.self)

	want := []netip.AddrPort{mustAddr("127.0.0.1:14601")}
	version, err := AnnounceAddrs(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, want, n.memberATr.self, n.memberATr.priv)
	if err != nil {
		t.Fatalf("AnnounceAddrs: %v", err)
	}
	if version != before+1 {
		t.Fatalf("announce version = %d, want %d", version, before+1)
	}
	got := managerEntry(t, n.mgrStore, n.memberATr.self)
	if !addrsEqual(got.Addrs, want) {
		t.Fatalf("manager entry addrs = %v, want %v", got.Addrs, want)
	}
	if got.Version != joinEntry.Version || got.MachineID != joinEntry.MachineID {
		t.Fatalf("v1 announce changed version/machine: %q/%q (join had %q/%q)", got.Version, got.MachineID, joinEntry.Version, joinEntry.MachineID)
	}
}

// serveV1Manager serves join (0x01) and address announce (0x09)
// only, closing any other control op without answering — the
// behaviour of a pre-I5 manager that has never heard of op 0x0A.
// It is the old side of the R65 rolling-upgrade test: a new member
// must fall back to 0x09 against it and still converge on addresses.
func serveV1Manager(t *testing.T, ctx context.Context, tr *fakeTransport, store *memStore, codes *memCodeBook) {
	t.Helper()
	joinH := &JoinHandler{Store: store, Verifier: codes}
	announceH := &AddrAnnounceHandler{Store: store}
	go func() {
		for {
			conn, err := tr.Accept(ctx)
			if err != nil {
				return
			}
			go func(conn Conn) {
				defer conn.Close()
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func(stream Stream) {
						defer stream.Close()
						setReadDeadline(stream, time.Now().Add(joinReadTimeout))
						kind, err := ReadKind(stream)
						clearReadDeadline(stream)
						if err != nil {
							return
						}
						if transport.StreamKind(kind) != transport.StreamControl {
							return
						}
						peer, err := conn.PeerID()
						if err != nil {
							return
						}
						setReadDeadline(stream, time.Now().Add(joinReadTimeout))
						op, err := ReadKind(stream)
						clearReadDeadline(stream)
						if err != nil {
							return
						}
						switch op {
						case controlOpJoin:
							_ = joinH.HandleAs(ctx, peer, stream)
						case controlOpAnnounceAddrs:
							_ = announceH.HandleAs(ctx, peer, stream)
						default:
							// Unknown op (0x0A included): close
							// without answering, as the old manager
							// does — the member's fallback then
							// retries with 0x09.
						}
					}(stream)
				}
			}(conn)
		}
	}()
}

// TestAnnounceSelfFallsBackToV1Manager: a new member announcing to
// a v1-only manager falls back to the addresses-only announce: the
// call reports selfDesc=false, the addresses still converge, and
// the version/caps/machine stay at their join-time values (the
// self-description waits until the manager upgrades).
func TestAnnounceSelfFallsBackToV1Manager(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := newFakeHub()
	root := newRootKey(t)

	mgrTr := newFakeTransport(t, hub)
	mgrAddr := mustAddr("127.0.0.1:14500")
	if err := mgrTr.Listen(mgrAddr); err != nil {
		t.Fatal(err)
	}
	mgrStore := newMemStore(mgrTr.self, mgrTr.priv, root)
	mgrDev := core.Device{PeerID: mgrTr.self, Name: "manager", Addrs: []netip.AddrPort{mgrAddr}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	sig, err := SignRosterEntry(root, mgrDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrStore.AddDevice(mgrDev, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()
	codes.Issue("AAAAAA-AAAAAA", 10*time.Minute)
	serveV1Manager(t, ctx, mgrTr, mgrStore, codes)

	memberTr := newFakeTransport(t, hub)
	memberAddr := mustAddr("127.0.0.1:14501")
	if err := memberTr.Listen(memberAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := Join(ctx, memberTr, []netip.AddrPort{mgrAddr}, "AAAAAA-AAAAAA", "member-a", []string{memberAddr.String()}, memberTr.self); err != nil {
		t.Fatalf("join against v1 manager: %v", err)
	}
	joinEntry := managerEntry(t, mgrStore, memberTr.self)

	desc := SelfDesc{
		Version:   "0.2.0",
		MachineID: "machine-a",
		Caps:      map[string]string{"terminal": "1", "exit": "1"},
	}
	want := []netip.AddrPort{mustAddr("127.0.0.1:14601")}
	version, selfDesc, err := AnnounceSelfOrAddrs(ctx, memberTr, nil, mgrTr.self, []netip.AddrPort{mgrAddr}, want, desc, memberTr.self, memberTr.priv)
	if err != nil {
		t.Fatalf("AnnounceSelfOrAddrs: %v", err)
	}
	if selfDesc {
		t.Fatal("AnnounceSelfOrAddrs reported the self-description landed on a v1 manager, want fallback")
	}
	if version == 0 {
		t.Fatal("fallback announce returned version 0")
	}
	got := managerEntry(t, mgrStore, memberTr.self)
	if !addrsEqual(got.Addrs, want) {
		t.Fatalf("manager entry addrs = %v, want %v", got.Addrs, want)
	}
	if got.Version != joinEntry.Version || got.MachineID != joinEntry.MachineID {
		t.Fatalf("fallback changed version/machine: %q/%q (join had %q/%q)", got.Version, got.MachineID, joinEntry.Version, joinEntry.MachineID)
	}
	if got.Caps["exit"] == "1" {
		t.Fatalf("fallback stored the un-sent exit cap: caps = %v", got.Caps)
	}
}
