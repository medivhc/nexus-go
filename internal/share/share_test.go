package share

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir, "dev-a")
	if err != nil {
		t.Fatal(err)
	}
	// File target must exist.
	root := t.TempDir()
	sh, token, err := st.Create(KindFile, root, 3600, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || !strings.HasPrefix(token, "sh_") {
		t.Fatalf("bad token %q", token)
	}
	if !sh.ReadOnly {
		t.Fatal("shares are read-only by default")
	}
	if got := sh.Status(time.Now()); got != StatusActive {
		t.Fatalf("status = %s, want active", got)
	}
	// Resolve is free and does not consume.
	if _, err := st.Resolve(token); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if _, err := st.Resolve("sh_00000000000000000000000000000000"); !isNotFound(err) {
		t.Fatalf("unknown token: err = %v, want ErrNotFound", err)
	}
	// One use per Use call; the second exhausts max_uses=2.
	if _, err := st.Use(sh.ID); err != nil {
		t.Fatalf("use 1: %v", err)
	}
	if _, err := st.Use(sh.ID); err != nil {
		t.Fatalf("use 2: %v", err)
	}
	if _, err := st.Use(sh.ID); !isNotFound(err) {
		t.Fatalf("use 3: err = %v, want ErrNotFound (exhausted)", err)
	}
	if _, err := st.Resolve(token); !isNotFound(err) {
		t.Fatalf("resolve exhausted: err = %v, want ErrNotFound", err)
	}
	if got := sh.Status(time.Now()); got != StatusExhausted {
		t.Fatalf("status = %s, want exhausted", got)
	}
	// Persistence: a fresh store over the same dir sees the share.
	st2, err := NewStore(dir, "dev-a")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Uses != 2 || got.Status(time.Now()) != StatusExhausted {
		t.Fatalf("reloaded: uses=%d status=%s", got.Uses, got.Status(time.Now()))
	}
	// Revoke: resolve fails, revoke twice fails.
	if err := st2.Revoke(sh.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := st2.Revoke(sh.ID); err == nil {
		t.Fatal("double revoke must fail")
	}
	if _, err := st2.Resolve(token); !isNotFound(err) {
		t.Fatalf("resolve revoked: err = %v, want ErrNotFound", err)
	}
}

func isNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unknown or unusable")
}

// TestStoreKnownUnusable (O1, I5-D6): KnownUnusable separates "the
// owner knows this share is dead" from "no such share here". It is
// true for exhausted, expired, and revoked shares, and false for
// unknown tokens and usable shares. Resolve still answers
// ErrNotFound for all of them — the distinction never leaks to a
// guest as a different error.
func TestStoreKnownUnusable(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir, "dev-a")
	if err != nil {
		t.Fatal(err)
	}
	if st.KnownUnusable("sh_00000000000000000000000000000000") {
		t.Fatal("KnownUnusable(unknown token) = true, want false")
	}
	root := t.TempDir()
	sh, token, err := st.Create(KindFile, root, 3600, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.KnownUnusable(token) {
		t.Fatal("KnownUnusable(active share) = true, want false")
	}
	if _, err := st.Use(sh.ID); err != nil {
		t.Fatalf("use 1: %v", err)
	}
	if !st.KnownUnusable(token) {
		t.Fatal("KnownUnusable(exhausted share) = false, want true")
	}
	if _, err := st.Resolve(token); !isNotFound(err) {
		t.Fatalf("resolve exhausted: err = %v, want ErrNotFound (public answer unchanged)", err)
	}
	if err := st.Revoke(sh.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !st.KnownUnusable(token) {
		t.Fatal("KnownUnusable(revoked share) = false, want true")
	}
	// Expired: a fresh share whose deadline is moved into the past.
	sh2, token2, err := st.Create(KindTCP, "vnc", 3600, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	sh2.ExpiresAt = time.Now().Add(-time.Second)
	if !st.KnownUnusable(token2) {
		t.Fatal("KnownUnusable(expired share) = false, want true")
	}
}

func TestStoreExpiry(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir, "dev-a")
	if err != nil {
		t.Fatal(err)
	}
	sh, token, err := st.Create(KindTCP, "vnc", 3600, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	// Force expiry by moving the stored deadline into the past.
	sh.ExpiresAt = time.Now().Add(-time.Second)
	if got := sh.Status(time.Now()); got != StatusExpired {
		t.Fatalf("status = %s, want expired", got)
	}
	if _, err := st.Resolve(token); !isNotFound(err) {
		t.Fatalf("resolve expired: err = %v, want ErrNotFound", err)
	}
	if _, err := st.Use(sh.ID); !isNotFound(err) {
		t.Fatalf("use expired: err = %v, want ErrNotFound", err)
	}
}

func TestStoreValidation(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir, "dev-a")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ kind, target string }{
		{"bogus", "x"},
		{KindFile, "relative/path"},
		{KindFile, "/nonexistent/path/xyz"},
		{KindTCP, "has space"},
		{KindTerminal, "noslash"},
		{KindTerminal, "/onlysession"},
	}
	for _, c := range cases {
		if _, _, err := st.Create(c.kind, c.target, 0, 0, false); err == nil {
			t.Errorf("Create(%q, %q) must fail", c.kind, c.target)
		}
	}
	if _, _, err := st.Create(KindTerminal, "dev-a/sess-1", 0, 0, true); err != nil {
		t.Fatalf("terminal create: %v", err)
	}
}

func TestGuideTiers(t *testing.T) {
	sh := &Share{Kind: KindTCP, Target: "vnc", Device: "dev-a", ReadOnly: true}
	g := Guide(sh, "sh_abc")
	if !strings.Contains(g.BrowserPath, "sh_abc") || !strings.Contains(g.BrowserPath, "/#/share/") {
		t.Fatalf("browser path = %q", g.BrowserPath)
	}
	if g.ConnectCommand != "nexus connect --share sh_abc" {
		t.Fatalf("connect command = %q", g.ConnectCommand)
	}
	if !strings.Contains(g.NativeHint, "15900") || !strings.Contains(strings.ToLower(g.NativeHint), "read-only") {
		t.Fatalf("VNC native hint = %q", g.NativeHint)
	}
}

// TestIsVNCService (I5-E route B round 2): the VNC gate covers
// auto-discovered "vnc" services and hand-published "desktop-*"
// services alike — the guest /vnc/ws 400 ("share is not a VNC
// share") came from desktop-xc not matching the vnc-only rule.
// The gate (serveVNCWS) and the filter (newSharePump) must agree,
// so both call this one function.
func TestIsVNCService(t *testing.T) {
	cases := []struct {
		target string
		want   bool
	}{
		{"vnc", true},
		{"vnc.xc-pc-linux.internal", true},
		{"vnc.2.xc-pc-linux.internal", true},
		{"desktop", true},
		{"desktop-xc", true},
		{"desktop-xc.xc-pc-linux.internal", true},
		{"desktop.xc-pc-linux.internal", true},
		{"web-xc", false},
		{"web-xc.xc-pc-linux.internal", false},
		{"rdp", false},
		{"rdp.xc-pc-linux.internal", false},
		{"vncx", false},
		{"desktopx", false},
		{"api-xc", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsVNCService(tc.target); got != tc.want {
			t.Errorf("IsVNCService(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

// --- RFB filter ---

// fakeVNCServer drives one side of a handshake against the filter:
// it returns the server bytes for each step, and records what the
// filter forwarded.
func TestRFBFilterHandshakeAndDrop(t *testing.T) {
	f := NewRFBFilter()
	// Client version.
	out, err := f.Client([]byte("RFB 003.008\n"))
	if err != nil || string(out.ToServer) != "RFB 003.008\n" {
		t.Fatalf("version: out=%q err=%v", out.ToServer, err)
	}
	// Server security list: 1 type, None.
	out, err = f.Server([]byte{0x01, 0x01})
	if err != nil || !bytes.Equal(out.ToClient, []byte{0x01, 0x01}) {
		t.Fatalf("seclist: out=%x err=%v", out.ToClient, err)
	}
	// Client selects None.
	out, err = f.Client([]byte{0x01})
	if err != nil || !bytes.Equal(out.ToServer, []byte{0x01}) {
		t.Fatalf("select: out=%x err=%v", out.ToServer, err)
	}
	// Server SecurityResult OK.
	out, err = f.Server([]byte{0x00, 0x00, 0x00, 0x00})
	if err != nil || !bytes.Equal(out.ToClient, []byte{0x00, 0x00, 0x00, 0x00}) {
		t.Fatalf("secresult: out=%x err=%v", out.ToClient, err)
	}
	// ClientInit (shared).
	out, err = f.Client([]byte{0x01})
	if err != nil || !bytes.Equal(out.ToServer, []byte{0x01}) {
		t.Fatalf("clientinit: out=%x err=%v", out.ToServer, err)
	}
	// ServerInit: 20 fixed + 4-byte name len + name (24 bytes
	// before the name, RFC 6143 §7.3.2).
	init := make([]byte, 24)
	binary.BigEndian.PutUint32(init[20:24], 4)
	init = append(init, []byte("test")...)
	out, err = f.Server(init)
	if err != nil || !bytes.Equal(out.ToClient, init) {
		t.Fatalf("serverinit: out len=%d err=%v", len(out.ToClient), err)
	}
	// Typed messages in one chunk: SetPixelFormat (20) + SetEncodings
	// (4+4) + FramebufferUpdateRequest (10) + KeyEvent (8, DROP) +
	// PointerEvent (6, DROP) + ClientCutText (8+5, DROP).
	var msgs []byte
	msgs = append(msgs, make([]byte, 20)...) // type 0
	enc := []byte{0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	msgs = append(msgs, enc...)
	fbur := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	msgs = append(msgs, fbur...)
	key := []byte{0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61}
	msgs = append(msgs, key...)
	ptr := []byte{0x05, 0x01, 0x00, 0x10, 0x00, 0x20}
	msgs = append(msgs, ptr...)
	cut := []byte{0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05}
	cut = append(cut, []byte("hello")...)
	msgs = append(msgs, cut...)
	out, err = f.Client(msgs)
	if err != nil {
		t.Fatalf("typed: %v", err)
	}
	want := append(append([]byte{}, make([]byte, 20)...), enc...)
	want = append(want, fbur...)
	if !bytes.Equal(out.ToServer, want) {
		t.Fatalf("typed forwarded = %d bytes, want %d (allowed only)", len(out.ToServer), len(want))
	}
	// Server bytes in typed state pass through.
	out, err = f.Server([]byte{0x00, 0x01, 0x02, 0x03})
	if err != nil || !bytes.Equal(out.ToClient, []byte{0x00, 0x01, 0x02, 0x03}) {
		t.Fatalf("server typed: out=%x err=%v", out.ToClient, err)
	}
}

// TestRFBFilterServerSpeaksFirst (I5 C1 live catch, 2026-12-10): a
// real VNC server sends its version banner on connect, before the
// client sends its version — and the client waits for the banner
// before sending its version. A filter that holds server bytes
// until the client version arrives deadlocks the handshake: the
// banner must flow at once, even in the initial state.
func TestRFBFilterServerSpeaksFirst(t *testing.T) {
	f := NewRFBFilter()
	// The server's banner arrives first, before any client bytes.
	out, err := f.Server([]byte("RFB 003.008\n"))
	if err != nil || string(out.ToClient) != "RFB 003.008\n" {
		t.Fatalf("server banner held: out=%q err=%v (deadlocks a real client)", out.ToClient, err)
	}
	// Now the client's version flows, and the handshake proceeds.
	out, err = f.Client([]byte("RFB 003.008\n"))
	if err != nil || string(out.ToServer) != "RFB 003.008\n" {
		t.Fatalf("client version: out=%q err=%v", out.ToServer, err)
	}
	out, err = f.Server([]byte{0x01, 0x02})
	if err != nil || !bytes.Equal(out.ToClient, []byte{0x01, 0x02}) {
		t.Fatalf("seclist: out=%x err=%v", out.ToClient, err)
	}
	// VNC-Auth selected: the challenge flows, the response flows,
	// the result flows — the whole auth handshake, server-first.
	out, err = f.Client([]byte{0x02})
	if err != nil || !bytes.Equal(out.ToServer, []byte{0x02}) {
		t.Fatalf("select auth: out=%x err=%v", out.ToServer, err)
	}
	challenge := make([]byte, 16)
	out, err = f.Server(challenge)
	if err != nil || !bytes.Equal(out.ToClient, challenge) {
		t.Fatalf("challenge: out len=%d err=%v", len(out.ToClient), err)
	}
	response := make([]byte, 16)
	out, err = f.Client(response)
	if err != nil || !bytes.Equal(out.ToServer, response) {
		t.Fatalf("response: out len=%d err=%v", len(out.ToServer), err)
	}
	out, err = f.Server([]byte{0x00, 0x00, 0x00, 0x00})
	if err != nil || !bytes.Equal(out.ToClient, []byte{0x00, 0x00, 0x00, 0x00}) {
		t.Fatalf("secresult: out=%x err=%v", out.ToClient, err)
	}
}

func TestRFBFilterSplitChunks(t *testing.T) {
	f := NewRFBFilter()
	// Feed the whole handshake + one KeyEvent one byte at a time;
	// the result must match the unfragmented run.
	serverStream := []byte{0x01, 0x01}
	serverStream = append(serverStream, []byte{0x00, 0x00, 0x00, 0x00}...)
	init := make([]byte, 24)
	binary.BigEndian.PutUint32(init[20:24], 4)
	serverStream = append(serverStream, init...)
	serverStream = append(serverStream, []byte("test")...)
	// Interleave: client version first, then server list, etc. Feed
	// byte-by-byte in lockstep order: version | seclist | select |
	// secresult | clientinit | serverinit | typed.
	steps := []struct {
		dir  string
		data []byte
	}{
		{"c", []byte("RFB 003.008\n")},
		{"s", []byte{0x01, 0x01}},
		{"c", []byte{0x01}},
		{"s", []byte{0x00, 0x00, 0x00, 0x00}},
		{"c", []byte{0x01}},
		{"s", serverStream[6:]}, // serverinit (skip the already-fed 6 bytes)
		{"c", append(append([]byte{}, make([]byte, 20)...), []byte{0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61}...)},
	}
	var gotToServer, gotToClient []byte
	for _, st := range steps {
		for _, b := range st.data {
			var out RFBOut
			var err error
			if st.dir == "c" {
				out, err = f.Client([]byte{b})
			} else {
				out, err = f.Server([]byte{b})
			}
			if err != nil {
				t.Fatalf("feed %s %x: %v", st.dir, b, err)
			}
			// Both halves of every feed are forwarded, like the
			// pump does; in lockstep order the cross halves are
			// empty, but they must not be dropped when present.
			gotToServer = append(gotToServer, out.ToServer...)
			gotToClient = append(gotToClient, out.ToClient...)
		}
	}
	wantToServer := append(append([]byte{}, []byte("RFB 003.008\n")...), 0x01, 0x01)
	wantToServer = append(wantToServer, make([]byte, 20)...)
	if !bytes.Equal(gotToServer, wantToServer) {
		t.Fatalf("split-chunk to-server = %d bytes, want %d", len(gotToServer), len(wantToServer))
	}
	// The server stream is the full seclist + secresult + serverinit.
	if !bytes.Equal(gotToClient, serverStream) {
		t.Fatalf("split-chunk to-client = %d bytes, want %d", len(gotToClient), len(serverStream))
	}
}

func TestRFBFilterUnsupportedSecurity(t *testing.T) {
	f := NewRFBFilter()
	if _, err := f.Client([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server([]byte{0x01, 0x13}); err != nil { // one type: 19 VeNCrypt
		t.Fatal(err)
	}
	if _, err := f.Client([]byte{0x13}); err == nil {
		t.Fatal("unknown security type must fail closed")
	}
}

func TestRFBFilterVNCAuth(t *testing.T) {
	f := NewRFBFilter()
	if _, err := f.Client([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server([]byte{0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Client([]byte{0x02}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Client(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server([]byte{0x00, 0x00, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Client([]byte{0x00}); err != nil {
		t.Fatal(err)
	}
	init := make([]byte, 24)
	if _, err := f.Server(init); err != nil {
		t.Fatal(err)
	}
	// Now typed: a PointerEvent must be dropped.
	out, err := f.Client([]byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ToServer) != 0 {
		t.Fatalf("pointer event forwarded %d bytes, want 0", len(out.ToServer))
	}
}

// --- desktop discovery ---

func TestDiscoverDesktopNone(t *testing.T) {
	// No VNC/RDP server runs in the sandbox test env: empty result.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got := DiscoverDesktop(ctx); len(got) != 0 {
		t.Fatalf("discover = %+v, want empty", got)
	}
}

func TestDiscoverDesktopFakeVNC(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:5900")
	if err != nil {
		t.Skipf("5900 busy: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(c, "RFB 003.008\n")
			// Hold the connection briefly so the probe can read.
			time.Sleep(100 * time.Millisecond)
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := DiscoverDesktop(ctx)
	found := false
	for _, s := range got {
		if s.Kind == "vnc" && s.Port == 5900 && s.Banner == "RFB 003.008" {
			found = true
		}
	}
	if !found {
		t.Fatalf("discover = %+v, want a vnc entry with banner RFB 003.008", got)
	}
}

// --- file jail ---

func TestResolveRel(t *testing.T) {
	root := t.TempDir()
	if _, err := ResolveRel(root, "../escape"); err == nil {
		t.Fatal(".. escape must fail")
	}
	if _, err := ResolveRel(root, "/abs"); err == nil {
		t.Fatal("absolute path must fail")
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := ResolveRel(root, "sub/../sub")
	if err != nil || p != sub {
		t.Fatalf("ResolveRel(sub/../sub) = %q, %v", p, err)
	}
	// Symlink escape.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRel(root, "link/x"); err == nil {
		t.Fatal("symlink escape must fail")
	}
	// Symlink to inside is fine.
	inside := filepath.Join(root, "real")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, filepath.Join(root, "ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRel(root, "ok"); err != nil {
		t.Fatalf("symlink inside: %v", err)
	}
}

func TestReadChunk(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f.bin")
	data := bytes.Repeat([]byte("abcd"), 1000)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	got, total, err := ReadChunk(p, 10, 8)
	if err != nil || total != 4000 || !bytes.Equal(got, data[10:18]) {
		t.Fatalf("chunk = %q total=%d err=%v", got, total, err)
	}
	if _, _, err := ReadChunk(filepath.Join(dir), 0, 10); err == nil {
		t.Fatal("directory read must fail")
	}
	if _, _, err := ReadChunk(p, 99999, 10); err == nil {
		t.Fatal("out-of-range offset must fail")
	}
}

// --- daemon-side VNC auth (I5-E route B round 3) ---

// TestDecryptVNCPasswdFileVectors: the `vncpasswd -f` outputs
// recorded on xc 2026-12-10 decrypt to their passwords with the
// TigerVNC fixed key (see vnc_auth.go); the RealVNC key
// {23,82,107,6,35,78,8,9} does NOT decrypt them (the last two
// bytes differ: 88,7 vs 8,9).
func TestDecryptVNCPasswdFileVectors(t *testing.T) {
	vectors := []struct {
		password string
		cipher   []byte
	}{
		{"testpw12", []byte{0xf9, 0x77, 0xef, 0xe6, 0xa9, 0xb3, 0x6c, 0x4e}},
		{"aaaaaaaa", []byte{0x50, 0x2c, 0xc0, 0x38, 0x5f, 0xce, 0xd9, 0x1b}},
		{"password", []byte{0xdb, 0xd8, 0x3c, 0xfd, 0x72, 0x7a, 0x14, 0x58}},
		{"x", []byte{0x62, 0xd0, 0xbc, 0x9c, 0x59, 0x3d, 0xf2, 0xd5}},
	}
	for _, v := range vectors {
		path := filepath.Join(t.TempDir(), "passwd")
		if err := os.WriteFile(path, v.cipher, 0o600); err != nil {
			t.Fatal(err)
		}
		pw, err := DecryptVNCPasswdFile(path)
		if err != nil {
			t.Fatalf("decrypt %q: %v", v.password, err)
		}
		if string(pw) != v.password {
			t.Fatalf("decrypt = %q, want %q", pw, v.password)
		}
		// And the inverse: obfuscating reproduces the file bytes.
		obf, err := obfuscateVNCPassword([]byte(v.password))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(obf, v.cipher) {
			t.Fatalf("obfuscate %q = %x, want %x", v.password, obf, v.cipher)
		}
	}
}

func TestVNCAuthResponse(t *testing.T) {
	pw := []byte("testpw12")
	challenge := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	resp, err := VNCAuthResponse(pw, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) != 16 {
		t.Fatalf("response is %d bytes, want 16", len(resp))
	}
	// Deterministic.
	resp2, err := VNCAuthResponse(pw, challenge)
	if err != nil || !bytes.Equal(resp, resp2) {
		t.Fatalf("response not deterministic: %x vs %x (err %v)", resp, resp2, err)
	}
	// Round-trip: decrypting the response with the password-derived
	// key yields the challenge.
	key := make([]byte, 8)
	copy(key, pw)
	back, err := desECB(key, resp, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, challenge) {
		t.Fatalf("decrypt(response) = %x, want challenge %x", back, challenge)
	}
	// A different password gives a different response.
	other, err := VNCAuthResponse([]byte("otherpw1"), challenge)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other, resp) {
		t.Fatal("different password gave the same response")
	}
	// A short challenge is refused.
	if _, err := VNCAuthResponse(pw, challenge[:8]); err == nil {
		t.Fatal("short challenge must be refused")
	}
}

// TestRFBFilterDaemonAuth: the full guest handshake against a
// server offering [19 (VeNCrypt), 2 (VNC-Auth)]. The filter
// rewrites the list to [2], swaps the real challenge for a fresh
// random one, discards the client's response and emits the real
// DES response — then input messages are still dropped.
func TestRFBFilterDaemonAuth(t *testing.T) {
	pw := []byte("testpw12")
	f := NewRFBFilterWithDaemonAuth(pw)
	// Server banner first (server speaks first).
	out, err := f.Server([]byte("RFB 003.008\n"))
	if err != nil || string(out.ToClient) != "RFB 003.008\n" {
		t.Fatalf("banner: out=%q err=%v", out.ToClient, err)
	}
	if _, err := f.Client([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	// Server offers [19, 2]: the client must only see [2].
	out, err = f.Server([]byte{0x02, 0x13, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.ToClient, []byte{0x01, 0x02}) {
		t.Fatalf("rewritten seclist = %x, want 01 02", out.ToClient)
	}
	// Client selects VNC-Auth.
	out, err = f.Client([]byte{0x02})
	if err != nil || !bytes.Equal(out.ToServer, []byte{0x02}) {
		t.Fatalf("select: out=%x err=%v", out.ToServer, err)
	}
	// Server challenge: the client must get a fresh random one,
	// never the real challenge.
	challenge := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	out, err = f.Server(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ToClient) != 16 || bytes.Equal(out.ToClient, challenge) {
		t.Fatalf("challenge forwarded unchanged (or wrong length): %x", out.ToClient)
	}
	// The client's response (from the dummy password) is discarded;
	// the real DES response goes to the server instead.
	want, err := VNCAuthResponse(pw, challenge)
	if err != nil {
		t.Fatal(err)
	}
	dummy := make([]byte, 16) // response computed from the dummy password
	out, err = f.Client(dummy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.ToServer, want) {
		t.Fatalf("emitted response = %x, want real response %x", out.ToServer, want)
	}
	// Server accepts.
	if _, err := f.Server([]byte{0x00, 0x00, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Client([]byte{0x01}); err != nil { // ClientInit
		t.Fatal(err)
	}
	init := make([]byte, 24)
	binary.BigEndian.PutUint32(init[20:24], 4)
	init = append(init, []byte("test")...)
	// The ServerInit return must be asserted, not ignored: the
	// old test dropped it, which hid the batched-order loss
	// (M-RB3-1). See TestRFBFilterDaemonAuthServerInitBatched
	// for the batched case.
	out, err = f.Server(init)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.ToClient, init) {
		t.Fatalf("serverinit: out len=%d err=%v", len(out.ToClient), err)
	}
	// Read-only still holds: KeyEvent dropped, FramebufferUpdateRequest passes.
	out, err = f.Client([]byte{0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ToServer) != 0 {
		t.Fatalf("key event forwarded %d bytes, want 0", len(out.ToServer))
	}
	fbur := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	out, err = f.Client(fbur)
	if err != nil || !bytes.Equal(out.ToServer, fbur) {
		t.Fatalf("fbur: out=%x err=%v", out.ToServer, err)
	}
}

// TestRFBFilterDaemonAuthVeNCryptOnly: a server offering only
// VeNCrypt fails closed in daemon-auth mode (nothing enforceable
// to rewrite to), and a 3.7 server offering only VeNCrypt likewise.
// A server offering [1, 2] passes through unchanged, and a 3.7
// server offering VNC-Auth alone still works.
func TestRFBFilterDaemonAuthVeNCryptOnly(t *testing.T) {
	f := NewRFBFilterWithDaemonAuth([]byte("testpw12"))
	if _, err := f.Client([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server([]byte{0x01, 0x13}); err == nil {
		t.Fatal("VeNCrypt-only list must fail closed")
	}

	f = NewRFBFilterWithDaemonAuth([]byte("testpw12"))
	if _, err := f.Client([]byte("RFB 003.007\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server([]byte{0x00, 0x00, 0x00, 0x13}); err == nil {
		t.Fatal("3.7 VeNCrypt-only must fail closed")
	}

	f = NewRFBFilterWithDaemonAuth([]byte("testpw12"))
	if _, err := f.Client([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	out, err := f.Server([]byte{0x02, 0x01, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.ToClient, []byte{0x02, 0x01, 0x02}) {
		t.Fatalf("enforceable list rewritten: %x, want 02 01 02", out.ToClient)
	}

	f = NewRFBFilterWithDaemonAuth([]byte("testpw12"))
	if _, err := f.Client([]byte("RFB 003.007\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Server([]byte{0x00, 0x00, 0x00, 0x02}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Client([]byte{0x02}); err != nil {
		t.Fatal(err)
	}
}

// pumpDriver mimics the pump's use of the filter: every feed's
// output is forwarded in both directions. A test that only checks
// one half of a feed (or feeds messages in lockstep order) cannot
// see a cross-direction loss; this driver sees exactly what the
// viewer and the server see.
type pumpDriver struct {
	f        *RFBFilter
	toServer []byte // bytes the pump forwarded to the server
	toClient []byte // bytes the pump forwarded to the client
}

// TestRFBFilterNoVNCSequence is the regression test for browser
// round 5 (2026-12-10): after ServerInit, noVNC sends
// SetPixelFormat, SetEncodings (advertising Fence, ContinuousUpdates,
// QEMU extended keys, …) and FUR — and TigerVNC answers the Fence
// advertisement with a ServerFence (type 248), which noVNC must
// answer with a ClientFence (type 248) before any framebuffer
// update flows. The old filter only knew types 0/2/3/4/5/6, so the
// ClientFence hit "unknown RFB client message type 248", the pump
// returned the error, and the ws closed about 0.1s after open while
// the server sat at 0 updates (the fence barrier holds the FBU until
// the fence is answered). The same gap would have killed the
// session one step later on EnableContinuousUpdates (type 150,
// sent after the server's EndOfContinuousUpdates) and on the first
// keypress (QEMU extended key event, type 255, sent instead of a
// plain KeyEvent once the server advertises it).
//
// Coverage: SetPixelFormat / SetEncodings / FUR / ClientFence /
// EnableContinuousUpdates are forwarded; KeyEvent, PointerEvent,
// ClientCutText (plain and extended-clipboard negative length), XVP,
// SetDesktopSize and the QEMU extended key event are dropped, and
// the session stays alive through the whole sequence (FURs after
// the cut-text and input blocks still reach the server). Browser round 6
// added the ClientCutText cases: noVNC answers the server's
// extended-clipboard caps with a 16-byte negative-length
// ClientCutText, which used to parse as a ~4 GiB message and froze
// the filter for the rest of the session (round 7 verifies the live
// session).
func TestRFBFilterNoVNCSequence(t *testing.T) {
	pw := []byte("testpw12")
	d := &pumpDriver{f: NewRFBFilterWithDaemonAuth(pw)}
	d.feedServer(t, []byte("RFB 003.008\n"))
	d.feedClient(t, []byte("RFB 003.008\n"))
	d.feedServer(t, []byte{0x02, 0x13, 0x02}) // server offers [19, 2]
	d.feedClient(t, []byte{0x02})             // client selects VNC-Auth
	challenge := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	d.feedServer(t, challenge)
	d.feedClient(t, make([]byte, 16)) // dummy response, discarded
	init := make([]byte, 24)
	binary.BigEndian.PutUint32(init[20:24], 13)
	init = append(init, []byte("xc-pc-linux:1")...)
	d.feedServer(t, append([]byte{0x00, 0x00, 0x00, 0x00}, init...))
	d.feedClient(t, []byte{0x01}) // ClientInit
	// Server stream so far: version(12) + select(1) + real DES
	// response(16) + clientinit(1) = 30.
	if len(d.toServer) != 30 {
		t.Fatalf("server stream after handshake = %d bytes, want 30", len(d.toServer))
	}

	// noVNC's post-ServerInit burst, as three separate feeds (each
	// message flushes its own ws message): SetPixelFormat(20) +
	// SetEncodings(24 encodings, 100) + FUR(10).
	pixfmt := []byte{0x00, 0x00, 0x00, 0x00, 0x20, 0x18, 0x00, 0x01, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00}
	encs := []byte{0x02, 0x00, 0x00, 0x18}
	for _, e := range []uint32{1, 7, 0xFFFFFEFC, 16, 21, 5, 2, 6, 0, 0xFFFFFFE6, 0xFFFFFF02, 0xFFFFFF21, 0xFFFFFF20, 0xFFFFFEFE, 0xFFFFFEFB, 0xFFFFFECC, 0xFFFFFECB, 0xFFFFFEC8, 0xFFFFFEC7, 0xFFFFFECD, 0xC0A1E5CE, 0xFFFFFEC4, 0x574D5664, 0xFFFFFF11} {
		var v [4]byte
		binary.BigEndian.PutUint32(v[:], e)
		encs = append(encs, v[:]...)
	}
	fur := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x76, 0x02, 0xC9}
	d.feedClient(t, pixfmt)
	d.feedClient(t, encs)
	d.feedClient(t, fur)
	if len(d.toServer) != 30+130 {
		t.Fatalf("server stream after noVNC burst = %d bytes, want 160", len(d.toServer))
	}
	if !bytes.Equal(d.toServer[30:50], pixfmt) || !bytes.Equal(d.toServer[50:150], encs) || !bytes.Equal(d.toServer[150:160], fur) {
		t.Fatal("server stream does not carry pixfmt + encodings + FUR in order")
	}

	// TigerVNC answers the Fence advertisement with a ServerFence
	// (type 248, 27 bytes: 9-byte header + 18-byte payload), which
	// passes through to the client untouched.
	payload := []byte("fence-payload-1234")
	fence := append([]byte{248, 0, 0, 0, 0, 0, 0, 0, byte(len(payload))}, payload...)
	d.feedServer(t, fence)
	if !bytes.HasSuffix(d.toClient, fence) {
		t.Fatal("client stream does not carry the ServerFence")
	}
	// noVNC answers with a ClientFence echoing the payload: it
	// must reach the server, or the fence barrier holds every
	// framebuffer update forever (round-5 symptom: 0 updates).
	d.feedClient(t, fence)
	if !bytes.HasSuffix(d.toServer, fence) {
		t.Fatal("server stream does not carry the ClientFence reply")
	}
	// The fence answered, the server sends the first framebuffer
	// update (one Raw rect, 1x1): it must reach the client.
	fbu := []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	d.feedServer(t, fbu)
	if !bytes.HasSuffix(d.toClient, fbu) {
		t.Fatal("client stream does not carry the first framebuffer update")
	}
	// EnableContinuousUpdates (type 150, 10 bytes): noVNC sends it
	// after the server's EndOfContinuousUpdates. Display control,
	// forwarded.
	ecu := []byte{150, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x76, 0x02, 0xC9}
	before := len(d.toServer)
	d.feedClient(t, ecu)
	if !bytes.Equal(d.toServer[before:], ecu) {
		t.Fatal("EnableContinuousUpdates was not forwarded to the server")
	}
	// Extended clipboard: noVNC advertises 0xC0A1E5CE, the server
	// sends caps, and noVNC answers unconditionally with a 16-byte
	// ClientCutText whose length field is negative (-8) — the body
	// length is |length|. Parsing that as unsigned used to make
	// msgNeed ~4 GiB and freeze the filter for the rest of the
	// session (round 5 review, Major 1). Dropped like any paste.
	caps := []byte{0x06, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xF8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	before = len(d.toServer)
	d.feedClient(t, caps)
	if len(d.toServer) != before {
		t.Fatal("extended-clipboard caps reply reached the server (client cut text must be dropped)")
	}
	// A plain ClientCutText (positive length, 8 + 5 body bytes) is
	// dropped too, and the filter must still be alive afterwards.
	plainCut := []byte{0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'}
	before = len(d.toServer)
	d.feedClient(t, plainCut)
	if len(d.toServer) != before {
		t.Fatal("ClientCutText reached the server (client cut text must be dropped)")
	}
	// The filter is not stuck after either cut text: the next FUR
	// is forwarded (round-5-review symptom: everything after caps was
	// swallowed into msgBuf and never forwarded).
	before = len(d.toServer)
	d.feedClient(t, fur)
	if !bytes.Equal(d.toServer[before:], fur) {
		t.Fatal("FUR after ClientCutText was not forwarded (filter stuck on the negative length)")
	}
	// QEMU extended key event (type 255, 12 bytes): noVNC sends it
	// instead of a plain KeyEvent once the server advertises the
	// pseudo-encoding. Input: dropped, connection stays up.
	qemuKey := []byte{255, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x1E}
	before = len(d.toServer)
	d.feedClient(t, qemuKey)
	if len(d.toServer) != before {
		t.Fatal("QEMU extended key event reached the server (input must be dropped)")
	}
	// XVP op (type 250, 4 bytes): a server-control operation
	// (shutdown/reboot). Dropped: a read-only guest must not drive it.
	before = len(d.toServer)
	d.feedClient(t, []byte{250, 0x00, 0x01, 0x00})
	if len(d.toServer) != before {
		t.Fatal("XVP op reached the server (server-control must be dropped)")
	}
	// SetDesktopSize (type 251, 8 + 16*1 = 24 bytes): a resize
	// changes the server's framebuffer, so it is a server-state
	// change, not display. Dropped: bundled noVNC never sends it in
	// viewOnly mode, and a read-only guest must not resize the
	// owner's desktop.
	deskSize := []byte{251, 0x00, 0x04, 0x76, 0x02, 0xC9, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x76, 0x02, 0xC9, 0x00, 0x00, 0x00, 0x00}
	before = len(d.toServer)
	d.feedClient(t, deskSize)
	if len(d.toServer) != before {
		t.Fatal("SetDesktopSize reached the server (server-control must be dropped)")
	}
	// Plain input is still dropped, and the session stays alive
	// after all of the above: one more FUR goes through.
	before = len(d.toServer)
	d.feedClient(t, []byte{0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41}) // KeyEvent
	d.feedClient(t, []byte{0x05, 0x01, 0x01, 0x02, 0x02, 0xC9})             // PointerEvent
	if len(d.toServer) != before {
		t.Fatal("plain input reached the server (must be dropped)")
	}
	d.feedClient(t, fur)
	if !bytes.Equal(d.toServer[before:], fur) {
		t.Fatal("FUR after input was not forwarded (session died)")
	}
}

func (d *pumpDriver) feedClient(t *testing.T, b []byte) {
	t.Helper()
	out, err := d.f.Client(b)
	if err != nil {
		t.Fatalf("feedClient %x: %v", b, err)
	}
	d.toServer = append(d.toServer, out.ToServer...)
	d.toClient = append(d.toClient, out.ToClient...)
}

func (d *pumpDriver) feedServer(t *testing.T, b []byte) {
	t.Helper()
	out, err := d.f.Server(b)
	if err != nil {
		t.Fatalf("feedServer %x: %v", b, err)
	}
	d.toServer = append(d.toServer, out.ToServer...)
	d.toClient = append(d.toClient, out.ToClient...)
}

// TestRFBFilterDaemonAuthServerInitBatched is the regression test
// for M-RB3-1 / browser round 4 (2026-12-10): the server sends
// SecurityResult and ServerInit back-to-back, so one conn.Read
// delivers both; the filter then flushes ServerInit while
// processing the client's ClientInit. A caller that only took the
// Client feed's own direction dropped ServerInit, and the guest
// sat on "connecting" forever while the server waited for the
// framebuffer update request. The old
// TestRFBFilterDaemonAuth fed the three messages separately and
// ignored the ServerInit return, so it never saw the loss.
func TestRFBFilterDaemonAuthServerInitBatched(t *testing.T) {
	t.Run("daemon-auth", func(t *testing.T) {
		pw := []byte("testpw12")
		d := &pumpDriver{f: NewRFBFilterWithDaemonAuth(pw)}
		d.feedServer(t, []byte("RFB 003.008\n"))
		d.feedClient(t, []byte("RFB 003.008\n"))
		d.feedServer(t, []byte{0x02, 0x13, 0x02}) // server offers [19, 2]
		d.feedClient(t, []byte{0x02})             // client selects VNC-Auth
		challenge := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
		d.feedServer(t, challenge)
		wantResp, err := VNCAuthResponse(pw, challenge)
		if err != nil {
			t.Fatal(err)
		}
		d.feedClient(t, make([]byte, 16)) // dummy response, discarded
		// The name is the real server's ("xc-pc-linux:1"): its
		// first 4 bytes ("xc-p") read as a length would be
		// 2019765616, so a filter that takes the length at
		// [24:28] instead of [20:24] stalls here — this name
		// makes the offset bug fail the test, not just the drop.
		init := make([]byte, 24)
		binary.BigEndian.PutUint32(init[20:24], 13)
		init = append(init, []byte("xc-pc-linux:1")...)
		// Batched: SecurityResult + ServerInit in one server feed,
		// exactly as a localhost server sends them.
		secResult := []byte{0x00, 0x00, 0x00, 0x00}
		d.feedServer(t, append(append([]byte{}, secResult...), init...))
		d.feedClient(t, []byte{0x01}) // ClientInit flushes ServerInit
		// Client stream: banner(12) + rewritten list(2) + fake
		// challenge(16) + secresult(4) + serverinit(37) = 71.
		if len(d.toClient) != 71 {
			t.Fatalf("client stream = %d bytes, want 71 (banner 12 + list 2 + fake challenge 16 + secresult 4 + serverinit 37)", len(d.toClient))
		}
		if !bytes.Equal(d.toClient[:12], []byte("RFB 003.008\n")) {
			t.Fatalf("client stream banner = %q", d.toClient[:12])
		}
		if !bytes.Equal(d.toClient[12:14], []byte{0x01, 0x02}) {
			t.Fatalf("client stream seclist = %x, want 01 02", d.toClient[12:14])
		}
		if bytes.Equal(d.toClient[14:30], challenge) {
			t.Fatal("client stream shows the real challenge (must be a fresh random one)")
		}
		if !bytes.Equal(d.toClient[30:34], secResult) {
			t.Fatalf("client stream secresult = %x", d.toClient[30:34])
		}
		if !bytes.Equal(d.toClient[34:71], init) {
			t.Fatal("client stream is missing ServerInit (M-RB3-1)")
		}
		// Server stream: version(12) + select(1) + real DES
		// response(16) + clientinit(1) + fbur(10) = 40.
		d.feedClient(t, []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		if len(d.toServer) != 40 {
			t.Fatalf("server stream = %d bytes, want 40 (version 12 + select 1 + response 16 + clientinit 1 + fbur 10)", len(d.toServer))
		}
		if !bytes.Equal(d.toServer[:12], []byte("RFB 003.008\n")) {
			t.Fatalf("server stream version = %q", d.toServer[:12])
		}
		if d.toServer[12] != 0x02 {
			t.Fatalf("server stream select = %x, want 02", d.toServer[12])
		}
		if !bytes.Equal(d.toServer[13:29], wantResp) {
			t.Fatalf("server stream response = %x, want real DES response %x", d.toServer[13:29], wantResp)
		}
		if d.toServer[29] != 0x01 {
			t.Fatalf("server stream clientinit = %x, want 01", d.toServer[29])
		}
	})

	t.Run("plain", func(t *testing.T) {
		// Same batched order without daemon auth (security None):
		// the loss is in the shared process() plumbing, not in
		// the daemon-auth branches.
		d := &pumpDriver{f: NewRFBFilter()}
		d.feedServer(t, []byte("RFB 003.008\n"))
		d.feedClient(t, []byte("RFB 003.008\n"))
		d.feedServer(t, []byte{0x01, 0x01})
		d.feedClient(t, []byte{0x01})
		init := make([]byte, 24)
		binary.BigEndian.PutUint32(init[20:24], 4)
		init = append(init, []byte("test")...)
		secResult := []byte{0x00, 0x00, 0x00, 0x00}
		d.feedServer(t, append(append([]byte{}, secResult...), init...))
		d.feedClient(t, []byte{0x01})
		// Client stream: banner(12) + seclist(2) + secresult(4) +
		// serverinit(28) = 46. Server stream: version(12) +
		// select(1) + clientinit(1) = 14.
		if len(d.toClient) != 46 || !bytes.Equal(d.toClient[18:46], init) {
			t.Fatalf("client stream = %d bytes, want 46 ending in ServerInit", len(d.toClient))
		}
		if len(d.toServer) != 14 {
			t.Fatalf("server stream = %d bytes, want 14", len(d.toServer))
		}
	})

	t.Run("pipelined-client", func(t *testing.T) {
		// A client that pipelines version + selection before the
		// security list arrives leaves its selection buffered;
		// the Server feed that consumes the list flushes it in
		// the cross direction. Same shape, other direction.
		d := &pumpDriver{f: NewRFBFilter()}
		d.feedClient(t, append([]byte("RFB 003.008\n"), 0x01))
		d.feedServer(t, []byte{0x01, 0x01})
		if !bytes.Equal(d.toServer, append([]byte("RFB 003.008\n"), 0x01)) {
			t.Fatalf("server stream = %x, want version + select", d.toServer)
		}
		if !bytes.Equal(d.toClient, []byte{0x01, 0x01}) {
			t.Fatalf("client stream = %x, want seclist", d.toClient)
		}
	})
}
