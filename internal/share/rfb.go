package share

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// RFBFilter is the read-only filter for VNC shares (R160): it passes
// the RFB handshake through untouched, then drops client input
// messages (KeyEvent, PointerEvent, ClientCutText) while passing
// display messages (SetPixelFormat, SetEncodings,
// FramebufferUpdateRequest). The filtering happens on the Nexus side,
// never in the viewer: a guest that speaks raw RFB to the proxy
// still cannot type.
//
// The filter is a small handshake state machine fed from both
// directions: it must see the server's security list to know how
// long the client's selection is, and the server's SecurityResult
// to know when ClientInit follows. Only RFB 3.7/3.8 with security
// types None (1) and VNC-Auth (2) are supported; any other security
// type fails closed (the connection is refused) rather than letting
// input through unparsed. Owner (read-write) viewing never uses a
// filter.
//
// The typed-message parser (stTyped) must know every client
// message noVNC can send, or the session dies on the first one it
// does not: after ServerInit noVNC advertises Fence, Continuous
// Updates and QEMU extended keys in SetEncodings, and TigerVNC
// answers with a ServerFence (type 248) that the viewer must
// answer with a ClientFence (type 248) before any framebuffer
// update flows — a filter that only knew types 0/2/3/4/5/6
// refused the fence reply with "unknown RFB client message type
// 248", the pump closed the ws about 0.1s after open (open and
// close both landed in the +2.1s poll window), and the guest sat
// on a black canvas with 0 server updates (browser round 5,
// 2026-12-10). Display messages are forwarded (0, 2, 3, 150, 248);
// input messages (4, 5, 6, 255) and server-control operations (250
// XVP shutdown/reboot, 251 SetDesktopSize) are dropped. Anything
// else still fails closed with an error, as before.
//
// Daemon-side auth (I5-E route B round 3): a filter built with
// NewRFBFilterWithDaemonAuth answers VNC-Auth challenges on the
// guest's behalf. The server's security list is rewritten to only
// the types the filter can enforce (1, 2), so the client cannot
// pick VeNCrypt (19); the server's real 16-byte challenge is never
// shown to the client (a fresh random challenge is sent instead),
// and the client's response is discarded and replaced with the
// real DES response computed from the daemon-held password. The
// guest's only credential stays the share token; the password
// never leaves the daemon. An empty filtered list, or a 3.7 server
// offering only an unenforceable type, fails closed.
//
// A filter is used by one connection only and is not safe for
// concurrent use: the pump calls Client and Server from its two
// pump goroutines, so the caller serialises them with a mutex (the
// pump in internal/control owns that lock). Either call can return
// output in both directions (see RFBOut): the server can batch
// SecurityResult and ServerInit into one read, so a Client feed
// that advances the state machine flushes server bytes, and a
// pipelining client can leave a selection for a Server feed to
// flush. The caller must forward both halves of every return;
// dropping one side stalls the peer silently (observed 2026-12-10:
// ServerInit flushed by a Client feed and dropped, noVNC stuck on
// "connecting" while the server waited for the framebuffer update
// request).
type RFBFilter struct {
	// state is the handshake state; stTyped means the filter is
	// active on client messages.
	state rfbState
	// verMinor is 7 or 8, from the client's version string.
	verMinor int
	// secType is the client's selected security type.
	secType byte
	// secLeft is the bytes still needed for the server's security
	// list (3.8: 1 + count, read in two steps via secCount).
	secCount int
	// initName is the ServerInit name length once the 24-byte
	// fixed part (20 fixed + 4 length) has been read, -1 before
	// that. Read in two steps: fixed part, then the name.
	initName int
	// msgType/msgNeed track one typed client message in flight.
	msgType byte
	msgNeed int // total bytes of the message once known, 0 = unknown yet
	msgBuf  []byte

	// authPassword, when non-nil, arms daemon-side VNC-Auth (see
	// above). authResp buffers the real DES response to the
	// server's challenge, emitted when the client's (discarded)
	// response arrives.
	authPassword []byte
	authResp     []byte

	cpend []byte // unprocessed client bytes
	spend []byte // unprocessed server bytes
}

type rfbState int

const (
	stClientVersion rfbState = iota
	stServerSecList
	stClientSecSel
	stServerChallenge
	stClientResponse
	stServerSecResult
	stClientInit
	stServerInit
	stTyped
	stDead // auth failed; pass through, the connection is dying
)

// ErrUnsupportedSecurity is returned when the handshake takes a path
// the filter cannot parse (unknown RFB version, unknown security
// type). The connection must be closed: a read-only share cannot let
// unparsed bytes through.
var ErrUnsupportedSecurity = errors.New("share: unsupported RFB security handshake (read-only view needs RFB 3.7/3.8 with None or VNC-Auth)")

// NewRFBFilter returns a filter in its initial state.
func NewRFBFilter() *RFBFilter { return &RFBFilter{state: stClientVersion} }

// NewRFBFilterWithDaemonAuth returns a filter that answers
// VNC-Auth challenges on the guest's behalf (see the RFBFilter
// comment). password is the daemon-held VNC password; it is only
// used to compute DES responses and never forwarded. An empty
// password behaves like NewRFBFilter (daemon auth off).
func NewRFBFilterWithDaemonAuth(password []byte) *RFBFilter {
	f := NewRFBFilter()
	if len(password) > 0 {
		f.authPassword = password
	}
	return f
}

// Client feeds client->server bytes and returns the bytes to
// forward in both directions (see RFBOut): normally only the
// ToServer half is non-empty, but a feed that advances the state
// machine can also flush buffered server bytes into ToClient.
func (f *RFBFilter) Client(p []byte) (RFBOut, error) {
	f.cpend = append(f.cpend, p...)
	return f.process()
}

// Server feeds server->client bytes and returns the bytes to
// forward in both directions (see RFBOut): normally only the
// ToClient half is non-empty, but a feed that advances the state
// machine can also flush buffered client bytes into ToServer.
func (f *RFBFilter) Server(p []byte) (RFBOut, error) {
	f.spend = append(f.spend, p...)
	return f.process()
}

// RFBOut is the two directions of output from one filter feed.
// Callers must forward both halves: dropping either side stalls
// the peer silently instead of failing closed.
type RFBOut struct {
	// ToServer is forwarded to the VNC server.
	ToServer []byte
	// ToClient is forwarded to the viewer.
	ToClient []byte
}

// process advances the state machine as far as the buffered bytes
// allow. It loops because one feed can complete several states
// (a pipelining client) — but RFB is lockstep in practice, so the
// loop normally runs once. It returns the output produced so far,
// in both directions; the caller forwards both halves.
func (f *RFBFilter) process() (RFBOut, error) {
	var out RFBOut
	for {
		progress := false
		switch f.state {
		case stClientVersion:
			// The server speaks first in RFB: its version banner
			// arrives on connect, before the client's version.
			// Holding the banner until the client version arrives
			// deadlocks a real client (it waits for the banner
			// before sending its version) — observed live
			// 2026-12-10 against a real VNC server, which the
			// unit tests never caught because the fake server
			// waits for the client's version instead. Emit
			// server bytes as they arrive; the state still only
			// advances on the client's version.
			if len(f.spend) > 0 {
				out.ToClient = append(out.ToClient, f.spend...)
				f.spend = nil
				progress = true
			}
			if len(f.cpend) < 12 {
				return out, nil
			}
			ver := string(f.cpend[:12])
			// "RFB 003.008\n": R F B SP 0 0 3 . 0 0 8 LF.
			if len(ver) != 12 || ver[:4] != "RFB " || ver[7] != '.' {
				return out, fmt.Errorf("%w: bad version banner %q", ErrUnsupportedSecurity, ver)
			}
			switch ver[10] {
			case '7':
				f.verMinor = 7
			case '8':
				f.verMinor = 8
			default:
				return out, fmt.Errorf("%w: RFB 3.%c", ErrUnsupportedSecurity, ver[10])
			}
			out.ToServer = append(out.ToServer, f.cpend[:12]...)
			f.cpend = f.cpend[12:]
			f.state = stServerSecList
			progress = true
		case stServerSecList:
			if f.verMinor == 7 {
				if len(f.spend) < 4 {
					return out, nil
				}
				if f.authPassword != nil {
					// 3.7 offers a single type: it must be one
					// the filter can enforce, else fail closed
					// here rather than at the client's selection.
					t := binary.BigEndian.Uint32(f.spend[:4])
					if t != 1 && t != 2 {
						return out, fmt.Errorf("%w: server offers security type %d", ErrUnsupportedSecurity, t)
					}
				}
				out.ToClient = append(out.ToClient, f.spend[:4]...)
				f.spend = f.spend[4:]
				f.state = stClientSecSel
				progress = true
			} else {
				if len(f.spend) < 1 {
					return out, nil
				}
				f.secCount = int(f.spend[0])
				if f.secCount == 0 {
					return out, fmt.Errorf("%w: server offers no security type", ErrUnsupportedSecurity)
				}
				if len(f.spend) < 1+f.secCount {
					return out, nil
				}
				if f.authPassword != nil {
					// Daemon-side auth: keep only the types the
					// filter can enforce (1, 2), so the client
					// cannot pick VeNCrypt (19) or anything
					// else. An empty filtered list fails closed.
					var kept []byte
					for _, t := range f.spend[1 : 1+f.secCount] {
						if t == 1 || t == 2 {
							kept = append(kept, t)
						}
					}
					if len(kept) == 0 {
						return out, fmt.Errorf("%w: server offers no enforceable security type", ErrUnsupportedSecurity)
					}
					out.ToClient = append(out.ToClient, byte(len(kept)))
					out.ToClient = append(out.ToClient, kept...)
				} else {
					out.ToClient = append(out.ToClient, f.spend[:1+f.secCount]...)
				}
				f.spend = f.spend[1+f.secCount:]
				f.state = stClientSecSel
				progress = true
			}
		case stClientSecSel:
			if len(f.cpend) < 1 {
				return out, nil
			}
			f.secType = f.cpend[0]
			out.ToServer = append(out.ToServer, f.cpend[0])
			f.cpend = f.cpend[1:]
			switch f.secType {
			case 1:
				f.state = stServerSecResult
			case 2:
				f.state = stServerChallenge
			default:
				return out, fmt.Errorf("%w: security type %d", ErrUnsupportedSecurity, f.secType)
			}
			progress = true
		case stServerChallenge:
			if len(f.spend) < 16 {
				return out, nil
			}
			if f.authPassword != nil {
				// Daemon-side auth: answer the challenge
				// ourselves and show the client a fresh random
				// one instead, so the real challenge never
				// reaches the guest. The real response is
				// buffered and emitted when the client's
				// (discarded) response arrives.
				resp, err := VNCAuthResponse(f.authPassword, f.spend[:16])
				if err != nil {
					return out, err
				}
				fake := make([]byte, 16)
				if _, err := rand.Read(fake); err != nil {
					return out, fmt.Errorf("share: cannot mint VNC challenge: %w", err)
				}
				f.authResp = resp
				out.ToClient = append(out.ToClient, fake...)
			} else {
				out.ToClient = append(out.ToClient, f.spend[:16]...)
			}
			f.spend = f.spend[16:]
			f.state = stClientResponse
			progress = true
		case stClientResponse:
			if len(f.cpend) < 16 {
				return out, nil
			}
			if f.authPassword != nil {
				// Discard the guest's response (computed from
				// the dummy password) and emit the real one.
				out.ToServer = append(out.ToServer, f.authResp...)
				f.authResp = nil
			} else {
				out.ToServer = append(out.ToServer, f.cpend[:16]...)
			}
			f.cpend = f.cpend[16:]
			f.state = stServerSecResult
			progress = true
		case stServerSecResult:
			if len(f.spend) < 4 {
				return out, nil
			}
			out.ToClient = append(out.ToClient, f.spend[:4]...)
			ok := binary.BigEndian.Uint32(f.spend[:4]) == 0
			f.spend = f.spend[4:]
			if ok {
				f.state = stClientInit
			} else {
				f.state = stDead
			}
			progress = true
		case stClientInit:
			if len(f.cpend) < 1 {
				return out, nil
			}
			out.ToServer = append(out.ToServer, f.cpend[0])
			f.cpend = f.cpend[1:]
			f.state = stServerInit
			f.initName = -1
			progress = true
		case stServerInit:
			// 20 fixed bytes (width, height, pixel format), then
			// a 4-byte name length, then the name — 24 bytes
			// before the name (RFC 6143 §7.3.2; noVNC's
			// _negotiateServerInit waits for 24 bytes, then
			// reads the length). The old code read the length
			// at [24:28] — the first 4 bytes of the name — and
			// waited for ~2GB: a real server's name
			// ("xc-pc-linux:1") starts with "xc-p" =
			// 2019765616, so the filter stuck in stServerInit
			// forever and noVNC (which parses the length at
			// [20:24]) waited for the rest of the name forever.
			// Found by the round-4 live probe: the 28-byte
			// header it read parsed to name_len=2019765616.
			if f.initName < 0 {
				if len(f.spend) < 24 {
					return out, nil
				}
				f.initName = int(binary.BigEndian.Uint32(f.spend[20:24]))
				out.ToClient = append(out.ToClient, f.spend[:24]...)
				f.spend = f.spend[24:]
				progress = true
			} else {
				if len(f.spend) < f.initName {
					return out, nil
				}
				out.ToClient = append(out.ToClient, f.spend[:f.initName]...)
				f.spend = f.spend[f.initName:]
				f.state = stTyped
				progress = true
			}
		case stTyped:
			// Server bytes pass through untouched.
			if len(f.spend) > 0 {
				out.ToClient = append(out.ToClient, f.spend...)
				f.spend = nil
				progress = true
			}
			// Client bytes are parsed message by message. The
			// condition also fires on a buffered partial message:
			// one feed can carry several messages, and the second
			// must not wait for the next feed to be forwarded.
			if len(f.cpend) > 0 || len(f.msgBuf) > 0 {
				consumed, emit, err := f.parseTyped()
				if err != nil {
					return out, err
				}
				if consumed == 0 {
					return out, nil // need more bytes for this message
				}
				out.ToServer = append(out.ToServer, emit...)
				progress = true
			}
		case stDead:
			if len(f.cpend) > 0 {
				out.ToServer = append(out.ToServer, f.cpend...)
				f.cpend = nil
				progress = true
			}
			if len(f.spend) > 0 {
				out.ToClient = append(out.ToClient, f.spend...)
				f.spend = nil
				progress = true
			}
		}
		if !progress {
			return out, nil
		}
	}
}

// parseTyped consumes one complete client message from f.cpend when
// enough bytes are buffered. It returns (consumed, emit): emit is
// empty for a dropped input message. consumed 0 means "need more
// bytes" — the partial message stays buffered in f.msgBuf.
//
// Display messages are forwarded; input messages (KeyEvent,
// PointerEvent, ClientCutText, QEMU extended key event) and
// server-control operations (XVP, SetDesktopSize) are dropped. The
// fence reply (ClientFence, type 248) MUST be forwarded: the server
// holds framebuffer updates behind it, so dropping it stalls the
// session exactly as refusing it does (browser round 5).
func (f *RFBFilter) parseTyped() (int, []byte, error) {
	f.msgBuf = append(f.msgBuf, f.cpend...)
	f.cpend = nil
	if len(f.msgBuf) == 0 {
		return 0, nil, nil
	}
	t := f.msgBuf[0]
	// Learn the total length once enough header bytes are present.
	if f.msgNeed == 0 {
		f.msgType = t
		switch t {
		case 0: // SetPixelFormat: 20 bytes
			f.msgNeed = 20
		case 2: // SetEncodings: 4 + 4*count
			if len(f.msgBuf) < 4 {
				return 0, nil, nil
			}
			f.msgNeed = 4 + 4*int(binary.BigEndian.Uint16(f.msgBuf[2:4]))
		case 3: // FramebufferUpdateRequest: 10 bytes
			f.msgNeed = 10
		case 4: // KeyEvent: 8 bytes
			f.msgNeed = 8
		case 5: // PointerEvent: 6 bytes (the extended pointer
			// event uses the same type and length)
			f.msgNeed = 6
		case 6: // ClientCutText: 8 + |length| (extended clipboard
			// uses a negative length: the caps reply is
			// 06 000000 fffffff8 + 4 flags bytes + 4 bytes format
			// entry (this example).
			if len(f.msgBuf) < 8 {
				return 0, nil, nil
			}
			raw := int64(int32(binary.BigEndian.Uint32(f.msgBuf[4:8])))
			if raw < 0 {
				raw = -raw
			}
			if raw > 64<<20 {
				return 0, nil, fmt.Errorf("share: ClientCutText length %d exceeds 64 MiB (read-only view refuses it)", raw)
			}
			f.msgNeed = 8 + int(raw)
		case 150: // EnableContinuousUpdates: 10 bytes
			f.msgNeed = 10
		case 248: // ClientFence: 9 + payload length (the length
			// byte is at offset 8: type + 3 pad + 4 flags + 1
			// length). Forwarded: the server holds framebuffer
			// updates behind the fence reply.
			if len(f.msgBuf) < 9 {
				return 0, nil, nil
			}
			f.msgNeed = 9 + int(f.msgBuf[8])
		case 250: // XVP: 4 bytes. A server-control operation
			// (shutdown/reboot/reset): dropped, never forwarded.
			f.msgNeed = 4
		case 251: // SetDesktopSize: 8 + 16*numScreens (the
			// screen count is at offset 6: type + pad + width
			// + height + count + pad). Resizing changes the
			// server's framebuffer, so it is a server-state
			// change, not display: dropped like XVP. bundled
			// noVNC never sends it in viewOnly mode
			// (_requestRemoteResize returns early).
			if len(f.msgBuf) < 7 {
				return 0, nil, nil
			}
			f.msgNeed = 8 + 16*int(f.msgBuf[6])
		case 255: // QEMU extended key event: 12 bytes. noVNC
			// sends this instead of a plain KeyEvent once the
			// server advertises the pseudo-encoding: input,
			// dropped like any other key event.
			f.msgNeed = 12
		default:
			return 0, nil, fmt.Errorf("share: unknown RFB client message type %d (read-only view refuses unparsable input)", t)
		}
	}
	if len(f.msgBuf) < f.msgNeed {
		return 0, nil, nil
	}
	msg := f.msgBuf[:f.msgNeed]
	f.msgBuf = f.msgBuf[f.msgNeed:]
	need := f.msgNeed
	f.msgNeed = 0
	switch f.msgType {
	case 4, 5, 6, 250, 251, 255:
		// Input or server-control: dropped, never forwarded.
		return need, nil, nil
	default:
		return need, msg, nil
	}
}

// State returns the filter's current handshake state name, for
// diagnostics (the pump logs it with filter errors — round 5 had
// zero daemon-side evidence of the failure).
func (f *RFBFilter) State() string {
	switch f.state {
	case stClientVersion:
		return "client-version"
	case stServerSecList:
		return "server-seclist"
	case stClientSecSel:
		return "client-secselect"
	case stServerChallenge:
		return "server-challenge"
	case stClientResponse:
		return "client-response"
	case stServerSecResult:
		return "server-secresult"
	case stClientInit:
		return "client-init"
	case stServerInit:
		return "server-init"
	case stTyped:
		return "typed"
	case stDead:
		return "dead"
	default:
		return "unknown"
	}
}
