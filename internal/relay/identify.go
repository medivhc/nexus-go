package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// Manager identify (I4, legacy 3/4 — the no-proto half): a pre-join
// "who are you" exchange that authenticates the manager end to end,
// including over a relay, where TLS ends at the relay and the
// connection peer is only the relay-named target.
//
// Wire: a fresh 0x01 control stream with op byte 0x04 (see
// roster_sync.go for the op table). The client sends one frame with a
// fresh 32-byte nonce; the manager answers with one status frame whose
// body is:
//
//	[manager PeerID 32][root public key 32][signature 64]
//
// signature = ed25519.Sign(managerDevicePriv,
//
//	"nexus-go/manager-identify/v1\x00" || nonce || managerPeerID || rootPublicKey)
//
// The signature is over the manager's DEVICE key, and the verification
// key is the manager PeerID itself (PeerID IS the ed25519 public key),
// so the joiner can verify it without any prior trust in the channel:
// a relay in the middle cannot forge the manager's signature, and the
// nonce binds the answer to this attempt (a replayed answer from an
// earlier attempt carries the wrong nonce).
//
// What it proves: the responder holds the device key for the claimed
// manager PeerID, and the root public key it reports is the one it
// signed for this nonce. What it does NOT prove: that the JoinResponse
// that follows comes from the same manager — that is the response
// signatures' job (I4, legacy 3: response_signature +
// roster_signatures, verified in joinOverConn). Identify closes the
// burn-on-mismatch half (the joiner checks before presenting the
// code) and the relay-path manager-auth half; response-content
// authenticity is the proto half.
//
// The exchange is open to anyone, including non-members: it is the
// pre-join step, and everything it reveals (manager PeerID, root public
// key) is public — `nexus init` prints both.
const (
	// controlOpIdentify is the op byte for the manager-identify
	// exchange on a 0x01 stream.
	controlOpIdentify byte = 0x04
	// identifyNonceLen is the client nonce length.
	identifyNonceLen = 32
	// identifyResponseLen is the response body length:
	// manager PeerID + root public key + signature.
	identifyResponseLen = 32 + 32 + 64
)

// identifyDomain is the domain separator for identify signatures.
const identifyDomain = "nexus-go/manager-identify/v1\x00"

// identifySigningBytes is the exact byte string an identify signature covers.
func identifySigningBytes(nonce []byte, manager core.PeerID, root []byte) []byte {
	var b bytes.Buffer
	b.WriteString(identifyDomain)
	b.Write(nonce)
	b.Write(manager[:])
	b.Write(root)
	return b.Bytes()
}

// IdentifyResult is what a successful identify returns: the manager's
// identity and the root public key it reported, both authenticated by
// the manager's device signature.
type IdentifyResult struct {
	Manager core.PeerID
	Root    []byte // 32-byte root public key
}

// IdentifyHandler serves op 0x04 on the manager: it signs the client's
// nonce with the manager's device key and reports the manager PeerID
// and root public key. Only the managing device answers: Root() fails
// elsewhere, and the handler refuses instead of answering for a network
// it does not manage.
type IdentifyHandler struct {
	Store identity.Store
	// Logger, if non-nil, receives one line per refused identify.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (h *IdentifyHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

// Handle runs one identify exchange on stream.
func (h *IdentifyHandler) Handle(ctx context.Context, stream Stream) error {
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	nonce, err := ReadRawFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("identify: read nonce: %w", err)
	}
	if len(nonce) != identifyNonceLen {
		return h.fail(stream, fmt.Errorf("identify: nonce is %d bytes, want %d", len(nonce), identifyNonceLen))
	}
	self, priv := h.Store.Self()
	if len(priv) == 0 {
		return h.fail(stream, errors.New("identify: this device has no identity key"))
	}
	root, err := h.Store.Root()
	if err != nil {
		return h.fail(stream, errors.New("identify: this device is not the manager"))
	}
	sig := ed25519.Sign(priv, identifySigningBytes(nonce, self, root.Public))
	body := make([]byte, 0, identifyResponseLen)
	body = append(body, self[:]...)
	body = append(body, root.Public...)
	body = append(body, sig...)
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err = WriteStatusFrame(stream, true, body)
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("identify: write response: %w", err)
	}
	return nil
}

// fail refuses the identify with a reason frame (bounded write, as in
// the join handler).
func (h *IdentifyHandler) fail(stream Stream, err error) error {
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, false, []byte(err.Error()))
	clearWriteDeadline(stream)
	h.logf("identify refused: %v", err)
	return err
}

// IdentifyManager runs the client side of the identify exchange: dial
// the manager (direct, forced relay, or direct with relay fallback —
// the same dialManager the join uses), send a fresh nonce, and verify
// the answer.
//
// Verification: the signature must verify under the manager PeerID in
// the answer. When opts.ExpectPeer is set, the answer's manager must be
// exactly that PeerID (verified under the expected key, not just the
// claimed one); when opts.ExpectRootFingerprint is set, the answer's
// root must be exactly that fingerprint. Either mismatch is an error,
// returned BEFORE the caller presents any join code.
//
// An old manager that does not serve op 0x04 (pre-I4 binary) fails the
// exchange: the caller decides what that means (JoinWithOptions fails
// the join when an expectation is set, proceeds legacy otherwise).
func IdentifyManager(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, opts JoinOptions) (IdentifyResult, error) {
	conn, _, err := dialManager(ctx, tr, managerAddrs, opts)
	if err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: dial manager: %w", err)
	}
	defer conn.Close()
	return identifyOverConn(ctx, conn, opts)
}

// identifyOverConn runs the identify exchange over an established
// connection (direct or relayed).
func identifyOverConn(ctx context.Context, conn Conn, opts JoinOptions) (IdentifyResult, error) {
	nonce := make([]byte, identifyNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: nonce: %w", err)
	}
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: open control stream: %w", err)
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: write stream kind: %w", err)
	}
	if err := writeControlOp(stream, controlOpIdentify); err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: write control op: %w", err)
	}
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err = WriteRawFrame(stream, nonce)
	clearWriteDeadline(stream)
	if err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: write nonce: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return IdentifyResult{}, fmt.Errorf("identify: manager refused: %w", err)
	}
	if len(body) != identifyResponseLen {
		return IdentifyResult{}, fmt.Errorf("identify: bad response (%d bytes, want %d)", len(body), identifyResponseLen)
	}
	var manager core.PeerID
	copy(manager[:], body[0:32])
	root := append([]byte(nil), body[32:64]...)
	sig := body[64:128]
	// Verify under the EXPECTED key when one is set: the responder
	// must prove it holds the expected manager's device key, not just
	// some key. Without an expectation, verify under the claimed
	// manager PeerID — that still proves the responder owns that
	// identity (a relay cannot forge it).
	verifyKey := manager
	if opts.ExpectPeer != (core.PeerID{}) {
		if manager != opts.ExpectPeer {
			return IdentifyResult{}, fmt.Errorf("identify: manager identity mismatch: expected peer %x, identified peer %x (the join code was not presented)", opts.ExpectPeer, manager)
		}
		verifyKey = opts.ExpectPeer
	}
	if !ed25519.Verify(ed25519.PublicKey(verifyKey[:]), identifySigningBytes(nonce, manager, root), sig) {
		return IdentifyResult{}, errors.New("identify: manager signature does not verify under the manager PeerID")
	}
	if opts.ExpectRootFingerprint != (core.PeerID{}) && !bytes.Equal(root, opts.ExpectRootFingerprint[:]) {
		return IdentifyResult{}, fmt.Errorf("identify: manager identity mismatch: expected root fingerprint %x, identified root fingerprint %x (the join code was not presented)", opts.ExpectRootFingerprint, root)
	}
	return IdentifyResult{Manager: manager, Root: root}, nil
}
