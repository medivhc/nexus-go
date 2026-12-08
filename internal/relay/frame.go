package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"
)

// MaxFrameSize caps one length-prefixed frame (16 MiB). A peer announcing
// a larger frame is treated as a protocol error, not an allocation.
const MaxFrameSize = 16 << 20

var errFrameTooLarge = errors.New("relay: frame exceeds 16 MiB")

// WriteRawFrame writes one frame: uvarint length prefix + payload.
func WriteRawFrame(w io.Writer, payload []byte) error {
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(len(payload)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return fmt.Errorf("relay: write frame header: %w", err)
	}
	if len(payload) == 0 {
		return nil
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("relay: write frame payload: %w", err)
	}
	return nil
}

// ReadRawFrame reads one length-prefixed frame.
func ReadRawFrame(r io.Reader) ([]byte, error) {
	size, err := binary.ReadUvarint(byteReader{r})
	if err != nil {
		return nil, fmt.Errorf("relay: read frame header: %w", err)
	}
	if size > MaxFrameSize {
		return nil, errFrameTooLarge
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("relay: read frame payload: %w", err)
	}
	return buf, nil
}

// WriteFrame marshals msg and writes it as one frame.
func WriteFrame(w io.Writer, msg proto.Message) error {
	b, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("relay: marshal frame: %w", err)
	}
	return WriteRawFrame(w, b)
}

// ReadFrame reads one frame and unmarshals it into msg.
func ReadFrame(r io.Reader, msg proto.Message) error {
	b, err := ReadRawFrame(r)
	if err != nil {
		return err
	}
	if err := proto.Unmarshal(b, msg); err != nil {
		return fmt.Errorf("relay: unmarshal frame: %w", err)
	}
	return nil
}

// WriteStatusFrame writes one status frame: payload[0] is 0x00 (ok) or
// 0x01 (error); the rest is the message body (protobuf on ok, UTF-8 error
// text on failure). Status frames let the manager / relay report *why* a
// join or relay establishment was refused instead of just closing the
// stream (R134: diagnostics carry a reason, not a bare error code).
func WriteStatusFrame(w io.Writer, ok bool, payload []byte) error {
	buf := make([]byte, 0, len(payload)+1)
	if ok {
		buf = append(buf, 0x00)
	} else {
		buf = append(buf, 0x01)
	}
	buf = append(buf, payload...)
	return WriteRawFrame(w, buf)
}

// ReadStatusFrame reads one status frame. On ok it returns the body; on
// refusal it returns an error carrying the peer's reason text.
func ReadStatusFrame(r io.Reader) ([]byte, error) {
	b, err := ReadRawFrame(r)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("relay: empty status frame")
	}
	if b[0] != 0x00 {
		return nil, fmt.Errorf("relay: refused: %s", string(b[1:]))
	}
	return b[1:], nil
}

// WriteKind writes the one kind byte that starts every stream (DESIGN §4).
func WriteKind(w io.Writer, kind byte) error {
	_, err := w.Write([]byte{kind})
	return err
}

// ReadKind reads the one kind byte that starts an accepted stream.
func ReadKind(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, fmt.Errorf("relay: read stream kind: %w", err)
	}
	return b[0], nil
}

// byteReader adapts an io.Reader to io.ByteReader for binary.ReadUvarint.
type byteReader struct{ r io.Reader }

func (b byteReader) ReadByte() (byte, error) {
	var buf [1]byte
	if _, err := io.ReadFull(b.r, buf[:]); err != nil {
		return 0, err
	}
	return buf[0], nil
}
