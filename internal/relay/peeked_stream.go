package relay

import "time"

// peekedStream is a Stream that first replays bytes already read from
// it. The control dispatcher peeks one byte to tell an HTTP exchange
// (Connect over HTTP/1.1, method starting with an ASCII letter) from the
// op-byte exchanges (join / roster-sync / roster-notice, op <= 0x03);
// whichever side wins the peek, the byte is pushed back so the handler
// sees the stream from its first byte.

// peekedStream replays prefix before reading from the wrapped Stream.
type peekedStream struct {
	Stream
	prefix []byte
	off    int
}

// Read returns the replayed prefix first, then the wrapped stream.
func (p *peekedStream) Read(b []byte) (int, error) {
	if p.off < len(p.prefix) {
		n := copy(b, p.prefix[p.off:])
		p.off += n
		return n, nil
	}
	return p.Stream.Read(b)
}

// SetReadDeadline forwards to the wrapped stream when it supports
// deadlines (real QUIC streams do; a stream that cannot take one keeps
// the old unbounded behaviour instead of failing, as in deadline.go).
func (p *peekedStream) SetReadDeadline(t time.Time) error {
	if d, ok := p.Stream.(readDeadliner); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

// SetWriteDeadline forwards to the wrapped stream when it supports
// deadlines, as above.
func (p *peekedStream) SetWriteDeadline(t time.Time) error {
	if d, ok := p.Stream.(writeDeadliner); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}
