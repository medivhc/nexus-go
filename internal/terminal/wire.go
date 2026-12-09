package terminal

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Wire frames on a 0x02 terminal stream (daemon to daemon). Frames are
// uvarint-length-prefixed JSON objects, at most MaxFrameBytes. Output
// data rides base64 inside the JSON (encoding/json does it for []byte);
// the 33% overhead is accepted for I2 — the frame layer is control
// traffic plus terminal output, not bulk transfer (bulk is M7's job).
//
// Frame types (field "t"):
//
//	client -> server:
//	  open   {t, id?, cmd, cols, rows}  create a session on this daemon
//	         (id empty: the server assigns one)
//	  attach {t, id, from}              resume a session from byte offset
//	         from in its scrollback
//	  exec   {t, argv, env, timeout_ms} run one command, stream output
//	  input  {t, d}                     stdin bytes for an attached session
//	  resize {t, cols, rows}            window size for an attached session
//	  close  {t, id, kill?}             close a session on this daemon:
//	         kill=true kills its process group, kill=false hangs up
//	         gracefully (SIGHUP); the session is marked dead (kill)
//	         or left to exit on its own (hangup). Replies "ok".
//	server -> client:
//	  opened  {t, id}                   session created
//	  resumed {t, id, from}             attach accepted; replay starts at
//	          from (the oldest scrollback byte still held, if the
//	          requested offset was evicted)
//	  out     {t, s, seq, d}            output chunk: stream s
//	          ("stdout"|"stderr"), absolute byte offset seq
//	  res     {t, code, timeout, truncated}  exec finished
//	  end     {t}                   session ended: no more output will
//	          ever come (process exited / peer revoked). The client
//	          stops re-dialing on this, instead of resuming forever.
//	  ok      {t}                   one-shot exchange accepted
//	          (resize, close)
//	  err     {t, msg}                  refusal; the stream closes after it
//
// A stream carries exactly one exchange: open, attach, or exec. An
// attach stream stays open (input frames in, out frames out) until
// either side closes it; an exec stream closes after res. The kind byte
// 0x02 precedes the first frame and is written/read by the caller, as
// with every other stream kind in this codebase.

type wireFrame struct {
	Type      string            `json:"t"`
	ID        string            `json:"id,omitempty"`
	Command   string            `json:"cmd,omitempty"`
	Cols      int               `json:"cols,omitempty"`
	Rows      int               `json:"rows,omitempty"`
	From      int64             `json:"from,omitempty"`
	Argv      []string          `json:"argv,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	TimeoutMs int64             `json:"timeout_ms,omitempty"`
	Stream    string            `json:"s,omitempty"`
	Seq       int64             `json:"seq,omitempty"`
	Data      []byte            `json:"d,omitempty"`
	Code      int               `json:"code,omitempty"`
	Timeout   bool              `json:"timeout,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Msg       string            `json:"msg,omitempty"`
	// Kill is the close frame's kill flag (close only): true kills
	// the session's process group, false hangs up gracefully.
	Kill bool `json:"kill,omitempty"`
}

var errFrameTooLarge = errors.New("terminal: frame exceeds 1 MiB")

func writeFrame(w io.Writer, f *wireFrame) error {
	b, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("terminal: marshal frame: %w", err)
	}
	if len(b) > MaxFrameBytes {
		return errFrameTooLarge
	}
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(len(b)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return fmt.Errorf("terminal: write frame header: %w", err)
	}
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("terminal: write frame payload: %w", err)
	}
	return nil
}

func readFrame(r io.Reader) (*wireFrame, error) {
	size, err := binary.ReadUvarint(byteReader{r})
	if err != nil {
		return nil, fmt.Errorf("terminal: read frame header: %w", err)
	}
	if size > MaxFrameBytes {
		return nil, errFrameTooLarge
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("terminal: read frame payload: %w", err)
	}
	var f wireFrame
	if err := json.Unmarshal(buf, &f); err != nil {
		return nil, fmt.Errorf("terminal: unmarshal frame: %w", err)
	}
	return &f, nil
}

type byteReader struct{ r io.Reader }

func (b byteReader) ReadByte() (byte, error) {
	var buf [1]byte
	if _, err := io.ReadFull(b.r, buf[:]); err != nil {
		return 0, err
	}
	return buf[0], nil
}

// writeErrFrame best-effort reports a refusal to the peer before the
// stream is closed, so a dialer gets a reason instead of a bare EOF.
// The write is bounded; a failure to report is not itself an error.
func writeErrFrame(s Stream, msg string) {
	_ = s.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = writeFrame(s, &wireFrame{Type: "err", Msg: msg})
	_ = s.SetWriteDeadline(time.Time{})
}

// setFrameDeadline bounds one frame read/write on a stream.
func setFrameDeadline(s Stream, d time.Duration) {
	_ = s.SetReadDeadline(time.Now().Add(d))
	_ = s.SetWriteDeadline(time.Now().Add(d))
}

func clearFrameDeadline(s Stream) {
	_ = s.SetReadDeadline(time.Time{})
	_ = s.SetWriteDeadline(time.Time{})
}
