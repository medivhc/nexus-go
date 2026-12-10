package relay

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/transport"
)

// captureLogger records Server log lines for dispatch tests.
type captureLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *captureLogger) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *captureLogger) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// TestDispatchFileStreamRefusedExplicitly (M7, I5 A3): a 0x04 file
// stream reaches a V1 daemon, which has the stream type reserved but
// no workspace handler yet. It must be refused explicitly — logged
// as "workspace not implemented in V1" and closed — never mistaken
// for an unknown stream kind, and never left hanging.
func TestDispatchFileStreamRefusedExplicitly(t *testing.T) {
	self, _ := mustSelf(t)
	clientPeer := mustPeerID(t)
	logs := &captureLogger{}
	srv := &Server{
		Self:   self,
		Logger: logs,
	}
	serverConn := newFakeConn(self, clientPeer)

	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	go srv.handleStream(context.Background(), serverConn, &fakeStream{Conn: serverEnd})
	if _, err := clientEnd.Write([]byte{byte(transport.StreamFile)}); err != nil {
		t.Fatal(err)
	}
	// The server closes the stream: the client end reads EOF.
	_ = clientEnd.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := clientEnd.Read(buf); err != io.EOF {
		t.Fatalf("read on refused file stream = %v, want EOF (stream closed)", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if logs.contains("workspace not implemented in V1") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("server never logged the M7 unimplemented refusal")
}
