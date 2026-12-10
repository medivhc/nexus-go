package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// TestPollConnConfigOnceLogsCorruptFileOnce (I5-A2, review N4): a
// corrupt or badly-signed connconfig.json must log once per distinct
// failure, not once per 10s poll tick; a changed failure logs again;
// recovery logs once; a good config applies exactly once and later
// ticks stay silent.
func TestPollConnConfigOnceLogsCorruptFileOnce(t *testing.T) {
	home := writeDoctorHome(t, true)
	store, err := identity.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := store.Self()
	pool := relay.NewPool(nil, store, self)
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	elog := &connConfigErrorLog{}

	count := func(substr string) int { return strings.Count(buf.String(), substr) }

	// 1. Corrupt JSON: three ticks, one line.
	if err := os.WriteFile(filepath.Join(home, relay.ConnConfigFileName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		pollConnConfigOnce(home, pool, logger, elog)
	}
	if got := count("connection config: read"); got != 1 {
		t.Fatalf("corrupt file: %d read-error lines after 3 ticks, want 1\nlog:\n%s", got, buf.String())
	}

	// 2. A *different* corruption logs again, once.
	if err := os.WriteFile(filepath.Join(home, relay.ConnConfigFileName), []byte("[1,2"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		pollConnConfigOnce(home, pool, logger, elog)
	}
	if got := count("connection config: read"); got != 2 {
		t.Fatalf("changed corruption: %d read-error lines, want 2\nlog:\n%s", got, buf.String())
	}

	// 3. File removed (the normal member state): one recovery line,
	// then silence.
	if err := os.Remove(filepath.Join(home, relay.ConnConfigFileName)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		pollConnConfigOnce(home, pool, logger, elog)
	}
	if got := count("readable again"); got != 1 {
		t.Fatalf("recovery: %d recovery lines, want 1\nlog:\n%s", got, buf.String())
	}

	// 4. Badly-signed v1: three ticks, one apply-failure line, and
	// the default policy stays in force.
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	cfg := relay.DefaultConnectionConfig()
	cfg.Version = 1
	sig, err := relay.SignConnectionConfig(root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0xff // corrupt the signature, keep the JSON valid
	bad := relay.SignedConnectionConfig{Config: cfg, Signature: sig}
	if err := relay.SaveSignedConnConfig(home, bad); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		pollConnConfigOnce(home, pool, logger, elog)
	}
	if got := count("apply v1 failed"); got != 1 {
		t.Fatalf("bad signature: %d apply-failure lines after 3 ticks, want 1\nlog:\n%s", got, buf.String())
	}
	if pool.ConnectionConfig().Version != 0 {
		t.Fatalf("pool version = %d after bad signature, want 0 (default policy)", pool.ConnectionConfig().Version)
	}

	// 5. The same file, correctly signed: applies once, then ticks
	// stay silent (the version is no longer newer).
	sig, err = relay.SignConnectionConfig(root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	good := relay.SignedConnectionConfig{Config: cfg, Signature: sig}
	if err := relay.SaveSignedConnConfig(home, good); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		pollConnConfigOnce(home, pool, logger, elog)
	}
	if got := count("applied v1"); got != 1 {
		t.Fatalf("good config: %d applied lines after 3 ticks, want 1\nlog:\n%s", got, buf.String())
	}
	if pool.ConnectionConfig().Version != 1 {
		t.Fatalf("pool version = %d after good config, want 1", pool.ConnectionConfig().Version)
	}
	if got := count("apply v1 failed"); got != 1 {
		t.Fatalf("good config: apply-failure lines changed to %d, want the 1 from step 4", got)
	}
}
