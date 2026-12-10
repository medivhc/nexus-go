package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/medivhc/nexus-go/internal/upgrade"
)

// TestRestartArgv covers the watcher's re-exec argv resolution
// (R67): daemon-argv.json first, then the argv Stage recorded in
// upgrade.json, then `daemon` with default flags. The regression
// it guards: the daemon used to delete daemon-argv.json on
// graceful shutdown, and the empty-argv fallback was
// []string{"daemon"} — argv[1:] of that is empty, so the watcher
// exec'd the binary with no subcommand and the daemon never came
// back after an upgrade or a rollback.
func TestRestartArgv(t *testing.T) {
	dir := t.TempDir()
	mgr := &upgrade.Manager{Dir: dir, ExePath: "/bin/nexus", Version: "0.1.0"}

	// 1. Nothing recorded anywhere: `daemon` with default flags,
	// with the subcommand present in argv[1:].
	got := restartArgv(dir, mgr)
	want := []string{"/bin/nexus", "daemon"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("no record: got %q, want %q", got, want)
	}
	if len(got[1:]) == 0 || got[1] != "daemon" {
		t.Fatalf("no record: argv[1:] %q drops the daemon subcommand", got[1:])
	}

	// 2. Status argv only (daemon-argv.json deleted on shutdown by
	// an older binary): the recorded flags win.
	st := upgrade.Status{State: upgrade.StateAwaitingRestart, CurrentVersion: "0.1.0", TargetVersion: "0.1.1", Argv: []string{"/bin/nexus", "daemon", "--listen", ":15551", "--tun", "off"}}
	if err := mgr.SaveStatus(st); err != nil {
		t.Fatalf("SaveStatus: %v", err)
	}
	got = restartArgv(dir, mgr)
	if !reflect.DeepEqual(got, st.Argv) {
		t.Fatalf("status argv: got %q, want %q", got, st.Argv)
	}

	// 3. daemon-argv.json present: it takes precedence over the
	// status record.
	argvDoc := `{"argv":["/bin/nexus","daemon","--listen",":15552"]}`
	if err := os.WriteFile(filepath.Join(dir, "daemon-argv.json"), []byte(argvDoc), 0o600); err != nil {
		t.Fatalf("write daemon-argv.json: %v", err)
	}
	got = restartArgv(dir, mgr)
	want = []string{"/bin/nexus", "daemon", "--listen", ":15552"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("daemon-argv.json: got %q, want %q", got, want)
	}
}
