package terminal

import (
	"context"
	"testing"
	"time"
)

// TestRunExecNoLaneLoss is a regression test for the StdoutPipe +
// cmd.Wait race (found in I2 integration, 2026-12-09): Wait closes
// the pipe read ends as soon as the process exits, so a copy
// goroutine that had not yet read the buffered bytes lost a whole
// lane — about 1 in 300 fast execs came back with an empty lane and
// the right exit code. RunExec now writes directly (os/exec owns the
// copies and Wait awaits them); this test must never see an empty
// lane again.
func TestRunExecNoLaneLoss(t *testing.T) {
	ex := NewLocalExecutor()
	for i := 0; i < 300; i++ {
		res, err := ex.RunExec(context.Background(), []string{"sh", "-c", "echo out; echo err >&2; exit 3"}, nil, 30*time.Second)
		if err != nil {
			t.Fatalf("iter %d: RunExec: %v", i, err)
		}
		if string(res.Stdout) != "out\n" || string(res.Stderr) != "err\n" {
			t.Fatalf("iter %d: stdout=%q stderr=%q exit=%d", i, res.Stdout, res.Stderr, res.ExitCode)
		}
		if res.ExitCode != 3 {
			t.Fatalf("iter %d: exit=%d, want 3", i, res.ExitCode)
		}
	}
}
