package doctor

import (
	"context"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// TestCheckRelayCounters (I5-E2, m3): the doctor run surfaces the
// relay accept/dial counters — the minimal production consumer for
// AcceptCounts / DialFailureCounts, which previously had no reader
// outside tests. Counts recorded before the run appear in the
// check's detail (the counters are process-global, so the test
// asserts its own delta is present, not an absolute total).
func TestCheckRelayCounters(t *testing.T) {
	id, priv := testIdentity(t)
	store := &fakeStore{
		selfID:   id,
		selfPriv: priv,
		root:     identity.RootKey{Public: id[:]},
		roster:   []core.Device{},
	}
	before := sumCounts(relay.AcceptCounts())
	beforeDial := relay.DialFailureCounts()["timeout"]
	relay.RecordAccept(true, nil)
	relay.RecordAccept(false, context.DeadlineExceeded)
	relay.RecordDialFailure(context.DeadlineExceeded)

	r := newTestRunner(t, t.TempDir(), store, nil)
	report, _ := runAll(t, r)
	c := findCheck(t, report.Checks, "relay-counters")
	if c.Status != StatusPass {
		t.Fatalf("relay-counters = %+v, want pass", c)
	}
	// The detail must carry the recorded outcomes.
	if !strings.Contains(c.Detail, "ok=") || !strings.Contains(c.Detail, "timeout=") {
		t.Fatalf("relay-counters detail = %q, want the recorded accept/dial counts", c.Detail)
	}
	// And the delta must be exactly what this test recorded.
	after := relay.AcceptCounts()
	afterDial := relay.DialFailureCounts()
	if sumCounts(after)-before != 2 {
		t.Fatalf("accept counts delta = %v, want +2", after)
	}
	if afterDial["timeout"]-beforeDial != 1 {
		t.Fatalf("dial failure counts delta = %v, want timeout +1", afterDial)
	}
}

func sumCounts(m map[string]uint64) uint64 {
	var n uint64
	for _, v := range m {
		n += v
	}
	return n
}
