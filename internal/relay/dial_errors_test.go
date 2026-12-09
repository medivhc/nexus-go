package relay

import (
	"errors"
	"testing"
)

// TestClassifyDialError: the reason tags the I5 trigger work counts
// from logs — refused/timeout/reset/unreachable/superseded must be
// told apart, and unknown errors are "other", never dropped.
func TestClassifyDialError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{errors.New("dial tcp 10.0.0.1:4433: connect: connection refused"), "refused"},
		{errors.New("failed to dial: CONNECTION_REFUSED"), "refused"},
		{errors.New("dial: i/o timeout"), "timeout"},
		{errors.New("context deadline exceeded"), "timeout"},
		{errors.New("read: connection reset by peer"), "reset"},
		{errors.New("dial udp: connect: network is unreachable"), "unreachable"},
		{errors.New("dial: no route to host"), "unreachable"},
		{errors.New("stream superseded by a newer connection"), "superseded"},
		{errors.New("boom"), "other"},
		{nil, ""},
	}
	for _, c := range cases {
		if got := ClassifyDialError(c.err); got != c.want {
			t.Errorf("ClassifyDialError(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// TestRecordDialFailureCounts: the counters accumulate per reason.
func TestRecordDialFailureCounts(t *testing.T) {
	before := DialFailureCounts()
	RecordDialFailure(errors.New("connection refused"))
	RecordDialFailure(errors.New("connection refused"))
	RecordDialFailure(errors.New("i/o timeout"))
	after := DialFailureCounts()
	if after["refused"]-before["refused"] != 2 {
		t.Fatalf("refused count delta = %d, want 2", after["refused"]-before["refused"])
	}
	if after["timeout"]-before["timeout"] != 1 {
		t.Fatalf("timeout count delta = %d, want 1", after["timeout"]-before["timeout"])
	}
}
