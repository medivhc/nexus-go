package agent

import (
	"sync"
)

// Meter is the cost ledger for one task (M2, I5 A3). A tool whose
// calls incur a real-world cost (an LLM call, a paid API) reports
// it through CostReporter; the Runner adds it here and enforces
// Budget.MaxCostCents. The ledger is monotonic: a report of zero or
// less adds nothing, so a tool can never un-spend.
//
// V1 has no metered tool, so every V1 task meters zero and a cost
// budget can never trip — the framework is real (enforced, tested
// with a fake metered tool) but the numbers are honest: zero means
// "nothing reported a cost", never an invented estimate. The day a
// metered tool lands, it implements CostReporter and the budget
// starts tripping with no Runner change.
type Meter struct {
	mu    sync.Mutex
	cents int64
}

// Add records n cents of metered cost. Non-positive reports are
// ignored: cost only accrues.
func (m *Meter) Add(n int64) {
	if n <= 0 {
		return
	}
	m.mu.Lock()
	m.cents += n
	m.mu.Unlock()
}

// Total reports the metered cost so far, in cents.
func (m *Meter) Total() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cents
}

// CostReporter is implemented by a Tool whose calls incur a metered
// cost. CostCents reports the cost, in cents, of the tool's most
// recent Run in this task; the Runner reads it after every step. A
// tool that does not implement this interface reports zero. The
// value must come from the tool's own accounting (its API response's
// usage record, or equivalent) — never an estimate.
type CostReporter interface {
	CostCents() int64
}
