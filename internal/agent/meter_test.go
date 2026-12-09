package agent

import (
	"context"
	"testing"
)

// meteredFakeTool is a Tool that reports a fixed cost per call (M2):
// the stand-in for the metered tool V1 does not have yet. It lets the
// enforcement path be tested without inventing a real billing source.
type meteredFakeTool struct {
	cost int64
}

func (t *meteredFakeTool) Name() ToolRef { return "metered_test" }

func (t *meteredFakeTool) Run(ctx context.Context, args map[string]any, onChunk func(stream string, data []byte)) (string, error) {
	return "metered-ok", nil
}

func (t *meteredFakeTool) CostCents() int64 { return t.cost }

func TestMeterAddAndTotal(t *testing.T) {
	m := &Meter{}
	m.Add(150)
	m.Add(0)
	m.Add(-50) // cost only accrues: never un-spends
	if got := m.Total(); got != 150 {
		t.Fatalf("Total = %d, want 150", got)
	}
	m.Add(50)
	if got := m.Total(); got != 200 {
		t.Fatalf("Total = %d, want 200", got)
	}
}

// TestCostBudgetTrips (M2, I5 A3): a task whose metered cost passes
// its MaxCostCents ends budget_exceeded, and the incurred cost is
// recorded in task.json.
func TestCostBudgetTrips(t *testing.T) {
	r := newTestRunner(t)
	r.tool["metered_test"] = &meteredFakeTool{cost: 150}
	id, err := r.Submit(context.Background(), Task{
		Goal:  "tool:metered_test {}\ntool:metered_test {}",
		Tools: []ToolRef{"metered_test"},
		Budget: Budget{
			MaxSteps:     10,
			MaxCostCents: 250,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := r.Events(id)
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, ch)
	if end.Type != EventBudgetExceeded {
		t.Fatalf("terminal event = %q, want %q (detail %q)", end.Type, EventBudgetExceeded, end.Detail)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.CostCents != 300 {
		t.Fatalf("record cost_cents = %d, want 300 (two 150-cent steps)", sum.Record.CostCents)
	}
	if sum.Record.MaxCostCents != 250 {
		t.Fatalf("record max_cost_cents = %d, want 250", sum.Record.MaxCostCents)
	}
	if sum.Record.Status != "failed" {
		t.Fatalf("record status = %q, want failed (budget_exceeded closes as failed)", sum.Record.Status)
	}
}

// TestCostBudgetAtLimitAllowed: a total exactly at the limit is
// allowed — only strictly over trips.
func TestCostBudgetAtLimitAllowed(t *testing.T) {
	r := newTestRunner(t)
	r.tool["metered_test"] = &meteredFakeTool{cost: 100}
	id, err := r.Submit(context.Background(), Task{
		Goal:  "tool:metered_test {}\ntool:metered_test {}",
		Tools: []ToolRef{"metered_test"},
		Budget: Budget{
			MaxSteps:     10,
			MaxCostCents: 200,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := r.Events(id)
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, ch)
	if end.Type != EventDone {
		t.Fatalf("terminal event = %q (%s), want done (200 cents is at, not over, the limit)", end.Type, end.Detail)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.CostCents != 200 {
		t.Fatalf("record cost_cents = %d, want 200", sum.Record.CostCents)
	}
}

// TestCostBudgetZeroMeansNoLimit: MaxCostCents 0 is "no cost limit"
// (the same convention as a zero MaxSteps/Timeout meaning default),
// so a metered task with no budget set never trips.
func TestCostBudgetZeroMeansNoLimit(t *testing.T) {
	r := newTestRunner(t)
	r.tool["metered_test"] = &meteredFakeTool{cost: 150}
	id, err := r.Submit(context.Background(), Task{
		Goal:  "tool:metered_test {}\ntool:metered_test {}",
		Tools: []ToolRef{"metered_test"},
		Budget: Budget{
			MaxSteps:     10,
			MaxCostCents: 0,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := r.Events(id)
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, ch)
	if end.Type != EventDone {
		t.Fatalf("terminal event = %q (%s), want done (zero cost budget means no limit)", end.Type, end.Detail)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.CostCents != 300 {
		t.Fatalf("record cost_cents = %d, want 300 (metered, but unlimited)", sum.Record.CostCents)
	}
}

// TestUnmeteredTaskCostsZero: a V1 task (no tool reports a cost)
// records cost_cents 0 — the honest zero, not an estimate.
func TestUnmeteredTaskCostsZero(t *testing.T) {
	r := newTestRunner(t)
	id, err := r.Submit(context.Background(), Task{
		Goal:  "echo hello-meter",
		Tools: []ToolRef{ToolTerminalExec},
		Budget: Budget{
			MaxSteps:     10,
			MaxCostCents: 100,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := r.Events(id)
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, ch)
	if end.Type != EventDone {
		t.Fatalf("terminal event = %q (%s), want done", end.Type, end.Detail)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.CostCents != 0 {
		t.Fatalf("record cost_cents = %d, want 0 (no V1 tool reports a cost)", sum.Record.CostCents)
	}
}
