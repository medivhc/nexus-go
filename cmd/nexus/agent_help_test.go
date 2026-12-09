package main

import (
	"strings"
	"testing"
)

// TestAgentHelpExamplesQuoteSteps: the goal is one argument per step
// (submit joins args with newlines), so a help example that passes
// `sh -c '...'` as separate words would teach a three-step task
// whose second step ("-c") fails. Caught live 2026-12-09: the help's
// own first example failed exactly that way. The examples must quote
// the whole step.
func TestAgentHelpExamplesQuoteSteps(t *testing.T) {
	if !strings.Contains(agentUsage, `-- "sh -c 'uname -a'"`) {
		t.Fatal("agent help lost the quoted one-step submit example")
	}
	if !strings.Contains(agentUsage, `-- "sh -c 'sleep 600'"`) {
		t.Fatal("agent help lost the quoted long-task submit example")
	}
	if strings.Contains(agentUsage, "-- sh -c 'uname -a'") ||
		strings.Contains(agentUsage, "-- sh -c 'sleep 600'") {
		t.Fatal("agent help shows an unquoted submit example: its words would become separate steps")
	}
	if !strings.Contains(agentUsage, "One argument is one step") {
		t.Fatal("agent help does not state the one-argument-per-step rule")
	}
}
