package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/medivhc/nexus-go/internal/routing"
)

// policyFile is the daemon's --policy-file format (R125 downlink):
// one versioned bundle of rules + exits + constraints, applied
// atomically at daemon start. The field names match the engine's
// rules.json, so a rules.json can be used as a policy file verbatim.
// It is the operator's way to push a whole policy without one RPC
// per rule; single-rule changes go through `nexus route set` and
// land in the same rules.json, and Rollback (engine-level, RPC
// pending — see the proto proposal P-R3) restores a prior version.
type policyFile struct {
	Rules  []routing.Rule     `json:"rules"`
	Exits  []routing.Exit     `json:"exits,omitempty"`
	Policy routing.ExitPolicy `json:"policy"`
}

func loadPolicyFile(path string) (*policyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}
	var f policyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("policy file %s is not valid JSON: %w", path, err)
	}
	return &f, nil
}
