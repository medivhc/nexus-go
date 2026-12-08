//go:build race

package routing

// raceDetectorEnabled reports whether this test binary was built with
// -race. Entry tests (real embedded mihomo) skip under -race: mihomo
// v1.19.34 has an upstream data race in adapter/inbound package
// globals (SetSkipAuthPrefixes/SetAllowedIPs/SetDisAllowedIPs writes
// vs the mixed-port listener's reads), which the detector flags
// intermittently (~1 in 3 runs) with no nexus-go code on any stack.
// Baseline-verified pre-existing at i2@6afed9b, not introduced by any
// nexus-go change. The tests still run in plain `go test ./...`.
// I4 debt: evaluate a mihomo upgrade that fixes the upstream race,
// then drop this skip.
const raceDetectorEnabled = true
