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
//
// I4 verdict (遗留 14, evaluated 2026-12-09): v1.19.34 is the latest
// mihomo release (`go list -m -versions` tops out at v1.19.34), so
// there is no upgrade that fixes the race — the skip stays, and the
// external-controller is back in the entry config (it is the other
// half of the same upstream race: the controller server's first log
// line races log.SetLevel during hub.Parse). The controller was
// re-added deliberately for live diagnosis; the -race skip is the
// documented cost, not a regression. No matching upstream issue was
// found by web search (the race is in mihomo's own globals, not in
// a filed report we could link). Re-verified with the controller
// back, 2026-12-09: the skip was temporarily flipped off and the
// four Entry tests were run under -race — DATA RACE fired in 2 of
// 4 (TestEntryServesInternalOverSOCKS5AndHTTP,
// TestEntryInternalSOCKSRefusesPublic), both stacks entirely inside
// metacubex/mihomo (log.SetLevel at log/log.go:79 vs
// hub/route.start Infoln at hub/route/server.go:178), no nexus-go
// frame on either side. Skip restored unchanged after the run.
// Re-confirmed by a second, independent flip-off run the same
// day (same 2-of-4 failures, same stacks). If a
// later mihomo release fixes the race, drop this skip and re-run
// the Entry tests under -race (they are written to run there —
// only this const gates them).
const raceDetectorEnabled = true
