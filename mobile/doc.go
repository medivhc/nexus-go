// Package mobile is the gomobile adapter for the Android app shell
// (M13, I5-B1). It is the only Go code the Android app talks to: the
// app (Kotlin, android/) binds this package into an .aar and drives a
// Node through it.
//
// Placement rule (SPK-2, B0, verified): this package MUST stay at the
// repository top level. gomobile generates its main package outside
// the module, so it cannot import anything under internal/ — an
// adapter placed under internal/ fails bind before NDK checks run.
// A top-level package may still import internal/... (the internal
// rule is judged by the importing package's path), so the adapter
// reuses the real core code: identity.ValidateJoinCodeFormat for
// join codes and routing.ValidateRule / routing.MatchRule for
// per-app exit rules.
//
// JNI rule (SPK-2, B0, verified): an exported field and a method
// with the same stem collide in the generated JNI symbols
// (redefinition of Java_mobilebind_NodeInfo_setHealth). All Node
// state is therefore unexported, exposed only through accessor
// methods (Health()/SetHealth() style).
//
// gobind type rule: only basic types, strings, errors and plain
// structs of those cross the boundary. No slices of structs, maps,
// channels or interfaces in any exported signature; collections
// cross as JSON strings. And: gobind silently SKIPS any method
// mentioning uint64/uint32/uint16/uint (bind/genjava.go,
// "TODO(crawshaw)"), so the exported API uses int64 for all
// versions and counts — never uint64. A reflection test
// (TestExportedAPIHasNoUint64) guards this: if a uint64 ever
// sneaks into an exported signature, the test fails instead of
// the method vanishing from the .aar.
//
// The adapter is deliberately a state machine plus pure validation,
// not a second daemon: the daemon (control plane) remains the source
// of truth for roster, policy and transport. The Android side keeps
// a policy-version cache (ApplyPolicy/PolicyVersion) fed by the
// daemon, per-app exit rules it owns (R112), the real VPN state
// derived from transport callbacks plus DNS probes (R147/R155), and
// power/keep-alive behaviour (R104/R143). Nothing here changes the
// trust model: joining still needs a short join code (R62/R79).
package mobile
