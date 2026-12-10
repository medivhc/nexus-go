# nexus-go

Personal distributed workspace network, rewritten in Go. One person's devices
form a network: terminal, published services, file workspace, agent runtime.
No interop with the Rust nexus-next nodes or protocol.

- Trust model: a join code opens the door; inside the network there are no
  gates. No roles, no approvals, no per-item authorization.
- Transport: QUIC (quic-go), multipath built in from day one.
- Control plane: one Connect (protobuf over HTTP) API for the CLI, the web
  console, and agents.
- UI: web management console first (design drafts in Stitch), then Android.

## Docs

- `SCOPE.md` — requirements (final state, no history)
- `DESIGN.md` — architecture, 14 modules (M1–M14), parallel work plan

## Connection policy changes reach members within 5 minutes

`nexus connconfig issue` changes connection policy only — which relays
members may use, rendezvous, transit, max hops. It does not change the
roster, so it propagates on a different clock than joins and revocations:

- **The manager itself applies the new policy within ~10s** (its daemon
  re-reads `connconfig.json` on a 10s poll). The daemon log confirms it:
  `connection config: applied vN (...)`.
- **Members learn it at their next roster sync, at most 5 minutes later.**
  Members pull roster + config from the manager every 5 minutes
  (`RosterSyncInterval`). The manager's push notice only carries the
  *roster* version, so a config-only change — no roster version bump —
  sends no notice; the next 5-minute pull compares both versions and
  pulls, applies, and persists the new config. This is by design, not a
  bug: the pull gate is the OR of the two versions, so a config-only
  change is never missed, only delayed.
- **Roster changes are not delayed.** Joins and revocations bump the
  roster version, the manager's notice fires, and members pull within
  seconds — the 5-minute bound applies to config-only changes.
- **To pull immediately** on a member, run `nexus devices --refresh`:
  it queries the manager's versions (roster + config) and pulls right
  away when either is newer.
- **To confirm a member has the new policy**, run `nexus connconfig show`
  on that member: it reads the config the member holds and prints its
  version. `nexus devices` also shows when the last sync ran
  (`last sync … ago`). Until the member's shown version matches the
  issued one, the old policy is still in force there.
- **Future:** when a push/notice channel for config changes lands,
  members will learn config-only changes in seconds like roster changes,
  and this section will be updated. Until then, plan policy changes with
  the 5-minute bound in mind.

## Build

```sh
go build ./...
go run ./tools   # layering check (core must not touch OS/net/clock)
buf lint         # proto lint (CI runs this before codegen; never skip)
buf generate     # regenerate gen/ + gen/openapi; must be zero-diff
```

## Status

v0.1.0 is released (tag `v0.1.0`, 2026-12-10). Development continues on `main`:
v0.1.1 fixes what the v0.1.0 acceptance pass found — the console overview's
topology collision and network-wide service count, the stale "服务未知"
capability placeholder, the Network page's bare controller error, and the
control-package test flake that failed the v0.1.0 `build` check. See
`DESIGN.md` §7 for the iteration plan; the build steps are the "Build"
section above (there is no separate BUILD.md in this repository).
