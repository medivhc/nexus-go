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

## Build

```sh
go build ./...
go run ./tools   # layering check (core must not touch OS/net/clock)
buf lint         # proto lint (CI runs this before codegen; never skip)
buf generate     # regenerate gen/ + gen/openapi; must be zero-diff
```

Status: scaffold (iteration I1 in progress). See `DESIGN.md` §7 for the
iteration plan and `../nexus-go-rewrite/BUILD.md` for the live build log.
