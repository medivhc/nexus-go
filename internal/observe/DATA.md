# M12 data caliber (R106 / R119 / R120)

V1 records live in two places: the daemon's in-memory ring (latest
1024 envelopes, `Recorder.Events`) and the JSON-lines file
`~/.nexus/observe/connections.jsonl` (one envelope per line, rotated
at 8 MiB to `connections.jsonl.1`). `nexus observe` reads the file.
No other store exists in V1; the OTel exporter (V1.x) reads the same
`Observe` interface.

## Envelope

```json
{"type": "connection", "at": "2026-12-09T08:00:00Z", "event": {...}}
```

`type` is one of: `connection`, `route-decision`, `rule-change`,
`task-start`, `task-end`, `service-health`, `dns`.

## What is never recorded

- Message bodies / stream payloads (only lengths, when known).
- Secret values: Vault secrets, join codes, recovery codes,
  loopback tokens, API keys, passwords, `Authorization` headers.
- Anything a call site passes in a free-text field is passed through
  `Redact` at record time (see `internal/observe/redact.go`); the
  field caliber below lists which fields are free text.

Enforcement is tested: `TestRecorderRedactsSecrets` feeds a fake
secret/token/join-code through every free-text field and asserts the
stored record contains none of them; `TestRedact` covers the logger
path line by line.

## Per-event caliber

### connection (R106, R120)

| field | meaning | free text? |
|---|---|---|
| id | random 16-hex correlation id (`NewID`) | no |
| kind | `quic-peer` \| `service` \| `proxy-outbound` | no |
| direction | `in` \| `out` | no |
| peer | hex PeerID of the remote end ("" if unknown) | no |
| local_addr / remote_addr | socket addresses | no |
| service | `<service>.<device>.internal` for service streams | no |
| via | `direct` \| `relay` | no |
| relay_peer | hex PeerID of the relay when via=relay | no |
| rule | matched rule name/id for this connection | no |
| exit | exit the rule selected: `direct` \| `relay` \| `local` | no |
| status | `ok` \| `failed` | no |
| error | failure reason | **yes — redacted** |
| rtt_ms | handshake/dial round-trip, 0 = unknown | no |
| duration_ms / bytes_in / bytes_out | when known at record time, else 0 | no |

R120 traceability is per-record, not a cross-event join: each
connection record carries its own rule, exit and actual path
(via + relay peer). Correlation across records (dial → service
stream) uses `id` where the same operation produces both, and
(destination, time window) otherwise.

Emitted for: every QUIC peer connection established or failed
(transport dial/accept), every relayed leg (pool `DialVia`), every
service stream accepted or dialled (routing dispatcher /
`DialService`). Happy-Eyeballs losers are not recorded individually:
only the winning connection and a final dial failure are. One
exception: first-join relay legs via `DialViaAddr` are recorded at
the transport layer as the dial to the relay, not as a logical leg
(the relay's identity is learned from its certificate mid-dial).

### route-decision (G05)

Destination, matched rule, action (`direct` | `relay` |
`local-service` | `block`), via, reason (redacted), probed RTT when
`ExplainProbed` ran. Emitted by `Engine.Explain` /
`ExplainProbed` — every decision, including the local-service and
block outcomes.

### rule-change (G05)

Rule id, action (`add` | `update` | `remove` | `apply`), summary
(rule app/domain/CIDR/action — rules carry no secrets; still
redacted), actor device/peer name. Emitted on the success path of
`Engine.SetRule` (I4 seam: the engine stub and the handler wiring
exist in V1; the m5 track implements the rule store behind it).

### task-start / task-end

`kind` is `terminal-session` in V1 (terminal Manager session open /
process exit) and `agent-task` for M9, which calls the same two
methods. `name` is the redacted command/label, `owner` the peer
hex, `status` `started` | `finished` | `failed` | `cancelled`,
`exit_code` -1 when unknown. Command arguments are never recorded
verbatim beyond the redacted command line — a secret passed on a
command line is caught by the secret key rules.

### service-health (R119)

Service name, device, health (`ok` | `unknown`), latency of the
probe (TCP connect to the local port, ms), port, proto. Emitted at
`Publish` time (local-port probe) and on every accepted service
stream (loopback dial latency). "Unknown" means nothing is listening
on the port right now — the service stays published; it is not a
failure. Latency is a point sample, not a percentile; aggregation
is V1.x work.

### dns (R106)

Name, source (`internal` — `.internal` names resolved against the
roster, never sent to public DNS), result (resolved addresses or
service name), status, error (redacted), latency. Public DNS
resolution happens inside mihomo and is not visible to Go code, so
it is not recorded in V1 — the record covers the DNS decisions the
daemon itself makes, and says so rather than pretending to cover
mihomo-internal lookups.

## Retention

- Ring: latest 1024 envelopes in memory, process lifetime.
- File: append-only JSONL, rotate at 8 MiB to one `.1` generation.
  No automatic deletion beyond that; operators may truncate the
  file while the daemon runs (the sink reopens on rotation only —
  truncating externally is safe: the open fd keeps appending at its
  offset, so prefer `mv` + SIGHUP-free rotation via the size cap).
