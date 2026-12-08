// Package control is the M3 control plane (DESIGN M3): the Connect
// (protobuf over HTTP) API that the CLI, the Web console, doctor and
// agents all talk to — one handler, two mounts.
//
//   - Loopback: Server.ListenLoopback binds 127.0.0.1 only. Local
//     callers (CLI, nexus ui) reach it through client.DialLocal, which
//     reads the address the daemon wrote into daemon.json.
//   - QUIC: the same handler serves 0x01 control streams whose second
//     byte starts an HTTP method (relay.Server.ControlHTTP, wired by
//     the daemon to Server.ServeStream). The peer there is already
//     authenticated by the QUIC handshake (D4: certificate == PeerID).
//
// Trust model (SCOPE §2: a gate before joining, none inside): there are
// no accounts, roles or approvals inside the network. The loopback
// listener is bound to 127.0.0.1 only; the R158 loopback token is NOT
// yet implemented — any local process can call the loopback API, and
// that gap is recorded as I4 debt in server.go, not papered over.
// Methods that only the managing device may perform (Revoke,
// RotateRoot) check the local store for the root private key and
// refuse on members.
//
// Services are registered with RegisterNode / RegisterTerminal /
// RegisterDirectory / RegisterRouting. M3 owns this file and
// NodeService; TerminalService is M4's file, DirectoryService and
// RoutingService are M5's. Nobody writes DoctorService, VaultService
// or AgentService in I2.
package control
