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
// listener is bound to 127.0.0.1 only and requires the R158 loopback
// token (token.go): the daemon generates a fresh token on every start,
// writes it 0600 to ~/.nexus/control-token, and deletes it on graceful
// stop; loopback callers send it as header X-Nexus-Loopback-Token.
// The QUIC face never sees the token — network peers authenticate by
// certificate PeerID (D4). The token is never logged, and a bad token
// is answered only with "missing or invalid loopback token".
// Methods that only the managing device may perform (Revoke,
// RotateRoot, Invite) check the local store for the root private key and
// refuse on members.
//
// Services are registered with RegisterNode / RegisterTerminal /
// RegisterDirectory / RegisterRouting / RegisterDoctor / RegisterVault.
// M3 owns this file and NodeService; TerminalService is M4's file,
// DirectoryService and RoutingService are M5's, DoctorService is M3's
// (I3), VaultService is M8's (I4). Nobody writes AgentService in I4
// (that is the m9-agent track's file).
package control
