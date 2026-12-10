// Package files implements M7, the file workspace (DESIGN §5 M7,
// SCOPE §5.5: R47–R50, R52, R53, R70). The file workspace is a V1.1
// capability; V1 delivers only the interface, the placeholder
// implementation, and the reserved file stream type (0x04, already
// in internal/transport and proto/nexus/v1/wire.proto).
//
// # What V1 is (and is not)
//
// V1 freezes the Workspace interface so V1.1 can be built against it
// without touching any other module (DESIGN M7: "V1 其他模块不依赖
// M7；M7 的接口冻结后，V1.1 可独立开工"). Nothing in V1 calls it:
// there is no daemon wiring, no sync, no mount, no console page. The
// Stub below implements the interface and every method returns
// ErrNotImplemented — it never pretends to work. A 0x04 stream that
// reaches a V1 daemon is refused explicitly by the relay dispatcher
// (it logs "workspace not implemented in V1" and closes the stream)
// instead of being mistaken for an unknown stream kind.
//
// # What V1.1 adds (not this package's V1 job)
//
// ReadRange over the 0x04 stream, Commit history, Sync between
// peers, Mount into the local filesystem, and the web workspace
// browser (R70). The Version type's shape (hash, counter, or
// hybrid) is decided then; V1 only names the type so the interface
// freezes.
package files
