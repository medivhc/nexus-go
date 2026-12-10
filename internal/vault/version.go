package vault

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/medivhc/nexus-go/internal/core"
)

// Version is the Lamport-style per-name version of a secret (I5-E1,
// M1): a totally ordered (counter, origin) pair. Counter dominates;
// on a tie the origin PeerID breaks it, so two nodes that assign the
// same counter to the same name still agree on which write is newer
// without any clock or coordination. The zero Version is "no version":
// a legacy entry (written before versions existed) or a missing name.
//
// A local Put assigns Next: the stored counter + 1 under the node's
// own PeerID. A received write is adopted only when it is strictly
// newer than the stored version — except the legacy rule (both
// versions zero), which keeps the old last-writer-wins behaviour for
// pre-version traffic (R65 degradation). Because adoption only ever
// moves a stored version forward, the stored counter is also the
// node's per-name Lamport clock: no separate clock state is kept,
// and the clock survives a restart because the version is persisted
// with the value.
type Version struct {
	Counter uint64
	Origin  core.PeerID
}

// IsZero reports whether v is the zero Version (no version).
func (v Version) IsZero() bool {
	return v.Counter == 0 && v.Origin == core.PeerID{}
}

// Compare orders versions: counter first, origin bytes on a tie.
// -1 / 0 / +1 like bytes.Compare.
func (v Version) Compare(o Version) int {
	if v.Counter != o.Counter {
		if v.Counter < o.Counter {
			return -1
		}
		return 1
	}
	return bytes.Compare(v.Origin[:], o.Origin[:])
}

// Next returns the version a local write assigns after v: one past
// the stored counter, under origin's PeerID.
func (v Version) Next(origin core.PeerID) Version {
	return Version{Counter: v.Counter + 1, Origin: origin}
}

// versionLen is the on-disk size of a marshalled Version: 8-byte
// big-endian counter + 32-byte origin.
const versionLen = 8 + 32

// Marshal encodes v as versionLen bytes for the <name>.ver sidecar.
func (v Version) Marshal() []byte {
	out := make([]byte, versionLen)
	binary.BigEndian.PutUint64(out, v.Counter)
	copy(out[8:], v.Origin[:])
	return out
}

// ParseVersion decodes versionLen bytes. A wrong length is a damaged
// sidecar, never a version: callers treat it as zero (legacy).
func ParseVersion(b []byte) (Version, error) {
	if len(b) != versionLen {
		return Version{}, fmt.Errorf("vault: version sidecar has %d bytes, want %d", len(b), versionLen)
	}
	var v Version
	v.Counter = binary.BigEndian.Uint64(b)
	copy(v.Origin[:], b[8:])
	return v, nil
}

// VersionFromProto builds a Version from the PutSecretRequest /
// GetSecretResponse version fields. Absent fields (counter 0, empty
// origin) give the zero Version. A versioned write always carries
// its origin, so a counter without an origin, or an origin of the
// wrong length, is a protocol error, reported so the service can
// refuse it instead of silently mistaking it for another node's
// write. The caller decides "unversioned" (both fields absent) from
// the request itself — this function only validates and decodes.
func VersionFromProto(counter uint64, origin []byte) (Version, error) {
	if len(origin) == 0 {
		if counter != 0 {
			return Version{}, fmt.Errorf("vault: version counter %d without a version origin (a versioned write always carries its writer's PeerID)", counter)
		}
		return Version{}, nil
	}
	if len(origin) != len(core.PeerID{}) {
		return Version{}, fmt.Errorf("vault: version origin has %d bytes, want %d (a PeerID)", len(origin), len(core.PeerID{}))
	}
	var v Version
	v.Counter = counter
	copy(v.Origin[:], origin)
	return v, nil
}
