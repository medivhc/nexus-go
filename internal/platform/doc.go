// Package platform is the M13 platform adaptation layer (DESIGN §5,
// SCOPE R81/R82): OS/arch detection, daemon state paths, process
// lifecycle wiring, and the reserved hook point for system-service
// installation (R146, wave C3).
//
// Layering (DESIGN §2): drivers — TUN, process, file, system-service
// adapters — live only in this package and in per-module driver_*.go
// files. internal/core never imports this package (enforced by
// tools/check.go). Higher modules import platform; platform imports
// nothing from other internal modules.
//
// Shared surface with wave-B track B3 (TUN): B3 owns
// internal/platform/tun and driver_tun_*.go files. This track owns the
// skeleton files in this directory only. The tun subpackage may import
// platform (for OS detection); platform must never import tun, so the
// dependency stays one-way and the two tracks merge without cycles.
//
// Scope of this track (I5-B2): the daemon builds and runs on macOS and
// Windows. System-level install/keep-alive (R146) is explicitly out of
// scope — only the ServiceInstaller interface position is reserved.
package platform
