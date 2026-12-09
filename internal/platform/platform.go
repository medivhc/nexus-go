package platform

import "runtime"

// OS identifies the operating system the daemon is running on. Values
// are the runtime.GOOS spellings, so Current().String() round-trips
// with runtime.GOOS.
type OS string

const (
	Linux   OS = "linux"
	Darwin  OS = "darwin"
	Windows OS = "windows"
	Android OS = "android"
	Unknown OS = "unknown"
)

// Current returns the OS this binary was built for. Android is a
// distinct GOOS (B1, gomobile); it is recognised here so later waves
// can branch on it without touching this file.
func Current() OS {
	switch runtime.GOOS {
	case "linux":
		return Linux
	case "darwin":
		return Darwin
	case "windows":
		return Windows
	case "android":
		return Android
	default:
		return Unknown
	}
}

func (o OS) String() string { return string(o) }

// Arch returns runtime.GOARCH (amd64, arm64, ...).
func Arch() string { return runtime.GOARCH }

// IsUnix reports whether the OS has Unix process/signal semantics
// (fork/exec model, setsid, SIGWINCH/SIGHUP). Windows is the only
// supported non-Unix target today.
func (o OS) IsUnix() bool { return o == Linux || o == Darwin || o == Android }

// IsWindows reports whether the OS is Windows.
func (o OS) IsWindows() bool { return o == Windows }

// IsDarwin reports whether the OS is macOS.
func (o OS) IsDarwin() bool { return o == Darwin }

// IsLinux reports whether the OS is Linux.
func (o OS) IsLinux() bool { return o == Linux }
