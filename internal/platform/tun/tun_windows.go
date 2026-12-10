package tun

// Windows: TUN is not implemented in this track (R43, Linux first).
// A Windows TUN device needs the wintun driver installed (a signed
// driver install) — system install work (R146, wave C3), not the
// minimal system operations this track owns. Returning
// ErrUnsupported here (instead of a half-working driver) keeps the
// daemon honest: it serves QUIC without TUN and doctor says so,
// rather than claiming a TUN interface that does not exist.
func Open(cfg Config) (Device, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}
