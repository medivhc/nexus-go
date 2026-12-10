package relay

import (
	"net/netip"
	"testing"
)

func mustAddrPort(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return ap
}

func TestSortAddrsForJoiner(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		self  []string
		want  []string
	}{
		{
			// Obs 2, the live case: NU announced its LAN address
			// first; the mesh address shares the manager's /24
			// and must win. Note 172.168.12.x is NOT RFC1918
			// (172.16/12 ends at 172.31), so netip scores it
			// global (2), ahead of the genuinely private
			// 192.168.55.223 (3) — only the mesh winner matters
			// for the bundle, which takes [0].
			name:  "mesh /24 beats LAN first",
			addrs: []string{"192.168.55.223:15441", "10.144.144.66:15441", "172.168.12.223:15441", "172.168.12.1:15441"},
			self:  []string{"10.144.144.1:15441"},
			want:  []string{"10.144.144.66:15441", "172.168.12.223:15441", "172.168.12.1:15441", "192.168.55.223:15441"},
		},
		{
			name:  "drops benchmark range (minor 5)",
			addrs: []string{"198.18.0.1:15441", "198.19.200.3:15441", "10.144.144.66:15441"},
			self:  []string{"10.144.144.1:15441"},
			want:  []string{"10.144.144.66:15441"},
		},
		{
			name:  "drops unusable addresses",
			addrs: []string{"127.0.0.1:15441", "0.0.0.0:15441", "169.254.1.2:15441", "224.0.0.1:15441", "10.144.144.66:15441"},
			self:  []string{"10.144.144.1:15441"},
			want:  []string{"10.144.144.66:15441"},
		},
		{
			name:  "global unicast beats other private",
			addrs: []string{"192.168.1.5:15441", "8.8.8.8:15441"},
			self:  []string{"10.0.0.1:15441"},
			want:  []string{"8.8.8.8:15441", "192.168.1.5:15441"},
		},
		{
			// 203.0.113.0/24 is TEST-NET-3 (documentation): Go's
			// IsGlobalUnicast is true for it and IsPrivate false,
			// so nothing in netip distinguishes it from a public
			// address — it scores as global. That is a known
			// limitation, not a bug: no real interface carries a
			// documentation address, so it never appears in a
			// roster. Pinned so a future reader does not "fix"
			// it back.
			name:  "documentation range treated as global",
			addrs: []string{"203.0.113.7:15441", "192.168.1.5:15441"},
			self:  []string{"10.0.0.1:15441"},
			want:  []string{"203.0.113.7:15441", "192.168.1.5:15441"},
		},
		{
			name:  "same /16 beats global",
			addrs: []string{"8.8.8.8:15441", "10.144.9.9:15441"},
			self:  []string{"10.144.144.1:15441"},
			want:  []string{"10.144.9.9:15441", "8.8.8.8:15441"},
		},
		{
			name:  "all unusable yields empty",
			addrs: []string{"127.0.0.1:15441", "0.0.0.0:15441"},
			self:  []string{"10.144.144.1:15441"},
			want:  []string{},
		},
		{
			name:  "no self addresses: global first, private last",
			addrs: []string{"192.168.1.5:15441", "8.8.8.8:15441"},
			self:  nil,
			want:  []string{"8.8.8.8:15441", "192.168.1.5:15441"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var addrs, self []netip.AddrPort
			for _, s := range tc.addrs {
				addrs = append(addrs, mustAddrPort(t, s))
			}
			for _, s := range tc.self {
				self = append(self, mustAddrPort(t, s))
			}
			got := SortAddrsForJoiner(addrs, self)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i, w := range tc.want {
				if got[i] != mustAddrPort(t, w) {
					t.Fatalf("position %d: got %v, want %v (full: %v)", i, got[i], w, got)
				}
			}
		})
	}
}
