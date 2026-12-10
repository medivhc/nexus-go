package control

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/vault"
)

// burstNode is one VaultService behind a loopback listener, for the
// burst/echo tests below.
type burstNode struct {
	self   core.PeerID
	store  *vault.FileVault
	client *Client
}

// burstWrite is one recorded write: the value plus the version the
// writer's store assigned it — exactly what a sync push carries.
type burstWrite struct {
	value string
	ver   vault.Version
}

func newBurstNode(t *testing.T) *burstNode {
	t.Helper()
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := mustPeerID(t)
	v.Self = id
	srv := New()
	srv.RegisterVault(NewVaultService(v))
	addr, err := srv.ListenLoopback(":0")
	if err != nil {
		t.Fatal(err)
	}
	return &burstNode{self: id, store: v, client: NewClient("http://"+addr, nil)}
}

// put stores value under name through the local (CLI) path and
// returns the write as recorded, for replay as a sync push.
func (n *burstNode) put(t *testing.T, name, value string) burstWrite {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := n.client.Vault.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name: name, Secret: []byte(value),
	})); err != nil {
		t.Fatalf("PutSecret(%q): %v", value, err)
	}
	_, ver, err := n.store.GetVersioned(ctx, name)
	if err != nil {
		t.Fatalf("GetVersioned(%q): %v", name, err)
	}
	return burstWrite{value: value, ver: ver}
}

// push delivers one recorded write to this node through the versioned
// sync-push path (the PutSecret RPC with version fields), as the
// vault syncer's clientVault does.
func (n *burstNode) push(t *testing.T, name string, w burstWrite) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := n.client.Vault.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:           name,
		Secret:         []byte(w.value),
		VersionCounter: w.ver.Counter,
		VersionOrigin:  w.ver.Origin[:],
	})); err != nil {
		t.Fatalf("push(%q): %v", w.value, err)
	}
}

func (n *burstNode) get(t *testing.T, name string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := n.client.Vault.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: name}))
	if err != nil {
		t.Fatalf("GetSecret(%q): %v", name, err)
	}
	return string(resp.Msg.GetSecret())
}

// TestVaultBurstEchoConvergesToLatest (I5-E1, M1 — D2 §5.3):
// 5 rapid same-name puts (v1..v5) on A, timely pushes to B, then a
// DELAYED echo of v1 back to A (the push B fired when it first saw
// v1, arriving after A already holds v5). The network must converge
// on the latest write, v5. On the pre-fix baseline the same scenario
// (same test, version-less pushes) converged on v1: the change-gate
// only suppressed identical values, so the stale v1 overwrote v5 on
// arrival.
//
// The pushes here are delivered manually (no OnPut wiring) so the
// arrival order is deterministic: timely v1..v5 to B, then the late
// v1 echo to A.
func TestVaultBurstEchoConvergesToLatest(t *testing.T) {
	a := newBurstNode(t)
	b := newBurstNode(t)

	const name = "e1-burst-key"
	values := []string{"E1-BURST-v1", "E1-BURST-v2", "E1-BURST-v3", "E1-BURST-v4", "E1-BURST-v5"}

	// Burst: 5 rapid puts on A, ~0.6s total in the D2 live run.
	var writes []burstWrite
	for _, v := range values {
		writes = append(writes, a.put(t, name, v))
	}
	// Versions strictly increase, all under A's PeerID.
	for i, w := range writes {
		if w.ver.Counter != uint64(i+1) || w.ver.Origin != a.self {
			t.Fatalf("write #%d version = %+v, want counter %d origin A", i+1, w.ver, i+1)
		}
	}
	// Timely pushes: B receives v1..v5 in order.
	for _, w := range writes {
		b.push(t, name, w)
	}
	if got := b.get(t, name); got != values[4] {
		t.Fatalf("B after timely pushes = %q, want %q", got, values[4])
	}
	// Delayed echo: B's v1 push arrives at A after A holds v5.
	a.push(t, name, writes[0])
	if got := a.get(t, name); got != values[4] {
		t.Fatalf("A after delayed v1 echo = %q, want %q (latest write wins)", got, values[4])
	}
	if got := b.get(t, name); got != values[4] {
		t.Fatalf("B at end = %q, want %q", got, values[4])
	}
}

// TestVaultInterleavedWritersConverge (I5-E1): after the burst above
// converges on v5, B writes v6 — B's counter continues from the
// version it holds (5,A), so v6 is (6,B) and wins everywhere; a
// delayed echo of v5 to B is then ignored.
func TestVaultInterleavedWritersConverge(t *testing.T) {
	a := newBurstNode(t)
	b := newBurstNode(t)

	const name = "e1-interleave-key"
	writes := []burstWrite{a.put(t, name, "E1-INT-v1")}
	for _, v := range []string{"E1-INT-v2", "E1-INT-v3", "E1-INT-v4", "E1-INT-v5"} {
		writes = append(writes, a.put(t, name, v))
	}
	for _, w := range writes {
		b.push(t, name, w)
	}
	if got := b.get(t, name); got != "E1-INT-v5" {
		t.Fatalf("B after burst = %q, want E1-INT-v5", got)
	}

	v6 := b.put(t, name, "E1-INT-v6")
	if v6.ver.Counter != 6 || v6.ver.Origin != b.self {
		t.Fatalf("B's v6 version = %+v, want counter 6 origin B", v6.ver)
	}
	a.push(t, name, v6)
	if got := a.get(t, name); got != "E1-INT-v6" {
		t.Fatalf("A after v6 push = %q, want E1-INT-v6", got)
	}
	// Delayed echo of v5 to B: stale, ignored.
	b.push(t, name, writes[4])
	if got := b.get(t, name); got != "E1-INT-v6" {
		t.Fatalf("B after delayed v5 echo = %q, want E1-INT-v6", got)
	}
	if got := a.get(t, name); got != "E1-INT-v6" {
		t.Fatalf("A at end = %q, want E1-INT-v6", got)
	}
}
