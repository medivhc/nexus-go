package control

import (
	"bytes"
	"context"
	"errors"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/vault"
)

// VaultService is the VaultService handler (M8, I4). It is a thin
// shell over a vault.Vault: the service adds the Connect error
// mapping and the OnPut push hook, nothing else — the store, the
// encryption and the R145 refusal all live in the vault package, so
// the CLI, the console, sync pulls and sync pushes all enforce the
// same rules through this one handler.
type VaultService struct {
	store vault.Vault
	// OnPut, when set, runs after a successful PutSecret that
	// changed the stored value. It must not block: the daemon
	// wires it to the vault syncer's push (launched in its own
	// goroutine). It runs on the RPC handler's goroutine, so a
	// blocking hook would stall the PutSecret response.
	OnPut func(name string)
}

// NewVaultService builds a VaultServiceHandler over v.
func NewVaultService(v vault.Vault) *VaultService {
	return &VaultService{store: v}
}

// PutSecret stores a secret under a name. A recovery code is refused
// with InvalidArgument (R145, vault.ErrRecoveryCode); a bad name, an
// empty secret or an over-large secret likewise. The secret value is
// never logged here or anywhere below.
//
// Two paths, told apart by the version fields (I5-E1, M1):
//   - Versioned (counter or origin present): a sync push from a
//     versioned peer. The write is adopted only when its version is
//     newer than the stored one (or both are the zero legacy
//     version); a stale echo is ignored outright. OnPut fires only
//     when the stored VALUE changed — a newer version carrying the
//     same value updates the stored version silently, so no echo
//     round starts.
//   - Unversioned (both fields absent): a local write (CLI /
//     console), or a push from a pre-version peer. The store assigns
//     a fresh version (stored counter + 1 under this node's PeerID),
//     so a legacy push degrades to the old last-writer-wins
//     behaviour (R65) instead of being dropped. The change-gate
//     below (acceptance M-1) is unchanged for this path: OnPut fires
//     only when the stored value actually changes.
func (s *VaultService) PutSecret(ctx context.Context, req *connect.Request[nexusv1.PutSecretRequest]) (*connect.Response[nexusv1.PutSecretResponse], error) {
	name := req.Msg.GetName()
	secret := req.Msg.GetSecret()
	if req.Msg.GetVersionCounter() != 0 || len(req.Msg.GetVersionOrigin()) != 0 {
		ver, err := vault.VersionFromProto(req.Msg.GetVersionCounter(), req.Msg.GetVersionOrigin())
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		changed, err := s.store.PutVersioned(ctx, name, secret, ver)
		if err != nil {
			return nil, vaultError(err)
		}
		if changed && s.OnPut != nil {
			s.OnPut(name)
		}
		return connect.NewResponse(&nexusv1.PutSecretResponse{}), nil
	}
	// Change-gate (acceptance M-1, fix-i4-review1): fire OnPut only
	// when the stored value actually changes. A push arriving from
	// a peer re-Puts the same value — without this gate the
	// receiving daemon fired OnPut again and pushed it onward, so
	// one put echoed around the network until dial latency
	// throttled it (observed: 3531 push rounds in ~6 min during a
	// QUIC degradation). The pull path already bypasses this
	// service (it writes the store directly), so pulls never
	// echoed; this closes the push path too. A Get failure is
	// treated as "changed" (conservative: the push still goes out
	// and the peer's pull is the backstop); two concurrent writers
	// of the same name can still both fire — V1 documents one
	// writer at a time per name (vault/sync.go), and the syncer's
	// backoff bounds even that case.
	old, getErr := s.store.Get(ctx, name)
	if err := s.store.Put(ctx, name, secret); err != nil {
		return nil, vaultError(err)
	}
	if getErr == nil && bytes.Equal(old, secret) {
		return connect.NewResponse(&nexusv1.PutSecretResponse{}), nil
	}
	if s.OnPut != nil {
		s.OnPut(name)
	}
	return connect.NewResponse(&nexusv1.PutSecretResponse{}), nil
}

// GetSecret retrieves a secret by name. A missing name is NotFound.
// The response also carries the stored version (I5-E1), so a
// pulling peer can compare instead of skipping every name it holds;
// a legacy entry reports no version (zero).
func (s *VaultService) GetSecret(ctx context.Context, req *connect.Request[nexusv1.GetSecretRequest]) (*connect.Response[nexusv1.GetSecretResponse], error) {
	secret, ver, err := s.store.GetVersioned(ctx, req.Msg.GetName())
	if err != nil {
		return nil, vaultError(err)
	}
	resp := &nexusv1.GetSecretResponse{Secret: secret}
	if !ver.IsZero() {
		resp.VersionCounter = ver.Counter
		resp.VersionOrigin = ver.Origin[:]
	}
	return connect.NewResponse(resp), nil
}

// ListSecrets lists secret names (never values).
func (s *VaultService) ListSecrets(ctx context.Context, req *connect.Request[nexusv1.ListSecretsRequest]) (*connect.Response[nexusv1.ListSecretsResponse], error) {
	names, err := s.store.List(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	return connect.NewResponse(&nexusv1.ListSecretsResponse{Names: names}), nil
}

// vaultError maps vault errors onto Connect codes. The vault's own
// messages are already user-facing (they name R145, name rules and
// sizes); they never contain a secret value, so they are safe to
// return verbatim.
func vaultError(err error) error {
	switch {
	case errors.Is(err, vault.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, vault.ErrInvalidName),
		errors.Is(err, vault.ErrEmptySecret),
		errors.Is(err, vault.ErrSecretTooLarge),
		errors.Is(err, vault.ErrRecoveryCode):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}
