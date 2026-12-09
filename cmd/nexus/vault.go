package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("vault", cmdVault) }

const vaultUsage = `usage: nexus vault <put|get|list> ...

Manage encrypted secrets (M8, R74): a secret stored here is
encrypted with this device's local key and synced to your other
devices over the network's control channel.

  nexus vault put <name> [secret]   store a secret under a name
  nexus vault get <name>            print a secret's value
  nexus vault list                  list stored secret names

  <name>    1-128 characters of letters, digits, '.', '_' or '-'
  [secret]  the secret value. When omitted it is read from stdin,
            so it never appears in the process list or shell history:
              echo -n 's3cr3t' | nexus vault put github-token
            A secret passed as an argument is visible to anyone who
            can list processes while the command runs; prefer stdin
            for real credentials.

Recovery codes are NEVER stored here (R145): putting a recovery
share or a full recovery code is refused with an error. Copy
recovery codes to paper or offline storage, not into the Vault.

Only names are ever listed or logged; a secret value is printed
only by nexus vault get (to stdout) and is never written to logs.
`

func cmdVault(args []string) error {
	if hasHelp(args) {
		fmt.Print(vaultUsage)
		return nil
	}
	if len(args) == 0 {
		return fmt.Errorf("missing subcommand\n%s", vaultUsage)
	}
	switch args[0] {
	case "put":
		return cmdVaultPut(args[1:])
	case "get":
		return cmdVaultGet(args[1:])
	case "list":
		return cmdVaultList(args[1:])
	default:
		return fmt.Errorf("unknown vault subcommand %q\n%s", args[0], vaultUsage)
	}
}

func cmdVaultPut(args []string) error {
	if hasHelp(args) {
		fmt.Print(vaultUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return fmt.Errorf("usage: nexus vault put <name> [secret] (secret defaults to stdin)")
	}
	name := pos[0]
	var secret []byte
	if len(pos) == 2 {
		secret = []byte(pos[1])
	} else {
		// No argument: read stdin. Refuse a terminal stdin instead
		// of blocking for input no one will type (R20: no
		// interactive input, ever).
		if st, serr := os.Stdin.Stat(); serr == nil && (st.Mode()&os.ModeCharDevice) != 0 {
			return fmt.Errorf("no secret given: pass it as an argument or pipe it on stdin (e.g. echo -n 's3cr3t' | nexus vault put %s)", name)
		}
		secret, err = io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("read secret from stdin: %w", err)
		}
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Vault.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:   name,
		Secret: secret,
	})); err != nil {
		return fmt.Errorf("put secret: %w", err)
	}
	fmt.Printf("stored secret %q\n", name)
	return nil
}

func cmdVaultGet(args []string) error {
	if hasHelp(args) {
		fmt.Print(vaultUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: nexus vault get <name>")
	}
	name := pos[0]
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Vault.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: name}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return fmt.Errorf("no secret named %q", name)
		}
		return fmt.Errorf("get secret: %w", err)
	}
	// Raw bytes, no trailing newline: the value is data, and a
	// trailing newline would corrupt secrets that are pasted back.
	if _, err := os.Stdout.Write(resp.Msg.GetSecret()); err != nil {
		return fmt.Errorf("write secret: %w", err)
	}
	return nil
}

func cmdVaultList(args []string) error {
	if hasHelp(args) {
		fmt.Print(vaultUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus vault list")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Vault.ListSecrets(ctx, connect.NewRequest(&nexusv1.ListSecretsRequest{}))
	if err != nil {
		return fmt.Errorf("list secrets: %w", err)
	}
	names := resp.Msg.GetNames()
	if len(names) == 0 {
		fmt.Println("no secrets stored yet (store one with 'nexus vault put <name>')")
		return nil
	}
	for _, n := range names {
		fmt.Println(n)
	}
	return nil
}
