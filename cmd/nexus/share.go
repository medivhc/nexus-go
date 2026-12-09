package main

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("share", cmdShare) }

const shareUsage = `usage: nexus share <subcommand> ...

Temporary shares (R73/R160/R161, I5 C1): hand a file, a web
service, a terminal session, or a raw TCP service (VNC) to someone
elsewhere in the network, for a limited time and a limited number
of uses. The TTL, the use count, and read-only are properties of
the share itself: when it expires or its uses run out, it is dead
— listing shows the expiry and the dead status, and resolving it
fails the same way as an unknown token.

Subcommands:
  create --kind <file|http|terminal|tcp> --target <target>
         [--ttl <dur>] [--max-uses N] [--read-write]
           file:     --target is an absolute path (file or directory)
           http/tcp: --target is a service name (short or full)
           terminal: --target is <device>/<session-id>
           --ttl defaults to 1h (0 = never expires);
           --max-uses defaults to 0 (unlimited);
           without --read-write the share is read-only.
           The token is printed ONCE — give it to the guest now.
  list             list this device's shares with expiry and status
  revoke <id>      revoke a share by id (it dies at once)
  resolve <token>  show what a token opens, and the three guest
                   tiers: browser, nexus connect, native client

A guest needs nothing installed for tier 1 (the browser) or tier 2
(nexus connect --share <token>). Tier 3 is a native client pointed
at a local forward (see resolve). A share never confers action
permission: a read-only guest watches, it never types, clicks, or
writes — the filter sits on the Nexus side, not in the guest's
client.
`

func cmdShare(args []string) error {
	if hasHelp(args) {
		fmt.Print(shareUsage)
		return nil
	}
	if len(args) == 0 {
		fmt.Print(shareUsage)
		return nil
	}
	switch args[0] {
	case "create":
		return cmdShareCreate(args[1:])
	case "list":
		return cmdShareList(args[1:])
	case "revoke":
		return cmdShareRevoke(args[1:])
	case "resolve":
		return cmdShareResolve(args[1:])
	case "--help", "-h", "help":
		fmt.Print(shareUsage)
		return nil
	default:
		return fmt.Errorf("unknown share subcommand %q (see `nexus share --help`)", args[0])
	}
}

func cmdShareCreate(args []string) error {
	// --read-write is a bare boolean flag; parseMixedArgs expects
	// every flag to carry a value, so strip it before parsing
	// (the --kill pattern from terminal.go).
	readWrite := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--read-write" {
			readWrite = true
			continue
		}
		rest = append(rest, a)
	}
	pos, flags, err := parseMixedArgs(rest)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "kind", "target", "ttl", "max-uses"); err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus share create --kind <kind> --target <target> [--ttl <dur>] [--max-uses N] [--read-write]")
	}
	kind, target := flags["kind"], flags["target"]
	if kind == "" || target == "" {
		return fmt.Errorf("usage: nexus share create --kind <kind> --target <target> [--ttl <dur>] [--max-uses N] [--read-write]")
	}
	ttl := time.Hour
	if v := flags["ttl"]; v != "" {
		d, err := parseTimeout(v)
		if err != nil {
			return fmt.Errorf("--ttl %q: %w", v, err)
		}
		ttl = d
	}
	var maxUses int64
	if v := flags["max-uses"]; v != "" {
		if _, err := fmt.Sscanf(v, "%d", &maxUses); err != nil || maxUses < 0 {
			return fmt.Errorf("--max-uses %q: needs a non-negative number", v)
		}
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.Share.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: kind, Target: target, TtlSeconds: int64(ttl / time.Second),
		MaxUses: maxUses, ReadWrite: readWrite,
	}))
	if err != nil {
		return err
	}
	sh := resp.Msg.GetShare()
	fmt.Printf("share %s created (%s %s on %s)\n", sh.GetId(), sh.GetKind(), sh.GetTarget(), sh.GetDevice())
	fmt.Printf("token (shown once — give it to the guest now): %s\n", resp.Msg.GetToken())
	if sh.GetExpiresAtUnix() > 0 {
		fmt.Printf("expires: %s\n", time.Unix(sh.GetExpiresAtUnix(), 0).Format(time.RFC3339))
	} else {
		fmt.Printf("expires: never\n")
	}
	if sh.GetMaxUses() > 0 {
		fmt.Printf("max uses: %d\n", sh.GetMaxUses())
	} else {
		fmt.Printf("max uses: unlimited\n")
	}
	fmt.Printf("read-only: %v\n", sh.GetReadOnly())
	fmt.Printf("browser: /#/share/%s\n", resp.Msg.GetToken())
	fmt.Printf("guest CLI: nexus connect --share %s\n", resp.Msg.GetToken())
	return nil
}

func cmdShareList(args []string) error {
	if hasHelp(args) {
		fmt.Print(shareUsage)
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
		return fmt.Errorf("usage: nexus share list")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.Share.ListShares(ctx, connect.NewRequest(&nexusv1.ListSharesRequest{}))
	if err != nil {
		return fmt.Errorf("list shares: %w", err)
	}
	shares := resp.Msg.GetShares()
	if len(shares) == 0 {
		fmt.Println("no shares on this device")
		return nil
	}
	fmt.Printf("%-12s %-9s %-28s %-8s %-10s %-9s %s\n", "ID", "KIND", "TARGET", "STATUS", "USES", "READ-ONLY", "EXPIRES")
	for _, sh := range shares {
		uses := fmt.Sprintf("%d", sh.GetUses())
		if sh.GetMaxUses() > 0 {
			uses = fmt.Sprintf("%d/%d", sh.GetUses(), sh.GetMaxUses())
		}
		expires := "never"
		if sh.GetExpiresAtUnix() > 0 {
			expires = time.Unix(sh.GetExpiresAtUnix(), 0).Format("2006-01-02 15:04")
		}
		fmt.Printf("%-12s %-9s %-28s %-8s %-10s %-9v %s\n",
			sh.GetId(), sh.GetKind(), sh.GetTarget(), sh.GetStatus(), uses, sh.GetReadOnly(), expires)
	}
	return nil
}

func cmdShareRevoke(args []string) error {
	if hasHelp(args) {
		fmt.Print(shareUsage)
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
		return fmt.Errorf("usage: nexus share revoke <id>")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := c.Share.RevokeShare(ctx, connect.NewRequest(&nexusv1.RevokeShareRequest{Id: pos[0]})); err != nil {
		return err
	}
	fmt.Printf("revoked share %s\n", pos[0])
	return nil
}

func cmdShareResolve(args []string) error {
	if hasHelp(args) {
		fmt.Print(shareUsage)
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
		return fmt.Errorf("usage: nexus share resolve <token>")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	// 60s: the daemon-side fan-out budgets 30s per peer for a cold
	// QUIC dial, and the CLI must outlive it.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := c.Share.ResolveShare(ctx, connect.NewRequest(&nexusv1.ResolveShareRequest{Token: pos[0]}))
	if err != nil {
		return err
	}
	sh := resp.Msg.GetShare()
	fmt.Printf("share %s: %s %s on %s (%s)\n", sh.GetId(), sh.GetKind(), sh.GetTarget(), resp.Msg.GetOriginDevice(), sh.GetStatus())
	if sh.GetExpiresAtUnix() > 0 {
		fmt.Printf("expires: %s\n", time.Unix(sh.GetExpiresAtUnix(), 0).Format(time.RFC3339))
	}
	fmt.Printf("read-only: %v\n", sh.GetReadOnly())
	fmt.Println()
	fmt.Println("Guest tiers (pick one):")
	fmt.Printf("  1. browser:  open %s on your console\n", resp.Msg.GetBrowserPath())
	fmt.Printf("  2. CLI:      %s\n", resp.Msg.GetConnectCommand())
	fmt.Printf("  3. native:   %s\n", resp.Msg.GetNativeHint())
	return nil
}
