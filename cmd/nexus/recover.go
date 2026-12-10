package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
)

func init() { Register("recover", cmdRecover) }

func cmdRecover(args []string) error {
	// Subcommands (R144, I5-C3): `recover status` shows whether the
	// current generation's code has been transcription-verified
	// (exit 1 when it has not, so scripts can gate on it);
	// `recover show` re-prints the current code for re-copying after
	// a rotation. The bare form rebuilds/verifies from shares.
	if len(args) > 0 {
		switch args[0] {
		case "status":
			return cmdRecoverStatus(args[1:])
		case "show":
			return cmdRecoverShow(args[1:])
		}
	}
	// Flags: --share <share> (repeatable) and --verify (check only).
	// Shares may also be given as plain arguments. Nothing here prompts
	// for input: every command must work non-interactively (R20).
	var shares []string
	verifyOnly := false
	var positional []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--help" || args[i] == "-h":
			fmt.Println("usage: nexus recover [--verify] --share <share> --share <share> [share ...]")
			fmt.Println("       nexus recover status    show whether the current recovery code has been verified")
			fmt.Println("       nexus recover show      re-print the current recovery code (managing device only)")
			fmt.Println()
			fmt.Println("Rebuild the network root key from recovery shares (R64).")
			fmt.Println("A recovery code is 3 shares, any 2 of which recover")
			fmt.Println("the root key; this device then becomes the managing")
			fmt.Println("device. Shares are the XXXX-XXXX-... strings copied")
			fmt.Println("down when the network was created or its root was")
			fmt.Println("rotated.")
			fmt.Println()
			fmt.Println("  --share <share>   one recovery share (repeat, or give")
			fmt.Println("                    shares as plain arguments)")
			fmt.Println("  --verify          only check that the shares transcribe")
			fmt.Println("                    correctly and match this network's")
			fmt.Println("                    root key; install nothing. On")
			fmt.Println("                    success the verification is")
			fmt.Println("                    recorded (R144) so `nexus doctor`")
			fmt.Println("                    and `nexus recover status` stop")
			fmt.Println("                    warning about the code.")
			fmt.Println()
			fmt.Println("Recovery shares never enter the Vault (R145).")
			return nil
		case args[i] == "--verify":
			verifyOnly = true
		case args[i] == "--share":
			if i+1 >= len(args) {
				return fmt.Errorf("--share needs a value")
			}
			i++
			shares = append(shares, args[i])
		case strings.HasPrefix(args[i], "--share="):
			shares = append(shares, strings.TrimPrefix(args[i], "--share="))
		case strings.HasPrefix(args[i], "--"):
			return fmt.Errorf("unknown flag: %s (see nexus recover --help)", args[i])
		default:
			positional = append(positional, args[i])
		}
	}
	shares = append(shares, positional...)
	if len(shares) < 2 {
		return fmt.Errorf("need at least 2 recovery shares (see nexus recover --help)")
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	if verifyOnly {
		if err := s.VerifyRecoveryShares(shares); err != nil {
			return err
		}
		// R144: the copy in the operator's hands rebuilds this root
		// — record it, so the check survives restarts and the
		// doctor stops warning. A record failure does not un-verify
		// the shares themselves, but it is reported loudly: a silent
		// missing record would keep warning forever.
		if err := s.RecordRecoveryVerified(); err != nil {
			return fmt.Errorf("shares verified but the verification record could not be saved: %w", err)
		}
		fmt.Println("recovery code verified: shares transcribe correctly and match this network's root key")
		return nil
	}
	if err := s.RecoverRoot(shares); err != nil {
		return err
	}
	gen, err := s.RootGeneration()
	if err != nil {
		return err
	}
	fmt.Printf("root key recovered (generation %d); this device is now the managing device\n", gen)
	return nil
}

// cmdRecoverStatus prints the transcription-verification state (R144)
// for the current root generation and exits 1 while it is unverified,
// so a script can gate a backup step on it. Non-managers pass: the
// code lives on the managing device, not here.
func cmdRecoverStatus(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("nexus recover status takes no arguments (see nexus recover --help)")
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	root, err := s.Root()
	if err != nil {
		if errors.Is(err, identity.ErrNoRoot) {
			fmt.Println("recovery code: no network yet — no code exists")
			return nil
		}
		if errors.Is(err, identity.ErrNotManagingDevice) {
			fmt.Println("recovery code: not the managing device — the code lives on the managing device")
			return nil
		}
		return err
	}
	if len(root.Private) == 0 {
		// Root() can succeed with a public-only root on a member.
		fmt.Println("recovery code: not the managing device — the code lives on the managing device")
		return nil
	}
	check, err := s.RecoveryCheck()
	if err != nil {
		return err
	}
	if check.Verified {
		fmt.Printf("recovery code: generation %d verified by re-entry %s\n",
			check.Generation, check.VerifiedAt.Format(time.RFC3339))
		return nil
	}
	fmt.Printf("recovery code: generation %d NOT verified — copy it (`nexus recover show`) and prove the copy with `nexus recover --verify`\n",
		check.Generation)
	return errUnverified
}

// errUnverified is the exit signal for `nexus recover status` while
// the current code is unverified: main prints it and exits 1, so a
// script can gate a backup step on the exit code. It is a sentinel
// (not a bare string error) so the status path is greppable and the
// message stays stable.
var errUnverified = fmt.Errorf("recovery code not verified")

// cmdRecoverShow re-prints the current recovery code (R144): the
// re-copy path after a root rotation, when the old code is dead and
// the new one must be copied down again. Managing device only.
func cmdRecoverShow(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("nexus recover show takes no arguments (see nexus recover --help)")
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	if err := printRecoveryCode(s); err != nil {
		return err
	}
	return nil
}
