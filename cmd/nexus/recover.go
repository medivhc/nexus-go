package main

import (
	"fmt"
	"strings"

	"github.com/medivhc/nexus-go/internal/identity"
)

func init() { Register("recover", cmdRecover) }

func cmdRecover(args []string) error {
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
			fmt.Println("                    root key; install nothing")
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
