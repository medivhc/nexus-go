// Command check enforces the layering rules (DESIGN §2): code in
// internal/core must not touch the OS, the network, or the system clock.
// The clock is injected by the caller; time values in core are plain data.
package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

var forbiddenImports = []string{"os", "syscall", "net", "net/http", "os/exec"}

// allowedImports are pure value types with no I/O: net/netip is an address
// value, not a socket.
var allowedImports = []string{"net/netip"}

func main() {
	root := "internal/core"
	var failures []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			failures = append(failures, path+": parse: "+err.Error())
			return nil
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			allowed := false
			for _, a := range allowedImports {
				if p == a {
					allowed = true
				}
			}
			if allowed {
				continue
			}
			// Core must not depend on any other internal module — in
			// particular not on drivers (internal/platform, DESIGN
			// §2: "core 永远不 import 它们"). A core package that
			// needs an OS fact takes it as an injected value.
			if strings.HasPrefix(p, "github.com/medivhc/nexus-go/internal/") {
				failures = append(failures, fmt.Sprintf("%s: internal import %q in core (core must not depend on modules or drivers; see DESIGN §2)", path, p))
			}
			for _, forb := range forbiddenImports {
				if p == forb || strings.HasPrefix(p, forb+"/") {
					failures = append(failures, fmt.Sprintf("%s: forbidden import %q in core", path, p))
				}
			}
		}
		src, _ := os.ReadFile(path)
		if strings.Contains(string(src), "time.Now(") {
			failures = append(failures, path+": time.Now() in core (clock must be injected)")
		}
		return nil
	})
	if len(failures) > 0 {
		for _, f := range failures {
			fmt.Println("FAIL:", f)
		}
		os.Exit(1)
	}
	fmt.Println("check ok: internal/core respects the layering rules")
}
