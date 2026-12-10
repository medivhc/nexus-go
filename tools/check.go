// Command check enforces the layering rules (DESIGN §2): code in
// internal/core must not touch the OS, the network, or the system clock.
// The clock is injected by the caller; time values in core are plain data.
// It also runs the requirement-traceability check (DESIGN §M14 item ③):
// every SCOPE entry in the table below must have its implementation /
// test / benchmark artifact present in the tree.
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
	if fails := traceabilityCheck(); len(fails) > 0 {
		for _, f := range fails {
			fmt.Println("FAIL:", f)
		}
		os.Exit(1)
	}
	fmt.Println("check ok: requirement traceability (R26/R27/R61/G13)")
}

// traceEntry maps one SCOPE requirement to the artifacts that must
// exist for it. This is the M14 traceability table, kept small on
// purpose: it proves each requirement has its implementation and
// its test/benchmark in the tree (existence, not test outcome —
// `go test` is the outcome gate). Add a row when a new requirement
// lands its artifacts.
var traceEntries = []struct {
	req   string
	files []string
}{
	{"R26 (deterministic sim + seed replay)", []string{
		"internal/sim/sim.go",
		"internal/sim/sim_test.go",
		"internal/sim/scenario.go",
		"internal/sim/vnet.go",
		"internal/sim/realstack.go",
		"internal/sim/real_scenarios.go",
		"internal/sim/realstack_test.go",
		"cmd/nexus/dev.go",
		"cmd/nexus/dev_test.go",
	}},
	{"R27 (onboarding cost as automation benchmark)", []string{
		"tools/onboarding/main.go",
	}},
	{"R61 (multipath as automation benchmark)", []string{
		"tools/bench-multipath/main.go",
		"internal/sim/scenario.go",
	}},
	{"G13 (single binary + nexus dev + check.go)", []string{
		"cmd/nexus/main.go",
		"cmd/nexus/dev.go",
		"tools/check.go",
	}},
}

func traceabilityCheck() []string {
	var fails []string
	for _, e := range traceEntries {
		for _, f := range e.files {
			if _, err := os.Stat(f); err != nil {
				fails = append(fails, fmt.Sprintf("%s: missing artifact %s", e.req, f))
			}
		}
	}
	return fails
}
