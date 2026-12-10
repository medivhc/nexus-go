// Command onboarding is the R27 automation benchmark: it scripts
// the install-to-first-terminal journey with the real nexus binary
// and records every step with its wall-clock duration — CLI path and
// web path — so the onboarding cost is a measured record, not a
// claim. Run it with:
//
//	go run ./tools/onboarding [--bin ./nexus] [--out results.json]
//
// Without --bin it builds the binary from this checkout first. Each
// step records ok/duration/error, so an environment block (e.g. the
// sandbox blocks UDP, so a loopback join cannot complete there)
// shows up as a failed step with its cause instead of silently
// passing. The benchmark cleans up its temp homes and daemons on
// exit. Join codes never enter the record file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type step struct {
	Name       string  `json:"name"`
	Path       string  `json:"path"` // cli | web
	DurationMs float64 `json:"duration_ms"`
	OK         bool    `json:"ok"`
	Error      string  `json:"error,omitempty"`
}

type record struct {
	StartedAt string `json:"started_at"`
	Binary    string `json:"binary"`
	Steps     []step `json:"steps"`
}

var rec record

func main() {
	binFlag := flag.String("bin", "", "nexus binary to measure (default: build from this checkout)")
	out := flag.String("out", "", "optional JSON record file")
	flag.Parse()

	bin := *binFlag
	if bin == "" {
		tmp, err := os.MkdirTemp("", "nexus-onboarding-bin")
		if err != nil {
			fatal(err)
		}
		defer os.RemoveAll(tmp)
		bin = filepath.Join(tmp, "nexus")
		fmt.Println("building nexus binary...")
		cmd := exec.Command("go", "build", "-o", bin, "./cmd/nexus")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fatal(fmt.Errorf("build: %w", err))
		}
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		fatal(err)
	}
	rec = record{StartedAt: time.Now().Format(time.RFC3339), Binary: abs}

	work, err := os.MkdirTemp("", "nexus-onboarding")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(work)

	homeA := filepath.Join(work, "home-a")
	homeB := filepath.Join(work, "home-b")
	if err := os.MkdirAll(homeA, 0o700); err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(homeB, 0o700); err != nil {
		fatal(err)
	}
	portA := freePort()
	portB := freePort()
	socksA := freePort()
	httpA := freePort()
	socksB := freePort()
	httpB := freePort()

	// --- CLI path ---
	code := timed("init (create network)", "cli", func() (string, error) {
		out, err := run(bin, homeA, "init", "bench-a", "--listen", fmt.Sprintf(":%d", portA))
		if err != nil {
			return "", fmt.Errorf("%w: %s", err, lastLine(out))
		}
		m := regexp.MustCompile(`join code: (\S+)`).FindStringSubmatch(out)
		if m == nil {
			return "", fmt.Errorf("no join code in init output")
		}
		return m[1], nil
	})

	var pidA int
	timed("daemon A start (to control-plane ready)", "cli", func() (string, error) {
		p, err := startDaemon(bin, homeA, portA, socksA, httpA)
		if err != nil {
			return "", err
		}
		pidA = p
		return "", waitControlReady(homeA, 30*time.Second)
	})
	defer killPid(pidA)

	joined := false
	if code != "" {
		timed("join (second device via loopback)", "cli", func() (string, error) {
			out, err := run(bin, homeB, "join", code, "--via", fmt.Sprintf("127.0.0.1:%d", portA), "--name", "bench-b", "--listen", fmt.Sprintf(":%d", portB))
			if err != nil {
				return "", fmt.Errorf("%w: %s", err, lastLine(out))
			}
			joined = true
			return "", nil
		})
	}
	if joined {
		var pidB int
		timed("daemon B start (to control-plane ready)", "cli", func() (string, error) {
			p, err := startDaemon(bin, homeB, portB, socksB, httpB)
			if err != nil {
				return "", err
			}
			pidB = p
			return "", waitControlReady(homeB, 30*time.Second)
		})
		defer killPid(pidB)
		timed("first terminal (run echo on peer)", "cli", func() (string, error) {
			out, err := runTimeout(bin, homeA, 30*time.Second, "run", "bench-b", "echo", "hello-onboarding")
			if err != nil {
				return "", fmt.Errorf("%w: %s", err, lastLine(out))
			}
			if !strings.Contains(out, "hello-onboarding") {
				return "", fmt.Errorf("unexpected run output: %s", lastLine(out))
			}
			return "", nil
		})
	} else {
		rec.Steps = append(rec.Steps, step{Name: "daemon B start (to control-plane ready)", Path: "cli", OK: false, Error: "skipped: join did not complete"})
		rec.Steps = append(rec.Steps, step{Name: "first terminal (run echo on peer)", Path: "cli", OK: false, Error: "skipped: join did not complete"})
	}

	// --- Web path: console via `nexus ui` (daemon A already up) ---
	timed("web console (ui to first HTTP 200)", "web", func() (string, error) {
		out, err := runTimeout(bin, homeA, 30*time.Second, "ui", "--no-browser", "--listen", fmt.Sprintf(":%d", portA))
		if err != nil {
			return "", fmt.Errorf("%w: %s", err, lastLine(out))
		}
		m := regexp.MustCompile(`console: (\S+)`).FindStringSubmatch(out)
		if m == nil {
			return "", fmt.Errorf("no console URL in ui output")
		}
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(m[1])
		if err != nil {
			return "", fmt.Errorf("GET console: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("console status %d", resp.StatusCode)
		}
		return "", nil
	})

	fmt.Println("onboarding benchmark (install -> first terminal)")
	// Join codes are short-lived secrets: never print or record
	// one, even inside a step's error text.
	for i := range rec.Steps {
		if code != "" {
			rec.Steps[i].Error = strings.ReplaceAll(rec.Steps[i].Error, code, "<join-code>")
		}
	}
	for _, s := range rec.Steps {
		status := "ok"
		if !s.OK {
			status = "FAIL"
		}
		fmt.Printf("  [%s] %-42s %7.0f ms", status, s.Name, s.DurationMs)
		if s.Error != "" {
			fmt.Printf(" (%s)", s.Error)
		}
		fmt.Println()
	}
	if *out != "" {
		data, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			fatal(err)
		}
		fmt.Printf("record: %s\n", *out)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "onboarding:", err)
	os.Exit(1)
}

// timed runs fn, records the step, and returns fn's string result
// (the join code for the init step; "" otherwise).
func timed(name, path string, fn func() (string, error)) string {
	start := time.Now()
	res, err := fn()
	s := step{Name: name, Path: path, DurationMs: float64(time.Since(start).Microseconds()) / 1000, OK: err == nil}
	if err != nil {
		s.Error = err.Error()
	}
	rec.Steps = append(rec.Steps, s)
	return res
}

// run executes the binary once with NEXUS_HOME set, capturing output.
func run(bin, home string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "NEXUS_HOME="+home)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runTimeout(bin, home string, timeout time.Duration, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "NEXUS_HOME="+home)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() {
		out, err = cmd.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
		return string(out), err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return string(out), fmt.Errorf("timed out after %s", timeout)
	}
}

// startDaemon spawns `nexus daemon` detached and returns its pid.
func startDaemon(bin, home string, listen, socks, http int) (int, error) {
	cmd := exec.Command(bin, "daemon",
		"--listen", fmt.Sprintf(":%d", listen),
		"--socks-port", fmt.Sprint(socks),
		"--http-port", fmt.Sprint(http),
		"--internal-port", fmt.Sprint(freePort()))
	cmd.Env = append(os.Environ(), "NEXUS_HOME="+home)
	log, err := os.Create(filepath.Join(home, "daemon.log"))
	if err == nil {
		cmd.Stdout = log
		cmd.Stderr = log
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	// The child must survive this function: the caller kills it by
	// pid (from daemon.json) at the end.
	return cmd.Process.Pid, nil
}

// waitControlReady polls daemon.json's control address until a TCP
// dial succeeds (the daemon's own readiness signal, same as `nexus
// ui` uses).
func waitControlReady(home string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		addr, err := readControlAddr(home)
		if err == nil {
			if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
				_ = c.Close()
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("control plane not ready within %s", timeout)
}

func readControlAddr(home string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(home, "daemon.json"))
	if err != nil {
		return "", err
	}
	var st struct {
		ControlAddr string `json:"control_addr"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return "", err
	}
	if st.ControlAddr == "" {
		return "", fmt.Errorf("daemon.json has no control_addr yet")
	}
	return st.ControlAddr, nil
}

func killPid(pid int) {
	if pid == 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Signal(os.Interrupt)
		time.Sleep(500 * time.Millisecond)
		_ = p.Kill()
	}
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\n")
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}
