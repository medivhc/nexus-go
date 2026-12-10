// Command open: open a published web service in the browser (R69,
// R71).
//
//	nexus open <service> [path] [--no-browser]
//
// The service is resolved by short label or full
// <service>.<device>.internal name (ListAllServices, so a service on
// another device works too). The browser opens the daemon's service
// proxy — http://127.0.0.1:<control-port>/svc/<name>/<path> — with
// the R158 loopback token as ?token= (the same bootstrap `nexus ui`
// uses): the proxy mints a web session, sets the per-service
// memory-only cookie and redirects the token out of the address
// bar. path is a template: {service}, {device} and {port} are
// substituted, so `nexus open jupyter "/lab/work/{service}"` works;
// the default path is "/".
//
// The command prints the URL and opens the browser best-effort
// (headless machines still get the URL). --no-browser skips the
// opener. It never prints the token to a log — the URL goes to the
// user's terminal only, like `nexus ui`.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("open", runOpen) }

const openHelp = `nexus open — open a published web service in the browser (R69)

Usage:
  nexus open <service> [path] [--no-browser]

Resolves <service> (short label like "code-server", or a full
<service>.<device>.internal name) and opens it through the daemon's
service proxy, in a new browser tab:

  http://127.0.0.1:<control-port>/svc/<service>.<device>.internal/<path>

The proxy authenticates the tab with the loopback token (the same
bootstrap nexus ui uses), then replaces it with a per-service
memory-only cookie (R71: cookies never persist, never leak across
services). WebSocket and streaming responses work through the proxy
(R114/R115).

  <service>  short label or full .internal name
  [path]     path template inside the service; {service}, {device}
             and {port} are substituted. Default "/".
             Example: nexus open jupyter "/lab"

Flags:
  --no-browser   print the URL without opening a browser

Exit code: 0 when the URL is printed; 1 when the service cannot be
resolved or the daemon is not running.
`

func runOpen(args []string) error {
	noBrowser := false
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--help" || a == "-h":
			fmt.Print(openHelp)
			return nil
		case a == "--no-browser":
			noBrowser = true
		case strings.HasPrefix(a, "--"):
			fmt.Fprint(os.Stderr, openHelp)
			return fmt.Errorf("unknown flag %q for nexus open", a)
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 1 || len(pos) > 2 {
		fmt.Fprint(os.Stderr, openHelp)
		return fmt.Errorf("usage: nexus open <service> [path]")
	}
	name := pos[0]
	path := "/"
	if len(pos) == 2 {
		path = pos[1]
	}

	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.Directory.ListAllServices(ctx, connect.NewRequest(&nexusv1.ListAllServicesRequest{}))
	if err != nil {
		return fmt.Errorf("list services: %w", err)
	}
	var found *nexusv1.Service
	var candidates []string
	for _, s := range resp.Msg.GetServices() {
		short := strings.SplitN(s.GetName(), ".", 2)[0]
		if strings.EqualFold(s.GetName(), name) || strings.EqualFold(short, name) {
			if found != nil && found.GetName() != s.GetName() {
				candidates = append(candidates, s.GetName())
				continue
			}
			found = s
		}
	}
	if found == nil {
		return fmt.Errorf("no published service named %q (see `nexus services --all`)", name)
	}
	if len(candidates) > 0 {
		return fmt.Errorf("service %q is ambiguous: %s and %s — use the full <service>.<device>.internal name", name, found.GetName(), strings.Join(candidates, ", "))
	}
	path = strings.ReplaceAll(path, "{service}", strings.SplitN(found.GetName(), ".", 2)[0])
	path = strings.ReplaceAll(path, "{device}", found.GetDevice())
	path = strings.ReplaceAll(path, "{port}", fmt.Sprint(found.GetPort()))
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	controlAddr, err := control.ReadControlAddr()
	if err != nil {
		return err
	}
	token, err := control.ReadLocalLoopbackToken()
	if err != nil {
		return fmt.Errorf("daemon is running but the loopback token is missing or malformed: %v; restart the daemon with `nexus daemon`, then re-run `nexus open`", err)
	}
	url := fmt.Sprintf("http://%s/svc/%s%s?token=%s", controlAddr, found.GetName(), path, token)
	fmt.Printf("opening %s\n", found.GetName())
	fmt.Printf("url: %s\n", url)
	if !noBrowser {
		if err := uiOpenBrowser(url); err != nil {
			fmt.Printf("browser: could not open a browser (%v); open the URL above yourself\n", err)
		}
	}
	return nil
}
