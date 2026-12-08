// Package console serves the M10 web console's built static files from
// inside the nexus binary (go:embed). It does exactly one thing: expose
// web/dist/ as an http.Handler. It knows nothing about the daemon, the
// control API, or authentication.
//
// Build the frontend first (see web/README.md): `npm run build` in web/
// produces web/dist/, then `sh web/scripts/sync-dist.sh` copies it verbatim
// into internal/console/dist/ (go:embed patterns cannot reach outside the
// package directory). Both copies are committed to the repo, so
// `go build ./...` works from a clean checkout without node installed.
// Never edit internal/console/dist/ by hand — it is generated.
//
// Wiring (I3 integration, done in cmd/nexus/daemon.go):
//
//	ctrlSrv.SetConsoleHandler(console.Handler())
//
// The console is served at "/" on the loopback listener (the Connect
// API lives under /nexus.v1.*, so there is no path collision). It uses
// hash routing (#/, #/devices, ...) and relative asset URLs (Vite
// base './'), so it works mounted at any prefix.
//
// Authentication (R158 loopback token, M11 track): Handler itself does
// no auth — the loopback listener serves static files without the
// token check (they carry no secret; the token lives only in the
// console tab's own URL) and token-checks every API path. The
// frontend reads the token from its URL (?token=, put there by
// `nexus ui`) and sends it as header X-Nexus-Loopback-Token on every
// API call (see web/src/api/connect.ts). No token is ever stored,
// logged, or shown in the UI by this console, and no login UI is
// built here.
package console

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// Handler returns the console as an http.Handler. Unknown paths fall back
// to index.html (SPA fallback); index.html is served with no-store so a
// new binary is never shadowed by a stale shell, while hashed assets
// under /assets/ are immutable by content hash. Files are served from
// the embedded FS directly (not via http.FileServer, whose /index.html
// redirect would break the root path).
func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		// dist/ is committed; a missing subtree means a broken checkout.
		panic("console: embedded dist/ missing: " + err.Error())
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.Trim(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(sub, p); err != nil {
			// SPA fallback: let the client router render the page.
			p = "index.html"
		}
		data, err := fs.ReadFile(sub, p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if ct := mime.TypeByExtension(path.Ext(p)); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		if p == "index.html" {
			w.Header().Set("Cache-Control", "no-store")
		}
		_, _ = w.Write(data)
	})
}
