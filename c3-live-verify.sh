#!/bin/bash
# C3 sandbox live verification: ONE daemon (the manager) on 127.0.0.1.
#
# Sandbox constraint (verified 2026-12-10): every UDP sendmsg returns
# EPERM here, even to loopback — QUIC cannot flow between daemons, so
# no multi-daemon network can run in this sandbox (same reason
# `verify --full` never runs here). The cross-daemon legs (join,
# roster sync, fleet upgrade, live mixed-version) are therefore xc
# legs, recorded as blocked in the report; what runs here is every
# leg that needs only one daemon plus its local TCP control plane:
#
#   R148 devices CAPS/MACHINE columns (own entry; the same-machine
#        grouping note is unit-covered in cmd/nexus/devices_test.go)
#   R144 recover status/show/--verify + doctor recovery check
#   R154 doctor startup check (args summary, pending-restart marker)
#   R152 manage rule preview/submit --expect-version/stale-refusal/rollback
#   R67  local upgrade (stage -> watcher swap -> healthy 0.1.1), bad-target
#        auto-rollback, explicit rollback to 0.1.0
#   R146 service install against a temp unit dir (sandbox has no systemd
#        as PID 1: install is expected to fail at daemon-reload; the unit
#        content is what this leg checks)
#
# Usage: ./c3-live-verify.sh  (from the worktree root)
#   Exits non-zero on the first failed check; leaves /tmp/c3-verify/
#   behind for inspection (daemon stopped, logs kept).
#   Recovery shares are held in shell variables only, never written
#   to disk and never echoed.
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
# /tmp is a 512M tmpfs and five ~60MB static binaries do not fit
# in it alongside the other tracks' files (2026-12-10: /tmp filled
# to 100% mid-run). The verify dir lives on the overlay instead.
VDIR=$HOME/workspace/.tmp-c3-verify
GO=/home/hatch/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.12.linux-amd64/bin/go
export TMPDIR=$HOME/workspace/.tmp-gotest GOCACHE=$HOME/workspace/.tmp-gotest/gocache GOTMPDIR=$HOME/workspace/.tmp-gotest
export NO_PROXY=localhost,127.0.0.1,::1

FAIL=0
ok()   { echo "PASS: $1"; }
bad()  { echo "FAIL: $1"; FAIL=1; }
check(){ if [ "$FAIL" != 0 ]; then echo "ABORT: $1"; exit 1; fi; }

NX0=$VDIR/nexus-0.1.0
NX1=$VDIR/nexus-0.1.1
NX2=$VDIR/nexus-0.1.2
HTTP_PORT=18099
MGR_HOME=$VDIR/mgr

cleanup() {
  [ -f "$MGR_HOME/daemon.json" ] || return 0
  pid=$(python3 -c "import json;print(json.load(open('$MGR_HOME/daemon.json'))['pid'])" 2>/dev/null || true)
  [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
  [ -n "${HTTP_PID:-}" ] && kill "$HTTP_PID" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf "$VDIR"; mkdir -p "$VDIR/bins" "$MGR_HOME" "$VDIR/www"

echo "== build 0.1.0, 0.1.1 and 0.1.2"
(cd "$ROOT" && CGO_ENABLED=0 $GO build -o "$NX0" ./cmd/nexus) || { echo "FATAL: build 0.1.0"; exit 1; }
(cd "$ROOT" && CGO_ENABLED=0 $GO build -ldflags "-X main.version=0.1.1" -o "$NX1" ./cmd/nexus) || { echo "FATAL: build 0.1.1"; exit 1; }
(cd "$ROOT" && CGO_ENABLED=0 $GO build -ldflags "-X main.version=0.1.2" -o "$NX2" ./cmd/nexus) || { echo "FATAL: build 0.1.2"; exit 1; }
"$NX0" version | grep -q "nexus 0.1.0" || { echo "FATAL: 0.1.0 version string"; exit 1; }
"$NX1" version | grep -q "nexus 0.1.1" || { echo "FATAL: 0.1.1 version string"; exit 1; }
"$NX2" version | grep -q "nexus 0.1.2" || { echo "FATAL: 0.1.2 version string"; exit 1; }
SHA1=$(sha256sum "$NX1" | awk '{print $1}')
SHA2=$(sha256sum "$NX2" | awk '{print $1}')
cp "$NX1" "$VDIR/www/nexus-0.1.1"
cp "$NX2" "$VDIR/www/nexus-0.1.2"
# A fake "binary" that reports the right version but can never run as
# a daemon: the auto-rollback leg stages it, the watcher swaps it in,
# the restart fails, and the watcher must restore the previous binary.
# It claims 0.1.2 (the daemon is on 0.1.1 when this leg runs: staging
# refuses a target equal to the current version).
printf '#!/bin/sh\nif [ "$1" = version ]; then echo "nexus 0.1.2"; exit 0; fi\nexit 1\n' > "$VDIR/www/nexus-bad"
chmod +x "$VDIR/www/nexus-bad"
SHABAD=$(sha256sum "$VDIR/www/nexus-bad" | awk '{print $1}')
(cd "$VDIR/www" && python3 -m http.server "$HTTP_PORT" >/dev/null 2>&1 & echo $! > "$VDIR/http.pid")
HTTP_PID=$(cat "$VDIR/http.pid")
sleep 1
curl -sf "http://127.0.0.1:$HTTP_PORT/nexus-0.1.1" -o /dev/null || { echo "FATAL: http server"; exit 1; }

echo "== init manager + start daemon"
INIT_OUT=$(NEXUS_HOME="$MGR_HOME" "$NX0" init c3-mgr --listen :15551 2>&1) || { echo "FATAL: init"; echo "$INIT_OUT"; exit 1; }
# Shares live in shell variables only from here on.
SHARES=$(echo "$INIT_OUT" | grep -oE '[0-9A-Z]{4}(-[0-9A-Z]{4}){14}-[0-9A-Z]{3}' )
S1=$(echo "$SHARES" | sed -n 1p); S2=$(echo "$SHARES" | sed -n 2p)
unset INIT_OUT SHARES
[ -n "$S1" ] && [ -n "$S2" ] || { echo "FATAL: init did not print recovery shares"; exit 1; }
echo "init ok (recovery shares captured, not echoed)"
NEXUS_HOME="$MGR_HOME" setsid nohup "$NX0" daemon --listen :15551 --socks-port 11651 --http-port 11951 --internal-port 11961 --tun off < /dev/null >> "$MGR_HOME/daemon.log" 2>&1 &
for _ in $(seq 1 30); do [ -f "$MGR_HOME/daemon.json" ] && break; sleep 1; done
[ -f "$MGR_HOME/daemon.json" ] || { echo "FATAL: daemon did not write daemon.json"; tail -20 "$MGR_HOME/daemon.log"; exit 1; }

echo "== R148 devices"
MID=$(cat /etc/machine-id | cut -c1-8)
DEV_OUT=$(NEXUS_HOME="$MGR_HOME" "$NX0" devices 2>&1)
echo "$DEV_OUT" | grep -q "CAPS" || bad "devices header has no CAPS column"
echo "$DEV_OUT" | grep -q "MACHINE" || bad "devices header has no MACHINE column"
echo "$DEV_OUT" | grep -q "terminal" || bad "devices CAPS has no terminal label"
echo "$DEV_OUT" | grep -q "$MID" || bad "devices MACHINE column lacks this machine's id ($MID)"
[ "$FAIL" = 0 ] && ok "R148 devices columns + own machine id" || true
check "R148"

echo "== R144 recovery"
if NEXUS_HOME="$MGR_HOME" "$NX0" recover status >/dev/null 2>&1; then bad "recover status exits 0 before verification"; else ok "recover status exits 1 while unverified"; fi
SHOW_OUT=$(NEXUS_HOME="$MGR_HOME" "$NX0" recover show 2>&1) || bad "recover show failed"
VSHARES=$(echo "$SHOW_OUT" | grep -oE '[0-9A-Z]{4}(-[0-9A-Z]{4}){14}-[0-9A-Z]{3}')
V1=$(echo "$VSHARES" | sed -n 1p); V2=$(echo "$VSHARES" | sed -n 2p)
unset SHOW_OUT VSHARES
if NEXUS_HOME="$MGR_HOME" "$NX0" recover --verify --share "$V1" --share "$V2" >/dev/null 2>&1; then ok "recover --verify accepts the copied shares"; else bad "recover --verify rejected the copied shares"; fi
if NEXUS_HOME="$MGR_HOME" "$NX0" recover status 2>&1 | grep -q "verified by re-entry"; then ok "recover status verified after --verify"; else bad "recover status not verified after --verify"; fi
unset V1 V2
check "R144"

echo "== R154 doctor startup + recovery"
DOC_OUT=$(NEXUS_HOME="$MGR_HOME" "$NX0" doctor 2>&1)
echo "$DOC_OUT" | grep -q "recovery code for generation 1 verified by re-entry" || bad "doctor recovery check did not pass"
echo "$DOC_OUT" | grep -q "startup" || bad "doctor has no startup check"
echo "$DOC_OUT" | grep -q "daemon --listen :15551" || bad "doctor startup detail lacks the redacted args summary"
python3 -c "import json;d=json.load(open('$MGR_HOME/daemon.json'));assert d.get('args_summary') and d.get('binary_sha256'), d" 2>/dev/null || bad "daemon.json lacks args_summary/binary_sha256"
# Pending-restart marker: stage 0.1.1 without restarting; the doctor
# must warn that a restart is pending, naming the staged version.
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade start --no-restart --version 0.1.1 --url "http://127.0.0.1:$HTTP_PORT/nexus-0.1.1" --sha256 "$SHA1" >/dev/null 2>&1 || bad "upgrade start --no-restart failed"
DOC_OUT2=$(NEXUS_HOME="$MGR_HOME" "$NX0" doctor 2>&1)
echo "$DOC_OUT2" | grep -q "restart pending: upgrade to 0.1.1" || bad "doctor startup check shows no pending-restart marker after staging"
[ "$FAIL" = 0 ] && ok "R154 doctor startup + recovery + pending-restart marker" || true
check "R154"

echo "== R152 manage rule"
PV=$(NEXUS_HOME="$MGR_HOME" "$NX0" manage rule preview --domain example.com --action block 2>&1)
echo "$PV" | grep -q "policy version:" || bad "manage rule preview shows no policy version"
VER=$(echo "$PV" | grep -oE "policy version: [0-9]+" | grep -oE "[0-9]+")
[ -n "$VER" ] || { bad "could not parse policy version from preview"; VER=0; }
NEXUS_HOME="$MGR_HOME" "$NX0" manage rule submit --domain example.com --action block --expect-version "$VER" 2>&1 | grep -q "policy version is now" || bad "manage rule submit with current version failed"
SHOW=$(NEXUS_HOME="$MGR_HOME" "$NX0" manage rule show 2>&1)
echo "$SHOW" | grep -q "example.com" || bad "manage rule show lacks the submitted rule"
# A second submit pins the new version, so the first version becomes
# a stale (non-zero) expectation: expected_version=0 means "no
# expectation" by design, so only a non-zero stale version proves
# the guard.
VER1=$(echo "$SHOW" | grep -oE "policy version: [0-9]+" | grep -oE "[0-9]+")
NEXUS_HOME="$MGR_HOME" "$NX0" manage rule submit --domain second.example --action block --expect-version "$VER1" 2>&1 | grep -q "policy version is now" || bad "second manage rule submit failed"
if NEXUS_HOME="$MGR_HOME" "$NX0" manage rule submit --domain stale.example --action block --expect-version "$VER1" 2>&1 | grep -qi "failedprecondition\|policy changed"; then ok "stale --expect-version refused"; else bad "stale --expect-version was not refused"; fi
NEXUS_HOME="$MGR_HOME" "$NX0" manage rule rollback --version "$VER1" 2>&1 | grep -q "rolled back" || bad "manage rule rollback failed"
SHOW=$(NEXUS_HOME="$MGR_HOME" "$NX0" manage rule show 2>&1)
echo "$SHOW" | grep -q "example.com" || bad "example.com missing after rollback to version $VER1"
echo "$SHOW" | grep -q "second.example" && bad "second.example still present after rollback"
echo "$SHOW" | grep -q "stale.example" && bad "stale.example present after rollback (refused submit leaked in)"
[ "$FAIL" = 0 ] && ok "R152 preview/submit/version-check/rollback" || true
check "R152"

echo "== R67 local upgrade (0.1.0 -> 0.1.1)"
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade check --version 0.1.1 --url "http://127.0.0.1:$HTTP_PORT/nexus-0.1.1" --sha256 "$SHA1" 2>&1 | grep -qi "verifies" || bad "upgrade check failed"
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade start --version 0.1.1 --url "http://127.0.0.1:$HTTP_PORT/nexus-0.1.1" --sha256 "$SHA1" 2>&1 | tail -2
for _ in $(seq 1 60); do
  ST=$(NEXUS_HOME="$MGR_HOME" "$NX0" upgrade status 2>&1)
  echo "$ST" | grep -q "succeeded" && break
  echo "$ST" | grep -qi "failed\|rolled-back" && { bad "upgrade to 0.1.1 failed: $ST"; break; }
  sleep 3
done
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade status 2>&1 | grep -q "succeeded" || bad "upgrade status never reached succeeded"
BV=$(python3 -c "import json;print(json.load(open('$MGR_HOME/daemon.json'))['version'])" 2>/dev/null)
[ "$BV" = "0.1.1" ] || bad "daemon.json version = $BV, want 0.1.1"
[ "$FAIL" = 0 ] && ok "R67 local upgrade to 0.1.1" || true
check "R67 upgrade"

echo "== R67 auto-rollback (bad 0.1.2 target; daemon is on 0.1.1)"
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade start --version 0.1.2 --url "http://127.0.0.1:$HTTP_PORT/nexus-bad" --sha256 "$SHABAD" 2>&1 | tail -2
for _ in $(seq 1 80); do
  ST=$(NEXUS_HOME="$MGR_HOME" "$NX0" upgrade status 2>&1)
  echo "$ST" | grep -q "rolled-back" && break
  sleep 3
done
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade status 2>&1 | grep -q "rolled-back" || bad "bad-target upgrade did not roll back"
BV=$(python3 -c "import json;print(json.load(open('$MGR_HOME/daemon.json'))['version'])" 2>/dev/null)
[ "$BV" = "0.1.1" ] || bad "version after rollback = $BV, want 0.1.1"
[ "$FAIL" = 0 ] && ok "R67 auto-rollback to 0.1.1" || true
check "R67 rollback"

echo "== R67 explicit rollback (0.1.1 -> 0.1.2, then back)"
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade start --version 0.1.2 --url "http://127.0.0.1:$HTTP_PORT/nexus-0.1.2" --sha256 "$SHA2" >/dev/null 2>&1
for _ in $(seq 1 60); do NEXUS_HOME="$MGR_HOME" "$NX0" upgrade status 2>&1 | grep -q "succeeded" && break; sleep 3; done
BV=$(python3 -c "import json;print(json.load(open('$MGR_HOME/daemon.json'))['version'])" 2>/dev/null)
[ "$BV" = "0.1.2" ] || bad "upgrade to 0.1.2 left daemon at $BV"
NEXUS_HOME="$MGR_HOME" "$NX0" upgrade rollback 2>&1 | tail -1
for _ in $(seq 1 60); do NEXUS_HOME="$MGR_HOME" "$NX0" upgrade status 2>&1 | grep -q "rolled-back" && break; sleep 3; done
BV=$(python3 -c "import json;print(json.load(open('$MGR_HOME/daemon.json'))['version'])" 2>/dev/null)
[ "$BV" = "0.1.1" ] || bad "explicit rollback left daemon at $BV, want 0.1.1"
[ "$FAIL" = 0 ] && ok "R67 explicit rollback" || true
check "R67 explicit rollback"

echo "== R146 service install (temp unit dir; no systemd as PID 1)"
export NEXUS_SYSTEMD_UNIT_DIR="$VDIR/units"; mkdir -p "$VDIR/units"
# Install writes the unit, daemon-reload passes (systemctl exits 0
# even without PID 1 systemd), then `systemctl enable` fails
# because systemd cannot see a unit in the temp dir — and Install
# rolls back by removing the unit. That is the correct behaviour:
# a failed install must not leave a half-installed service. The
# unit CONTENT itself is asserted by TestSystemdUnitContent /
# TestLaunchdPlistContent (run live below); this leg checks the
# install flow reaches enable and rolls back cleanly.
if NEXUS_HOME="$MGR_HOME" "$NX0" service install 2>&1 | tee "$VDIR/service-install.out" | grep -qi "systemctl enable"; then
  ok "service install reached systemctl enable (unit was written, daemon-reload passed)"
else
  bad "service install did not fail at systemctl enable (see $VDIR/service-install.out)"
fi
[ -f "$VDIR/units/nexus.service" ] && bad "failed install left a unit file behind (rollback did not clean up)" || ok "failed install rolled back: no unit file left"
if (export TMPDIR=$HOME/workspace/.tmp-gotest GOCACHE=$HOME/workspace/.tmp-gotest/gocache GOTMPDIR=$HOME/workspace/.tmp-gotest; "$GO" test ./internal/platform/ -run 'TestSystemdUnitContent|TestLaunchdPlistContent' -count=1 2>&1 | grep -q "^ok"); then ok "R146 unit + plist content (live unit tests)"; else bad "R146 unit/plist content tests failed"; fi
check "R146"

if [ "$FAIL" = 0 ]; then echo; echo "ALL C3 LIVE CHECKS PASSED"; else echo; echo "C3 LIVE CHECKS FAILED (see FAIL lines above)"; exit 1; fi
