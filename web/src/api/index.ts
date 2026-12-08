// Api selection: exactly one switch, no second set of pages.
//   1. ?api=<baseUrl> query param  -> live Connect client against that URL
//      (acceptance against a running daemon, e.g. ?api=http://127.0.0.1:42187).
//   2. VITE_NEXUS_API_URL build env -> live client against that URL.
//   3. otherwise                   -> mock client (default dev/demo mode).
// Mock scenario: ?mock=empty renders every list empty (empty-state
// coverage); any other value is the default design-screen dataset.
import { ConnectApi } from "./connect.js";
import { MockApi, type MockRelay } from "./mock.js";
import type { ApiHandle } from "./types.js";

export function createApi(): ApiHandle {
  const params = new URLSearchParams(window.location.search);
  const queryUrl = params.get("api");
  const envUrl = import.meta.env.VITE_NEXUS_API_URL as string | undefined;
  const baseUrl = queryUrl ?? (envUrl || undefined);
  if (baseUrl) {
    return { api: new ConnectApi(baseUrl), mode: "live", detail: baseUrl };
  }
  const scenario = params.get("mock") ?? "default";
  return {
    api: new MockApi(scenario),
    mode: "mock",
    detail: `mock:${scenario}`,
  };
}

/** Relay-pool rows for the paths page. Mock carries them directly; the
 *  live client has no ListRelays RPC, so it derives the pool from the
 *  paths it already fetched (any path whose via is relay/transit names
 *  its relay peer). Callers pass the paths page's resolved paths. */
export function relayPoolFor(
  handle: ApiHandle,
  paths: { via: string; relay: Uint8Array }[],
  devices: { name: string; peerId: Uint8Array }[],
): MockRelay[] {
  if (handle.mode === "mock") {
    return (handle.api as MockApi).relays;
  }
  const byId = new Map(
    devices.map((d) => [hex(d.peerId), d.name]),
  );
  const seen = new Map<string, MockRelay>();
  for (const p of paths) {
    if (p.via !== "relay" && p.via !== "transit") continue;
    const name = byId.get(hex(p.relay)) ?? "未知中继";
    if (!seen.has(name)) {
      seen.set(name, { name, rttMs: null, online: true, lastProbeAgoSec: null });
    }
  }
  return [...seen.values()];
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
