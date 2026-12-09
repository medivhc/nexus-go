// Api selection: exactly one switch, no second set of pages.
//   1. ?api=<baseUrl> query param  -> live Connect client against that URL
//      (acceptance against a running daemon, e.g. ?api=http://127.0.0.1:42187).
//   2. VITE_NEXUS_API_URL build env -> live client against that URL.
//   3. otherwise                   -> mock client (default dev/demo mode).
// Mock scenario: ?mock=empty renders every list empty (empty-state
// coverage); any other value is the default design-screen dataset.
import { ConnectApi } from "./connect.js";
import { MockApi } from "./mock.js";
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
