// Api: the single interface every page talks to. Two implementations exist
// (mock.ts, connect.ts) and pages never know which one is wired in —
// switching mock <-> real only changes the base URL / transport (see
// index.ts), never the pages.
//
// All methods map 1:1 onto frozen proto RPCs (proto/nexus/v1/*.proto).
// Where the proto has no RPC for a design-screen element, the gap is
// documented in web/README.md ("proto 缺口") instead of inventing a call.
import type {
  Device,
  Path,
  Service,
} from "../gen/nexus/v1/common_pb.js";
import type { CheckEvent } from "../gen/nexus/v1/doctor_pb.js";
import type {
  ListPathsResponse,
  RelayStatus,
  Rule,
} from "../gen/nexus/v1/routing_pb.js";
import type { QuestionInfo } from "../gen/nexus/v1/agent_pb.js";
import type {
  DesktopServer,
  ResolveShareResponse,
  Share,
  ShareFileEntry,
} from "../gen/nexus/v1/share_pb.js";

export interface RouteExplanation {
  destination: string;
  reason: string;
  /** "direct" | "relay" | "transit" | "blocked" (proto ExplainRouteResponse.via). */
  via: string;
  /** Measured RTT in ms. 0 means "not measured" — callers must render
   *  "未测得", never "0 ms" (I3: ExplainRoute measures RTT by probing
   *  the target; local/blocked/public destinations stay 0). */
  rttMs: bigint;
}

export interface DoctorReport {
  checks: CheckEvent[];
  checkedAtUnix: bigint;
  summary: string;
}

export interface InviteResult {
  code: string;
  managerPeerId: Uint8Array;
  rootFingerprint: Uint8Array;
  managerAddrs: string[];
}

export interface Api {
  listDevices(): Promise<{ devices: Device[]; rosterVersion: bigint }>;
  join(code: string, deviceName: string): Promise<{ devices: Device[] }>;
  /** Issues a fresh join code (NodeService.Invite, I3 P5). Manager only. */
  invite(): Promise<InviteResult>;
  revoke(peerId: Uint8Array<ArrayBuffer>): Promise<bigint>;
  listServices(): Promise<Service[]>;
  /** Every published service in the network (P3): local plus a
   *  best-effort fan-out; unreachableDevices names members whose
   *  services are absent. */
  listAllServices(): Promise<{ services: Service[]; unreachableDevices: string[] }>;
  publishService(service: Service): Promise<void>;
  revokeService(name: string): Promise<void>;
  resolve(name: string): Promise<{ service: Service | undefined; paths: Path[] }>;
  explainRoute(dst: string, app?: string): Promise<RouteExplanation>;
  /** This node's paths (RoutingService.ListPaths, I4 P1). Empty peerId
   *  lists paths to every roster device except self; a set peerId lists
   *  only that device's paths. The response is local-view only (see
   *  ListPathsResponse.localViewOnly): cross-pairs are never returned,
   *  and a missing row means "not measured from here", never "down". */
  listPaths(peerId?: Uint8Array<ArrayBuffer>): Promise<ListPathsResponse>;
  /** Relay pool with last probe results (RoutingService.ListRelays,
   *  I4 P2). online is the roster's last known state, not a probe
   *  verdict; an unprobed relay reports lastRttMs and lastProbeUnix
   *  as 0 — render "未探测", never "0 ms". */
  listRelays(): Promise<RelayStatus[]>;
  listRules(): Promise<Rule[]>;
  /** Adds or replaces one rule (RoutingService.SetRule, R150/I4).
   *  Returns the new policy version. */
  setRule(rule: Rule): Promise<bigint>;
  /** Restores a previous policy version (R125). Returns the version
   *  the daemon is on after the rollback. */
  rollbackPolicy(version: bigint): Promise<bigint>;
  /** Predicts a rule's impact without applying it (R110/I4). */
  simulate(rule: Rule): Promise<{ affected: string[]; summary: string }>;
  /** Vault (M8, R74): secret names only — values are fetched on demand. */
  listSecrets(): Promise<string[]>;
  putSecret(name: string, secret: string): Promise<void>;
  getSecret(name: string): Promise<string>;
  /** Streams check events as they complete; resolves when the stream ends. */
  runChecks(
    includeRemote: boolean,
    onEvent: (event: CheckEvent) => void,
  ): Promise<void>;
  /** Remote diagnosis (P4, I4): streams a roster peer's checks, as
   *  reported by its own daemon; peer is a roster name or peer id. */
  runRemoteChecks(
    peer: string,
    onEvent: (event: CheckEvent) => void,
  ): Promise<void>;
  getReport(): Promise<DoctorReport>;
  /** Pending questions on this daemon: the owner's own plus remote
   *  notices pushed from other devices (I5 C1, m8 push). A remote
   *  notice is answered on its origin device, never here. */
  listQuestions(): Promise<QuestionInfo[]>;
  /** Streams question events as they arrive (asked | notice |
   *  answered); replays pending first, then live. Resolves when
   *  the stream ends. The console and `nexus agent watch` share
   *  this push — neither polls. */
  watchQuestions(
    onEvent: (event: string, question: QuestionInfo) => void,
  ): Promise<void>;
  /** Answers a question; device names the origin for a remote
   *  notice (empty = this device). Returns the normalized answer. */
  answerQuestion(id: string, answer: string, device?: string): Promise<string>;
  /** Temporary shares (I5 C1, R73/R160/R161). createShare returns
   *  the share and the token — shown once, never stored beside it. */
  createShare(
    kind: string,
    target: string,
    ttlSeconds: bigint,
    maxUses: bigint,
    readWrite: boolean,
  ): Promise<{ share: Share | undefined; token: string }>;
  listShares(): Promise<Share[]>;
  revokeShare(id: string): Promise<void>;
  /** Resolves a token (free — resolving spends no use) and returns
   *  the share plus the three guest tiers. */
  resolveShare(token: string): Promise<ResolveShareResponse>;
  /** Probes this machine for a local VNC/RDP server (R77). */
  discoverDesktop(): Promise<DesktopServer[]>;
  /** Lists one directory of a file share (free — listing spends
   *  no use). relPath is "" for the share root. */
  listShareFiles(token: string, relPath: string): Promise<ShareFileEntry[]>;
}

export type ApiMode = "mock" | "live";

export interface ApiHandle {
  api: Api;
  mode: ApiMode;
  /** Live base URL, or the mock scenario name in mock mode. */
  detail: string;
}
