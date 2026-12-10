// MockApi: in-memory implementation of Api, shaped exactly like the frozen
// proto responses. Used to develop the four pages before M3 is complete
// (DoctorService server, real ExplainRoute RTT) and as the offline demo.
// Data mirrors the Stitch v2 design screens (stitch-*-v2.png): the same
// seven devices, eight services, relay pool and the
// "10 项通过、2 项提示" doctor report — including the rules-telemetry
// warning that the overview page shows as its bottom banner.
// racknerd-1e8245e is a roster device here (it is a real mesh member in
// production): ListRelays names relays via the roster, so a relay that
// is not in the roster could not be named on the paths page.
//
// Scenarios (query param ?mock=...):
//   default — the full design-screen dataset.
//   empty   — every list empty; pages must render their empty states.
//   (No other scenario exists; unknown values fall back to default.)
import { ConnectError, Code } from "@connectrpc/connect";
import {
  Device,
  Health,
  Path,
  Service,
} from "../gen/nexus/v1/common_pb.js";
import { CheckEvent } from "../gen/nexus/v1/doctor_pb.js";
import { QuestionInfo } from "../gen/nexus/v1/agent_pb.js";
import {
  DesktopServer,
  ResolveShareResponse,
  Share,
  ShareFileEntry,
} from "../gen/nexus/v1/share_pb.js";
import {
  ListPathsResponse,
  RelayStatus,
  Rule,
  RuleAction,
} from "../gen/nexus/v1/routing_pb.js";
import { TerminalSession } from "../gen/nexus/v1/terminal_pb.js";
import type {
  Api,
  DoctorReport,
  InviteResult,
  NetworkInfo,
  PasskeyInfo,
  RouteExplanation,
  TerminalAttach,
  TerminalCallbacks,
  WebSessionInfo,
} from "./types.js";

function peerId(seed: string): Uint8Array<ArrayBuffer> {
  // Deterministic fake 32-byte peer id (NOT a real key): FNV-ish hash of the name.
  const out = new Uint8Array(32);
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < seed.length; i++) {
    h1 = (Math.imul(h1 ^ seed.charCodeAt(i), 0x01000193) >>> 0) & 0xff;
    h2 = (Math.imul(h2 ^ (seed.charCodeAt(i) + 7), 0x85ebca6b) >>> 0) & 0xff;
    out[i % 32] ^= h1;
    out[(i + 11) % 32] ^= h2;
  }
  out[0] |= 1;
  return out;
}

const NOW = Math.floor(Date.now() / 1000);

function device(
  name: string,
  online: boolean,
  caps: Record<string, string>,
  lastSeenAgoSec: number,
): Device {
  return new Device({
    peerId: peerId(name),
    name,
    addrs: [`10.144.144.${name.length + 2}:4433`],
    caps,
    version: "0.1.0",
    lastSeenUnix: BigInt(NOW - lastSeenAgoSec),
    online,
  });
}

function service(
  name: string,
  deviceName: string,
  proto: string,
  port: number,
  health: Health,
  group = "",
): Service {
  return new Service({
    name: `${name}.${deviceName.toLowerCase()}.internal`,
    device: deviceName,
    proto,
    port,
    health,
    group,
  });
}

function path(
  id: string,
  via: string,
  relayName: string | undefined,
  rttMs: number,
  loss: number,
  score: number,
): Path {
  return new Path({
    id,
    via,
    relay: relayName ? peerId(relayName) : new Uint8Array(0),
    rttMs: BigInt(rttMs),
    loss,
    metered: false,
    score,
  });
}

/** Server id format (internal/relay/paths.go): "<via>:<hex peer[:4]>".
 *  The paths page attributes a ListPaths row to its destination device
 *  by this prefix — no other Path field names the destination. */
function pathId(via: string, deviceName: string): string {
  return `${via}:${hex(peerId(deviceName).slice(0, 4))}`;
}

/** Paths from this node to one device, mirroring the resolve() values
 *  for that device. The design screen's per-service rows collapse to
 *  one row per destination device under ListPaths. */
function pathsTo(deviceName: string): Path[] {
  switch (deviceName) {
    case "NU-SH-1217":
      return [path(pathId("direct", deviceName), "direct", undefined, 18, 0, 93)];
    case "手机":
      return [path(pathId("direct", deviceName), "direct", undefined, 24, 0, 90)];
    case "MacBook Pro":
      return [path(pathId("relay", deviceName), "relay", "sg-relay-01", 142, 0, 55)];
    case "nas-home":
      // Offline: the direct dial fails, so no direct row; the relay row
      // survives from the probe cache with RTT 0 ("未测得", never 0 ms).
      return [path(pathId("relay", deviceName), "relay", "sg-relay-01", 0, 0, 20)];
    case "sg-relay-01":
      return [path(pathId("direct", deviceName), "direct", undefined, 142, 0, 55)];
    case "racknerd-1e8245e":
      return [path(pathId("direct", deviceName), "direct", undefined, 161, 0, 50)];
    default:
      return [];
  }
}

function check(
  name: string,
  status: string,
  detail: string,
  hint = "",
): CheckEvent {
  return new CheckEvent({ name, status, detail, hint });
}

const DEFAULT_DEVICES: Device[] = [
  device("xc-pc-linux", true, { terminal: "1", service: "1", exit: "1" }, 0),
  device("NU-SH-1217", true, { terminal: "1", service: "1" }, 0),
  device("手机", true, { terminal: "1" }, 0),
  device("MacBook Pro", true, { terminal: "1", service: "1" }, 0),
  device("nas-home", false, { service: "1" }, 2 * 3600),
  device("sg-relay-01", true, { relay: "1", service: "1" }, 0),
  device("racknerd-1e8245e", true, { relay: "1" }, 0),
];

const DEFAULT_SERVICES: Service[] = [
  service("code-server", "xc-pc-linux", "http", 8443, Health.OK, "dev-stack"),
  service("PostgreSQL", "xc-pc-linux", "tcp", 5432, Health.OK, "dev-stack"),
  service("ollama", "xc-pc-linux", "tcp", 11434, Health.UNKNOWN),
  service("Immich 相册", "NU-SH-1217", "http", 2283, Health.OK),
  service("jellyfin", "NU-SH-1217", "http", 8096, Health.OK),
  service("Grafana", "sg-relay-01", "http", 3000, Health.DEGRADED),
  service("files", "手机", "tcp", 8080, Health.OK),
  service("notes", "MacBook Pro", "http", 3000, Health.OK),
];

/** Per-destination canned ExplainRoute answers (design-screen values).
 *  Keys are the REAL `.internal` names the console queries (device
 *  latency fan-out and the vias fan-out both send `<name>.internal`):
 *  a bare name must never hit a canned RTT here, because the real
 *  engine treats a bare name as a public name and never probes it
 *  (see explainRoute below). */
const EXPLAINS: Record<string, RouteExplanation> = {
  "code-server.xc-pc-linux.internal": {
    destination: "code-server.xc-pc-linux.internal",
    reason: "规则直连优先",
    via: "direct",
    rttMs: 12n,
  },
  "xc-pc-linux.internal": {
    destination: "xc-pc-linux.internal",
    reason: "同一网络直连",
    via: "direct",
    // 本机：真实引擎不拨测本地目标，RTT 恒为 0（未测得）。
    // mock 若给 12ms，总览平均延迟会把本机算进去，与 live 行为不符。
    rttMs: 0n,
  },
  "NU-SH-1217.internal": {
    destination: "NU-SH-1217.internal",
    reason: "规则直连优先",
    via: "direct",
    rttMs: 18n,
  },
  "手机.internal": {
    destination: "手机.internal",
    reason: "规则直连优先",
    via: "direct",
    rttMs: 24n,
  },
  "MacBook Pro.internal": {
    destination: "MacBook Pro.internal",
    reason: "直连延迟波动，经中继更稳",
    via: "relay",
    rttMs: 142n,
  },
  "sg-relay-01.internal": {
    destination: "sg-relay-01.internal",
    reason: "中继节点",
    via: "relay",
    rttMs: 142n,
  },
};

const DEFAULT_CHECKS: CheckEvent[] = [
  check("本机身份", "pass", "身份密钥与证书正常"),
  check("根密钥", "pass", "根公钥指纹与名册一致"),
  check("QUIC 监听", "pass", "监听端口与虚拟网段检查通过，状态正常"),
  check("控制面回环", "pass", "回环 Connect API 可达"),
  check("到 xc-pc-linux", "pass", "直连 12 ms"),
  check("到 NU-SH-1217", "pass", "直连 18 ms"),
  check("到 手机", "pass", "直连 24 ms"),
  check("到 MacBook Pro", "warn", "直连 142 ms，延迟波动", "经中继访问更稳定"),
  check("服务探针", "pass", "7 个服务健康，1 个未知"),
  check("规则引擎遥测", "warn", "局部数据拉取超时", "点击重试可恢复"),
  check("名册版本", "pass", "名册版本一致"),
  check("中继池", "pass", "2 个中继在线，故障自动切换就绪"),
];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** First-match-wins decision for the mock's Simulate, mirroring the
 *  engine's R150 order (layer, then priority, then specificity).
 *  Exactness is the Rule.exact field. */
function mockDecide(rules: Rule[], dst: string, app = ""): string {
  const layer = (r: Rule): number => {
    if (r.app && (r.domain || r.cidr)) return 0;
    if (r.app) return 1;
    if (r.domain || r.cidr) return 2;
    return 3;
  };
  const matches = (r: Rule): boolean => {
    if (r.app && app && r.app.toLowerCase() !== app.toLowerCase()) {
      return false;
    }
    if (r.domain) {
      const d = dst.toLowerCase();
      const want = r.domain.toLowerCase();
      if (r.exact ? d !== want : !(d === want || d.endsWith(`.${want}`))) {
        return false;
      }
    }
    return true;
  };
  const specificity = (r: Rule): number =>
    (r.exact ? 1000 : 0) + r.domain.length;
  const sorted = [...rules]
    .filter(matches)
    .sort(
      (a, b) =>
        layer(a) - layer(b) ||
        b.priority - a.priority ||
        specificity(b) - specificity(a),
    );
  if (sorted.length === 0) return "direct (内置默认)";
  const action =
    sorted[0].action === RuleAction.BLOCK
      ? "block"
      : sorted[0].action === RuleAction.VIA
        ? "via"
        : "direct";
  return `${action} (规则)`;
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export class MockApi implements Api {
  private devices: Device[];
  private services: Service[];
  private checks: CheckEvent[];
  private secrets: Map<string, string>;
  private rosterVersion = 6n;
  private empty: boolean;
  /** User rules (the built-in default is appended by listRules). */
  private rules: Rule[] = [];
  private rulesVersion = 0n;
  /** Policy snapshots by version (R125 rollback in the mock). */
  private rulesHistory = new Map<bigint, Rule[]>();

  constructor(scenario = "default") {
    this.empty = scenario === "empty";
    this.devices = this.empty ? [] : DEFAULT_DEVICES.map((d) => d);
    this.services = this.empty ? [] : DEFAULT_SERVICES.map((s) => s);
    this.checks = this.empty ? [] : DEFAULT_CHECKS.map((c) => c);
    // Demo vault entries (fake values, same shape as the real store).
    this.secrets = new Map(
      this.empty
        ? []
        : [
            ["github-token", "ghp-demo-only-not-a-real-token"],
            ["wifi-password", "demo-wifi-password"],
          ],
    );
  }

  private async lag(): Promise<void> {
    await sleep(120 + Math.random() * 180);
  }

  async listDevices() {
    await this.lag();
    return { devices: [...this.devices], rosterVersion: this.rosterVersion };
  }

  async join(code: string, deviceName: string) {
    await this.lag();
    if (!code.trim() || !deviceName.trim()) {
      throw new ConnectError(
        "加入码与设备名不能为空",
        Code.InvalidArgument,
      );
    }
    if (this.devices.some((d) => d.name === deviceName)) {
      throw new ConnectError(
        `设备 ${deviceName} 已在名册中`,
        Code.AlreadyExists,
      );
    }
    this.devices.push(
      device(deviceName, true, { terminal: "1" }, 0),
    );
    this.rosterVersion += 1n;
    return { devices: [...this.devices] };
  }

  async invite(): Promise<InviteResult> {
    await this.lag();
    // Fake code in the real 6+6 shape; the mock manager is the first
    // device, and the fingerprint is its deterministic fake peer id.
    // A real invite is single-use / 10 minutes — the mock never burns.
    const mgr = this.devices[0];
    return {
      code: "DEMO12-ABCDEF",
      managerPeerId: mgr ? mgr.peerId : peerId("mock-manager"),
      rootFingerprint: peerId("mock-root"),
      managerAddrs: ["10.144.144.4:4433"],
    };
  }

  async revoke(peerId: Uint8Array) {
    await this.lag();
    const before = this.devices.length;
    const target = hex(peerId);
    this.devices = this.devices.filter((d) => hex(d.peerId) !== target);
    if (this.devices.length === before) {
      throw new ConnectError("设备不在名册中", Code.NotFound);
    }
    this.rosterVersion += 1n;
    return this.rosterVersion;
  }

  async listServices() {
    await this.lag();
    return [...this.services];
  }

  async listAllServices() {
    await this.lag();
    // The mock has one registry for all devices, so the fan-out
    // always answers; unreachable stays empty.
    return { services: [...this.services], unreachableDevices: [] as string[] };
  }

  async publishService(svc: Service) {
    await this.lag();
    if (this.services.some((s) => s.name === svc.name)) {
      throw new ConnectError(`服务 ${svc.name} 已发布`, Code.AlreadyExists);
    }
    this.services.push(svc);
  }

  async revokeService(name: string) {
    await this.lag();
    const before = this.services.length;
    this.services = this.services.filter((s) => s.name !== name);
    if (this.services.length === before) {
      throw new ConnectError("服务未找到", Code.NotFound);
    }
  }

  async resolve(name: string) {
    await this.lag();
    const svc = this.services.find(
      (s) => s.name === name || s.name.split(".")[0] === name,
    );
    if (!svc) {
      throw new ConnectError(`未找到服务 ${name}`, Code.NotFound);
    }
    // Paths to the service's device, mirroring the design-screen rows.
    const paths: Path[] = [];
    const short = svc.name.split(".")[0];
    if (svc.device === "xc-pc-linux") {
      paths.push(path(`${short}-direct`, "direct", undefined, 12, 0, 95));
    } else if (svc.device === "NU-SH-1217") {
      paths.push(path(`${short}-direct`, "direct", undefined, 18, 0, 93));
    } else if (svc.device === "手机") {
      paths.push(path(`${short}-direct`, "direct", undefined, 24, 0, 90));
    } else if (svc.device === "MacBook Pro") {
      paths.push(path(`${short}-relay`, "relay", "sg-relay-01", 142, 0, 55));
    } else if (svc.device === "sg-relay-01") {
      paths.push(path(`${short}-relay`, "relay", "sg-relay-01", 142, 0, 55));
    }
    return { service: svc, paths };
  }

  async listPaths(peerId?: Uint8Array<ArrayBuffer>): Promise<ListPathsResponse> {
    await this.lag();
    // Self is the first device (design screen: 本机 · xc-pc-linux); the
    // real server skips self for an empty peer_id, so the mock does too.
    const self = this.devices[0];
    const targets = this.devices.filter(
      (d) => !self || hex(d.peerId) !== hex(self.peerId),
    );
    if (peerId && peerId.length > 0) {
      const hit = targets.find((d) => hex(d.peerId) === hex(peerId));
      if (!hit) {
        throw new ConnectError("设备不在名册中", Code.NotFound);
      }
      return new ListPathsResponse({
        paths: pathsTo(hit.name),
        localViewOnly: true,
      });
    }
    return new ListPathsResponse({
      paths: targets.flatMap((d) => pathsTo(d.name)),
      localViewOnly: true,
    });
  }

  async listRelays(): Promise<RelayStatus[]> {
    await this.lag();
    if (this.empty) return [];
    // Design-screen pool: sg-relay-01 probed 12s ago at 142 ms;
    // racknerd-1e8245e probed 8s ago with no RTT (last_rtt_ms 0 =
    // unprobed — the page renders "未探测", never "0 ms").
    const now = Math.floor(Date.now() / 1000);
    const byName = new Map(this.devices.map((d) => [d.name, d]));
    const relay = (
      name: string,
      lastRttMs: number,
      lastProbeAgoSec: number,
    ): RelayStatus => {
      const d = byName.get(name);
      return new RelayStatus({
        peerId: peerId(name),
        addrs: d ? [...d.addrs] : [],
        lastRttMs: BigInt(lastRttMs),
        lastProbeUnix: BigInt(now - lastProbeAgoSec),
        online: d ? d.online : true,
      });
    };
    return [
      relay("sg-relay-01", 142, 12),
      relay("racknerd-1e8245e", 0, 8),
    ];
  }

  async explainRoute(dst: string, app = ""): Promise<RouteExplanation> {
    await this.lag();
    const key = dst.trim();
    const hit = EXPLAINS[key];
    if (hit && !this.empty) {
      return { ...hit };
    }
    // No canned `.internal` answer. Mirror the real engine contract
    // (internal/routing/engine.go Explain): a bare name is a public
    // name — default direct exit, never probed, RTT 0. An unknown
    // `.internal` name is NotFound, as before. An app-scoped rule
    // only matches when the app matches (mockDecide takes app).
    if (!key.endsWith(".internal")) {
      const decided = mockDecide(this.rules, key, app);
      return {
        destination: key,
        reason: decided.startsWith("direct (内置默认)")
          ? "公网名：默认直连出口"
          : `公网名：${decided}`,
        via: decided.startsWith("block") ? "blocked" : decided.startsWith("via") ? "via" : "direct",
        rttMs: 0n,
      };
    }
    throw new ConnectError(
      `无法解释去向 ${dst}：不在名册或服务中`,
      Code.NotFound,
    );
  }

  async listRules(): Promise<Rule[]> {
    await this.lag();
    // I4: the rule engine is live; user rules first (R150 order is
    // the server's job — the mock keeps insertion order), then the
    // built-in default (.internal -> direct) last.
    const sorted = [...this.rules].sort((a, b) => b.priority - a.priority);
    return [
      ...sorted,
      new Rule({
        domain: ".internal",
        action: RuleAction.DIRECT,
        priority: 0,
      }),
    ];
  }

  async setRule(rule: Rule): Promise<bigint> {
    await this.lag();
    if (!rule.app && !rule.domain && !rule.cidr) {
      throw new ConnectError(
        "规则至少需要 app、域名或地址段中的一个",
        Code.InvalidArgument,
      );
    }
    const i = this.rules.findIndex(
      (r) =>
        r.app === rule.app &&
        r.domain === rule.domain &&
        r.cidr === rule.cidr,
    );
    if (i >= 0) this.rules[i] = rule;
    else this.rules.push(rule);
    this.rulesVersion += 1n;
    this.rulesHistory.set(this.rulesVersion, [...this.rules]);
    return this.rulesVersion;
  }

  async rollbackPolicy(version: bigint): Promise<bigint> {
    await this.lag();
    const snap = this.rulesHistory.get(version);
    if (snap === undefined) {
      throw new ConnectError(
        `没有策略版本 ${version}`,
        Code.NotFound,
      );
    }
    this.rules = [...snap];
    this.rulesVersion = version;
    return this.rulesVersion;
  }

  async simulate(
    rule: Rule,
  ): Promise<{ affected: string[]; summary: string }> {
    await this.lag();
    // Same first-match-wins reading as the engine (R150, simplified
    // to the mock's sample set): destinations whose decision changes
    // when the candidate is added. The mock's samples are the
    // services, the roster .internal names and one public name.
    const samples = new Set<string>();
    for (const s of this.services) samples.add(s.name);
    for (const d of this.devices) samples.add(`${d.name}.internal`);
    samples.add("example.com");
    const before = [...this.rules];
    const after = [...this.rules, rule];
    const affected: string[] = [];
    for (const dst of samples) {
      const b = mockDecide(before, dst);
      const a = mockDecide(after, dst);
      if (b !== a) affected.push(`${dst}: ${b} -> ${a}`);
    }
    return {
      affected,
      summary: `在 ${samples.size} 个已知目标上模拟；${affected.length} 个改变决策`,
    };
  }

  // Vault (M8, mock): same method shape as the live client. R145 is
  // enforced server-side in production; the mock stores what it is
  // given — the demo values above are fake by construction.
  async listSecrets() {
    await this.lag();
    return [...this.secrets.keys()].sort();
  }

  async putSecret(name: string, secret: string) {
    await this.lag();
    if (!name.trim() || !secret) {
      throw new ConnectError("名称与秘密值不能为空", Code.InvalidArgument);
    }
    this.secrets.set(name, secret);
  }

  async getSecret(name: string) {
    await this.lag();
    const value = this.secrets.get(name);
    if (value === undefined) {
      throw new ConnectError(`没有名为 ${name} 的秘密`, Code.NotFound);
    }
    return value;
  }

  async runChecks(
    _includeRemote: boolean,
    onEvent: (event: CheckEvent) => void,
  ): Promise<void> {
    // Server-streaming shape: events arrive one at a time, like the real
    // DoctorService.RunChecks stream.
    for (const c of this.checks) {
      await sleep(220);
      onEvent(c);
    }
    if (this.empty) {
      await sleep(200);
    }
  }

  async runRemoteChecks(
    _peer: string,
    onEvent: (event: CheckEvent) => void,
  ): Promise<void> {
    // Mock remote diagnosis (P4): the same canned checks, streamed
    // the same way — the mock has no second daemon to dial.
    await this.runChecks(true, onEvent);
  }

  async getReport(): Promise<DoctorReport> {
    await this.lag();
    const passed = this.checks.filter((c) => c.status === "pass").length;
    const warned = this.checks.filter((c) => c.status === "warn").length;
    const failed = this.checks.filter((c) => c.status === "fail").length;
    return {
      checks: [...this.checks],
      checkedAtUnix: BigInt(Math.floor(Date.now() / 1000)),
      summary:
        this.checks.length === 0
          ? "暂无诊断报告"
          : `${passed} 项通过、${warned} 项提示、${failed} 项失败`,
    };
  }

  // --- Web node (I5-C2, mock) ---
  // The mock terminal is a canned shell: it prints a banner, echoes
  // each line back as the command's "output", and never touches a
  // real daemon. Sessions live only in this page's memory, like the
  // real ones live in the daemon.

  private mockSessions = new Map<
    string,
    { device: string; command: string; createdAtUnix: number }
  >();
  private mockSessionSeq = 0;
  private mockPasskeys: PasskeyInfo[] = [
    {
      id: "mock-passkey-1",
      name: "MacBook Pro 触控 ID",
      alg: -7,
      signCount: 12,
      createdUnix: BigInt(Math.floor(Date.now() / 1000) - 86400 * 30),
    },
  ];

  async openSession(device: string, command: string): Promise<string> {
    await this.lag();
    this.mockSessionSeq += 1;
    const id = `mock-session-${this.mockSessionSeq}`;
    this.mockSessions.set(id, {
      device,
      command,
      createdAtUnix: Math.floor(Date.now() / 1000),
    });
    return id;
  }

  async closeSession(sessionId: string, _kill: boolean): Promise<void> {
    await this.lag();
    this.mockSessions.delete(sessionId);
  }

  async listSessions(): Promise<TerminalSession[]> {
    await this.lag();
    return [...this.mockSessions.entries()].map(
      ([sessionId, s]) =>
        new TerminalSession({
          sessionId,
          device: s.device,
          command: s.command || "shell",
          state: "detached",
          cols: 120,
          rows: 30,
          createdAtUnix: BigInt(s.createdAtUnix),
        }),
    );
  }

  attachSession(
    sessionId: string,
    cb: TerminalCallbacks,
  ): TerminalAttach {
    const enc = new TextEncoder();
    const info = this.mockSessions.get(sessionId);
    let closed = false;
    const timers: ReturnType<typeof setTimeout>[] = [];
    const emit = (text: string, delay: number) => {
      timers.push(
        setTimeout(() => {
          if (!closed) cb.onData(enc.encode(text), "stdout");
        }, delay),
      );
    };
    emit(
      `Nexus Go 网页终端（Mock 演示）\r\n会话 ${sessionId} · ${info?.device ?? "?"} · ${info?.command || "shell"}\r\n$ `,
      150,
    );
    return {
      send: (data: Uint8Array<ArrayBuffer>) => {
        if (closed) return;
        const text = new TextDecoder().decode(data).replace(/\r?\n$/, "");
        if (!text) return;
        emit(`${text}\r\n（mock：命令未真实执行，仅回显）\r\n$ `, 120);
      },
      resize: () => {},
      close: () => {
        closed = true;
        for (const t of timers) clearTimeout(t);
      },
    };
  }

  async webSession(): Promise<WebSessionInfo | null> {
    await this.lag();
    // Mock mode is the design-screen demo: it pretends a browser
    // session is live so the Browser page renders its logged-in
    // state. There is no real daemon behind it.
    return {
      valid: true,
      via: "mock",
      createdUnix: BigInt(Math.floor(Date.now() / 1000) - 3600),
      expiresUnix: BigInt(Math.floor(Date.now() / 1000) + 11 * 3600),
    };
  }

  async revokeWebSession(): Promise<void> {
    await this.lag();
  }

  async listPasskeys(): Promise<PasskeyInfo[]> {
    await this.lag();
    return [...this.mockPasskeys];
  }

  async registerPasskey(label: string): Promise<PasskeyInfo> {
    await this.lag();
    const info: PasskeyInfo = {
      id: `mock-passkey-${Date.now()}`,
      name: label || "通行密钥",
      alg: -7,
      signCount: 0,
      createdUnix: BigInt(Math.floor(Date.now() / 1000)),
    };
    this.mockPasskeys.push(info);
    return info;
  }

  async revokePasskey(id: string): Promise<void> {
    await this.lag();
    this.mockPasskeys = this.mockPasskeys.filter((p) => p.id !== id);
  }

  async loginWithPasskey(): Promise<WebSessionInfo> {
    await this.lag();
    const s = await this.webSession();
    if (!s) throw new Error("mock 会话不可用");
    return s;
  }

  async networkInfo(): Promise<NetworkInfo> {
    await this.lag();
    return {
      version: "0.1.0",
      startedAtUnix: BigInt(Math.floor(Date.now() / 1000) - 7200),
      listenAddr: "127.0.0.1:4433",
      controlAddr: "127.0.0.1:45061",
      entryOk: true,
      entryError: "",
      controllerOk: true,
      controllerError: "",
      controllerAddr: "127.0.0.1:9090",
      socks5Port: 1080,
      httpPort: 8080,
      internalPort: 18081,
      upstreamSocks5: "",
      tunName: "",
      tunAddr: "",
      tunOk: null,
      tunError: "TUN 未启用（mock 演示）",
    };
  }

  serviceProxyUrl(_name: string, _path = "/"): string | null {
    // Mock mode has no daemon to proxy through: the Services page
    // falls back to copying the .internal address.
    return null;
  }

  loopbackToken(): string | undefined {
    // Mock mode has no loopback token: owner desktop correctly
    // reports "缺少凭证" instead of opening a viewer that cannot
    // connect.
    return undefined;
  }
  // ask_human push + shares (I5 C1): canned mock data in the same
  // shape as the live API, so the new pages render in mock mode.
  // watchQuestions replays the one pending question and then ends
  // (the mock has no second daemon to push from).
  async listQuestions() {
    await this.lag();
    if (this.empty) return [];
    return [
      new QuestionInfo({
        id: "q-demo-1",
        taskId: "task-demo-1",
        question: "是否把这次构建部署到测试节点？",
        kind: "single",
        options: ["yes", "no"],
        status: "pending",
        createdAtUnix: BigInt(Math.floor(Date.now() / 1000) - 120),
        originDevice: "",
        remote: false,
      }),
    ];
  }

  async watchQuestions(
    onEvent: (event: string, question: QuestionInfo) => void,
  ): Promise<void> {
    const qs = await this.listQuestions();
    for (const q of qs) {
      await sleep(300);
      onEvent(q.remote ? "notice" : "asked", q);
    }
  }

  async answerQuestion(id: string, answer: string, _device = "") {
    await this.lag();
    if (id !== "q-demo-1") {
      throw new ConnectError(`未知问题 ${id}`, Code.NotFound);
    }
    if (!["yes", "no"].includes(answer)) {
      throw new ConnectError(`答案必须是 yes 或 no`, Code.InvalidArgument);
    }
    return answer;
  }

  async createShare(
    kind: string,
    target: string,
    ttlSeconds: bigint,
    maxUses: bigint,
    readWrite: boolean,
  ) {
    await this.lag();
    const share = new Share({
      id: "sh-demo-1",
      kind,
      target,
      device: "xc-pc-linux",
      ttlSeconds,
      maxUses,
      uses: 0n,
      readOnly: !readWrite,
      createdAtUnix: BigInt(Math.floor(Date.now() / 1000)),
      expiresAtUnix:
        ttlSeconds > 0n
          ? BigInt(Math.floor(Date.now() / 1000)) + ttlSeconds
          : 0n,
      status: "active",
    });
    return { share, token: "sh_demo00000000000000000000000000" };
  }

  async listShares() {
    await this.lag();
    if (this.empty) return [];
    return [
      new Share({
        id: "sh-demo-1",
        kind: "tcp",
        target: "vnc",
        device: "xc-pc-linux",
        ttlSeconds: 3600n,
        maxUses: 5n,
        uses: 2n,
        readOnly: true,
        createdAtUnix: BigInt(Math.floor(Date.now() / 1000) - 600),
        expiresAtUnix: BigInt(Math.floor(Date.now() / 1000) + 3000),
        status: "active",
      }),
    ];
  }

  async revokeShare(id: string) {
    await this.lag();
    if (id !== "sh-demo-1") {
      throw new ConnectError(`未知分享 ${id}`, Code.NotFound);
    }
  }

  async resolveShare(token: string) {
    await this.lag();
    if (!token.startsWith("sh_")) {
      throw new ConnectError("分享不存在或已失效", Code.NotFound);
    }
    return new ResolveShareResponse({
      share: new Share({
        id: "sh-demo-1",
        kind: "tcp",
        target: "vnc",
        device: "xc-pc-linux",
        ttlSeconds: 3600n,
        maxUses: 5n,
        uses: 2n,
        readOnly: true,
        createdAtUnix: BigInt(Math.floor(Date.now() / 1000) - 600),
        expiresAtUnix: BigInt(Math.floor(Date.now() / 1000) + 3000),
        status: "active",
      }),
      originDevice: "xc-pc-linux",
      browserPath: `/#/share/${token}`,
      connectCommand: `nexus connect --share ${token}`,
      nativeHint:
        "VNC，只读：用浏览器打开，或先转发再用 VNC 客户端连接。",
    });
  }

  async discoverDesktop() {
    await this.lag();
    if (this.empty) return [];
    return [
      new DesktopServer({
        kind: "vnc",
        port: 5900,
        banner: "RFB 003.008",
        published: true,
        serviceName: "vnc.xc-pc-linux.internal",
      }),
    ];
  }

  async listShareFiles(token: string, relPath: string) {
    await this.lag();
    if (!token.startsWith("sh_")) {
      throw new ConnectError("分享不存在或已失效", Code.NotFound);
    }
    if (relPath !== "") return [];
    return [
      new ShareFileEntry({
        name: "README.md",
        isDir: false,
        size: 128n,
      }),
      new ShareFileEntry({
        name: "docs",
        isDir: true,
        size: 0n,
      }),
    ];
  }
}
