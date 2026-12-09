// MockApi: in-memory implementation of Api, shaped exactly like the frozen
// proto responses. Used to develop the four pages before M3 is complete
// (DoctorService server, real ExplainRoute RTT) and as the offline demo.
// Data mirrors the Stitch v2 design screens (stitch-*-v2.png): the same
// six devices, eight services, three live tunnels, relay pool and the
// "10 项通过、2 项提示" doctor report — including the rules-telemetry
// warning that the overview page shows as its bottom banner.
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
import { Rule, RuleAction } from "../gen/nexus/v1/routing_pb.js";
import type {
  Api,
  DoctorReport,
  InviteResult,
  RouteExplanation,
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
): Service {
  return new Service({
    name: `${name}.${deviceName.toLowerCase()}.internal`,
    device: deviceName,
    proto,
    port,
    health,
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

function check(
  name: string,
  status: string,
  detail: string,
  hint = "",
): CheckEvent {
  return new CheckEvent({ name, status, detail, hint });
}

/** Relay-pool entry. The proto has no ListRelays RPC; the live client
 *  derives the pool from ExplainRoute/Resolve responses (see connect.ts),
 *  so the mock carries the same shape the pages render. */
export interface MockRelay {
  name: string;
  rttMs: number | null;
  online: boolean;
  lastProbeAgoSec: number | null;
}

const DEFAULT_DEVICES: Device[] = [
  device("xc-pc-linux", true, { terminal: "1", service: "1", exit: "1" }, 0),
  device("NU-SH-1217", true, { terminal: "1", service: "1" }, 0),
  device("手机", true, { terminal: "1" }, 0),
  device("MacBook Pro", true, { terminal: "1", service: "1" }, 0),
  device("nas-home", false, { service: "1" }, 2 * 3600),
  device("sg-relay-01", true, { relay: "1", service: "1" }, 0),
];

const DEFAULT_SERVICES: Service[] = [
  service("code-server", "xc-pc-linux", "http", 8443, Health.OK),
  service("PostgreSQL", "xc-pc-linux", "tcp", 5432, Health.OK),
  service("ollama", "xc-pc-linux", "tcp", 11434, Health.UNKNOWN),
  service("Immich 相册", "NU-SH-1217", "http", 2283, Health.OK),
  service("jellyfin", "NU-SH-1217", "http", 8096, Health.OK),
  service("Grafana", "sg-relay-01", "http", 3000, Health.DEGRADED),
  service("files", "手机", "tcp", 8080, Health.OK),
  service("notes", "MacBook Pro", "http", 3000, Health.OK),
];

const DEFAULT_RELAYS: MockRelay[] = [
  { name: "sg-relay-01", rttMs: 142, online: true, lastProbeAgoSec: 12 },
  { name: "racknerd-1e8245e", rttMs: null, online: true, lastProbeAgoSec: 8 },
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
  readonly relays: MockRelay[];
  private checks: CheckEvent[];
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
    this.relays = this.empty ? [] : DEFAULT_RELAYS.map((r) => ({ ...r }));
    this.checks = this.empty ? [] : DEFAULT_CHECKS.map((c) => c);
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
}
