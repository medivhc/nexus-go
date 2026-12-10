import { useEffect, useMemo, useState } from "react";
import type { Device, Path, Service } from "../gen/nexus/v1/common_pb.js";
import type { QuestionInfo } from "../gen/nexus/v1/agent_pb.js";
import { useApi } from "../api/context.js";
import {
  CardTitle,
  Chip,
  EmptyState,
  ErrorBox,
  GlassCard,
  GhostButton,
  PrimaryButton,
  Spinner,
  StatusDot,
  errMsg,
  inputClass,
  useLoad,
} from "../components/ui.js";
import {
  deviceStatus,
  fmtRtt,
  healthLabel,
  healthTone,
  normalizeScore,
  useDeviceLatencies,
} from "../components/helpers.js";
import { DoctorModal } from "../components/DoctorModal.js";
import { JoinDeviceModal, PublishServiceModal } from "../components/Modals.js";

// Topology geometry. The layout is derived from the roster itself:
// the local device anchors the left, every other device takes the
// next row of the right-hand column in roster order. The cell
// (410 px across, 70 px down) is wider and taller than the node box
// (124x36), so no two nodes can overlap whatever names the roster
// holds. A fixed name table cannot promise that: the old one put
// rk-e4 (a name it did not know) on the same spot as NU-SH-1217.
const NODE_W = 124;
const NODE_H = 36;
const LOCAL_X = 150;
const PEER_X = 560;
const ROW_GAP = 70;
const MIN_HEIGHT = 340;
const V_PAD = 30;

type Point = { x: number; y: number };

function layoutTopology(
  devices: Device[],
  localName: string | undefined,
): { pos: Map<string, Point>; height: number } {
  const peers = devices.filter((d) => d.name !== localName);
  const rows = Math.max(peers.length, 1);
  const gridHeight = (rows - 1) * ROW_GAP + NODE_H;
  // A larger roster grows the viewBox instead of crushing the column.
  const height = Math.max(MIN_HEIGHT, gridHeight + 2 * V_PAD);
  const top = (height - gridHeight) / 2;
  // The peer column is fixed even before the local device is known:
  // reserving the left anchor keeps every other node from jumping when
  // the engine's answers arrive.
  const pos = new Map<string, Point>();
  peers.forEach((d, i) => {
    pos.set(d.name, { x: PEER_X, y: top + i * ROW_GAP + NODE_H / 2 });
  });
  if (localName) {
    // The local device sits on the vertical centre of the peer column.
    pos.set(localName, { x: LOCAL_X, y: top + gridHeight / 2 });
  }
  return { pos, height };
}

function Topology({
  devices,
  localName,
  latencies,
  vias,
}: {
  devices: Device[];
  localName: string | undefined;
  latencies: Map<string, bigint | null>;
  vias: Map<string, string>;
}) {
  const { pos, height } = layoutTopology(devices, localName);
  const local = localName ? pos.get(localName) : undefined;
  const others = devices.filter((d) => d.name !== localName);
  return (
    <svg viewBox={`0 0 800 ${height}`} className="w-full">
      {/* edges: the real local node -> each connected device */}
      {local &&
        others.map((d) => {
          const target = pos.get(d.name);
          if (!target) return null;
          const x1 = local.x;
          const y1 = local.y;
          const x2 = target.x;
          const y2 = target.y;
          const via = vias.get(d.name) ?? "direct";
          const rtt = latencies.get(d.name);
          const relay = via === "relay" || via === "transit";
          const mx = (x1 + x2) / 2;
          const my = (y1 + y2) / 2;
          return (
            <g key={d.name}>
              <line
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke={relay ? "#f59e0b" : "#38bdf8"}
                strokeOpacity={d.online ? 0.7 : 0.25}
                strokeWidth={relay ? 2 : 1.5}
                strokeDasharray={relay ? "6 5" : d.online ? undefined : "3 4"}
              />
              {d.online && (
                <g>
                  <rect x={mx - 34} y={my - 11} width={68} height={22} rx={11} fill="#0b1220" stroke="#ffffff22" />
                  <text x={mx} y={my + 4} textAnchor="middle" fontSize={11} fill={relay ? "#fbbf24" : "#e2e8f0"}>
                    {fmtRtt(rtt)}
                    {relay ? " · 波动" : ""}
                  </text>
                </g>
              )}
            </g>
          );
        })}
      {devices.map((d) => {
        const p = pos.get(d.name);
        if (!p) return null;
        const { x, y } = p;
        const st = deviceStatus(d.online, latencies.get(d.name));
        const isLocal = d.name === localName;
        return (
          <g key={d.name} data-node={d.name} data-x={x} data-y={y}>
            <rect x={x - NODE_W / 2} y={y - NODE_H / 2} width={NODE_W} height={NODE_H} rx={18} fill="#0d1526" stroke={isLocal ? "#38bdf8aa" : "#ffffff1f"} />
            <circle cx={x - 46} cy={y} r={5} fill={st.tone === "green" ? "#34d399" : st.tone === "amber" ? "#f59e0b" : "#64748b"} />
            <text x={x - 34} y={y + 4} fontSize={13} fill="#e2e8f0">
              {d.name}
            </text>
            {isLocal && (
              <text x={x} y={y + NODE_H / 2 + 12} textAnchor="middle" fontSize={10} fill="#7dd3fc">
                本机
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

// QuestionsCard: pending ask_human questions (R139, I5 C1, m8
// push). The list loads once, then the WatchQuestions stream
// pushes each new question, notice, and answer live — the console
// never polls. A remote notice (from another device) is answered
// on its origin device; the answer still lands where the waiter
// is listening. A question is data only, never an authorization.
function QuestionsCard() {
  const { api } = useApi();
  const [questions, setQuestions] = useState<QuestionInfo[]>([]);
  const [streamError, setStreamError] = useState("");
  const [textAnswer, setTextAnswer] = useState<Record<string, string>>({});
  const [answering, setAnswering] = useState<string | null>(null);
  const [answerError, setAnswerError] = useState("");

  useEffect(() => {
    let alive = true;
    api
      .listQuestions()
      .then((qs) => {
        if (alive) setQuestions(qs.filter((q) => q.status === "pending"));
      })
      .catch((e: unknown) => {
        if (alive) setStreamError(errMsg(e));
      });
    api
      .watchQuestions((event, q) => {
        if (!alive) return;
        setQuestions((prev) => {
          if (event === "answered") return prev.filter((x) => x.id !== q.id);
          if (prev.some((x) => x.id === q.id)) return prev;
          return [...prev, q];
        });
      })
      .catch((e: unknown) => {
        if (alive) setStreamError(`问题推送断开：${errMsg(e)}（刷新页面重连）`);
      });
    return () => {
      alive = false;
    };
  }, [api]);

  const answer = async (q: QuestionInfo, value: string) => {
    setAnswering(q.id);
    setAnswerError("");
    try {
      await api.answerQuestion(q.id, value, q.remote ? q.originDevice : "");
      setQuestions((prev) => prev.filter((x) => x.id !== q.id));
    } catch (e) {
      setAnswerError(errMsg(e));
    } finally {
      setAnswering(null);
    }
  };

  return (
    <GlassCard>
      <CardTitle right={<Chip tone={questions.length > 0 ? "amber" : "green"}>
        {questions.length > 0 ? `${questions.length} 个待回答` : "无待回答"}
      </Chip>}>
        待回答的问题
        <span className="block text-xs font-normal text-slate-400">
          代理向主人提问（ask_human）——实时推送，收到即显示
        </span>
      </CardTitle>
      <div className="px-5 pb-4">
        {streamError && <p className="mb-2 text-sm text-amber-300">{streamError}</p>}
        {answerError && <p className="mb-2 text-sm text-red-300">回答失败：{answerError}</p>}
        {questions.length === 0 ? (
          <EmptyState text="暂无待回答的问题" />
        ) : (
          <ul className="divide-y divide-white/5">
            {questions.map((q) => (
              <li key={q.id} className="py-3">
                <p className="text-[15px] text-slate-100">{q.question}</p>
                <p className="mt-1 font-mono text-xs text-slate-500">
                  {q.id} · {q.kind}
                  {q.taskId ? ` · ${q.taskId}` : ""}
                  {q.remote ? ` · 来自 ${q.originDevice}` : ""}
                </p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {q.options.length > 0 ? (
                    q.options.map((opt) => (
                      <button
                        key={opt}
                        className="rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 text-sm text-slate-200 hover:bg-white/10 disabled:opacity-50"
                        disabled={answering === q.id}
                        onClick={() => answer(q, opt)}
                      >
                        {opt}
                      </button>
                    ))
                  ) : (
                    <>
                      <input
                        className={`${inputClass} w-64`}
                        value={textAnswer[q.id] ?? ""}
                        onChange={(e) =>
                          setTextAnswer((prev) => ({ ...prev, [q.id]: e.target.value }))
                        }
                        onKeyDown={(e) => {
                          if (e.key === "Enter") answer(q, textAnswer[q.id] ?? "");
                        }}
                        placeholder="输入答案…"
                      />
                      <PrimaryButton
                        onClick={() => answer(q, textAnswer[q.id] ?? "")}
                        disabled={answering === q.id}
                      >
                        回答
                      </PrimaryButton>
                    </>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </GlassCard>
  );
}

export function Overview() {
  const { api } = useApi();
  const [doctorOpen, setDoctorOpen] = useState(false);
  const [joinOpen, setJoinOpen] = useState(false);
  const [publishOpen, setPublishOpen] = useState(false);

  const devicesLoad = useLoad(() => api.listDevices(), [api]);
  // P3: every published service in the network, not only this
  // machine's. The metric and the list below must agree with the
  // service page, which has used ListAllServices since P3.
  const servicesLoad = useLoad(() => api.listAllServices(), [api]);
  const reportLoad = useLoad(() => api.getReport(), [api]);

  const devices = devicesLoad.data?.devices ?? [];
  const services = servicesLoad.data?.services ?? [];
  const unreachable = servicesLoad.data?.unreachableDevices ?? [];
  const names = devices.map((d) => d.name);
  const nameKey = names.join("|");
  const latencies = useDeviceLatencies(names);
  // The proto has no self marker. The engine answers the local device's
  // ExplainRoute with RTT 0 ("local device: served without leaving this
  // machine") because a local target is never probed; a remote probe
  // that failed also reports 0, so only an unambiguous single candidate
  // counts — otherwise no node is labelled 本机 and no edge is drawn
  // rather than inventing an origin.
  const localName = useMemo(() => {
    const zeros = names.filter((n) => latencies.get(n) === 0n);
    return zeros.length === 1 ? zeros[0] : undefined;
  }, [nameKey, latencies]);
  const [vias, setVias] = useState<Map<string, string>>(new Map());
  const [paths, setPaths] = useState<Path[]>([]);
  const [pathsError, setPathsError] = useState<string | undefined>(undefined);

  // Explain per device (via) + Resolve per service (path scores) — both
  // in parallel; either failing only degrades the metrics, never the page.
  const [metricsTick, setMetricsTick] = useState(0);
  useLoad(
    async () => {
      const viaEntries = await Promise.all(
        names.map(async (n) => {
          try {
            // `.internal`: the engine only resolves roster devices
            // by that name; a bare name is treated as public and
            // never probed (same fix as useDeviceLatencies).
            const ex = await api.explainRoute(`${n}.internal`);
            return [n, ex.via] as const;
          } catch {
            return [n, ""] as const;
          }
        }),
      );
      setVias(new Map(viaEntries));
      const all: Path[] = [];
      let firstError: string | undefined;
      await Promise.all(
        services.map(async (s) => {
          try {
            const r = await api.resolve(s.name);
            all.push(...r.paths);
          } catch (e) {
            firstError = e instanceof Error ? e.message : String(e);
          }
        }),
      );
      setPaths(all);
      setPathsError(firstError);
      return true;
    },
    [api, nameKey, services.map((s) => s.name).join("|"), metricsTick],
  );

  const online = devices.filter((d) => d.online).length;
  // The local device needs no name check here: its RTT is 0
  // (a local target is never probed), already excluded by rtt > 0n.
  const directRtts = [...latencies.entries()]
    .filter(([name, rtt]) => vias.get(name) === "direct" && rtt !== null && rtt > 0n)
    .map(([, rtt]) => Number(rtt));
  const avgLatency =
    directRtts.length > 0
      ? Math.round(directRtts.reduce((a, b) => a + b, 0) / directRtts.length)
      : null;
  const pathHealth =
    paths.length > 0
      ? Math.round((paths.reduce((a, p) => a + normalizeScore(p.score), 0) / paths.length) * 1000) / 10
      : null;
  const firstWarning = reportLoad.data?.checks.find(
    (c) => c.status === "warn" || c.status === "fail",
  );

  const metric = (label: string, value: string, sub: string, icon: string, note?: string) => (
    <GlassCard className="flex-1 px-5 py-4">
      <div className="flex items-center justify-between">
        <span className="text-sm text-slate-400">{label}</span>
        <span className="text-lg text-sky-300">{icon}</span>
      </div>
      <div className="mt-2 text-[32px] font-bold leading-none text-slate-50">
        {value} <span className="text-base font-normal text-slate-400">{sub}</span>
      </div>
      {note && <p className="mt-1 text-[11px] text-amber-300/90">{note}</p>}
    </GlassCard>
  );

  return (
    <div className="space-y-4">
      {/* metric cards — each loads independently */}
      <div className="flex gap-4">
        {devicesLoad.loading ? (
          <GlassCard className="flex-1 px-5 py-8 text-center"><Spinner /></GlassCard>
        ) : devicesLoad.error ? (
          <GlassCard className="flex-1 px-5 py-4"><ErrorBox message={devicesLoad.error} onRetry={devicesLoad.retry} /></GlassCard>
        ) : (
          metric("在线设备数", `${online} / ${devices.length}`, "台", "▣")
        )}
        {servicesLoad.loading ? (
          <GlassCard className="flex-1 px-5 py-8 text-center"><Spinner /></GlassCard>
        ) : servicesLoad.error ? (
          <GlassCard className="flex-1 px-5 py-4"><ErrorBox message={servicesLoad.error} onRetry={servicesLoad.retry} /></GlassCard>
        ) : (
          metric(
            "已发布服务数",
            `${services.length}`,
            "个",
            "▤",
            unreachable.length > 0
              ? `${unreachable.length} 台设备未响应，数字可能不全（${unreachable.join("、")}）`
              : undefined,
          )
        )}
        <GlassCard className="flex-1 px-5 py-4">
          <div className="flex items-center justify-between">
            <span className="text-sm text-slate-400">路径健康</span>
            <span className="text-lg text-emerald-300">↝</span>
          </div>
          <div className="mt-2 text-[32px] font-bold leading-none text-emerald-300">
            {pathHealth === null ? "—" : `${pathHealth}%`}
          </div>
          <p className="mt-1 text-[11px] text-slate-500">已解析路径评分均值{pathsError ? "（部分解析失败）" : ""}</p>
        </GlassCard>
        <GlassCard className="flex-1 px-5 py-4">
          <div className="flex items-center justify-between">
            <span className="text-sm text-slate-400">平均延迟</span>
            <span className="text-lg text-sky-300">◷</span>
          </div>
          <div className="mt-2 text-[32px] font-bold leading-none text-slate-50">
            {avgLatency === null ? "—" : `${avgLatency}`}
            <span className="text-base font-normal text-slate-400"> ms</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">直连路径实测均值（未测得的不计入）</p>
        </GlassCard>
      </div>

      <GlassCard>
        <CardTitle
          right={
            <span className="flex gap-2">
              <Chip tone="blue">● 正常直连（青蓝色）</Chip>
              <Chip tone="amber">● 延迟波动（琥珀色）</Chip>
              <Chip>┄ 经中继</Chip>
            </span>
          }
        >
          实时网络拓扑图
          <span className="block text-xs font-normal text-slate-400">
            QUIC 点对点直连与中继链路状态
          </span>
        </CardTitle>
        <div className="px-3 pb-2">
          {devicesLoad.loading ? (
            <div className="py-16 text-center"><Spinner /></div>
          ) : devicesLoad.error ? (
            <div className="px-2 pb-4"><ErrorBox message={devicesLoad.error} onRetry={devicesLoad.retry} /></div>
          ) : devices.length === 0 ? (
            <EmptyState text="名册为空：还没有设备加入网络" />
          ) : (
            <Topology devices={devices} localName={localName} latencies={latencies} vias={vias} />
          )}
        </div>
      </GlassCard>

      <div className="flex gap-3">
        <GhostButton onClick={() => setDoctorOpen(true)}>🛡 一键体检</GhostButton>
        <GhostButton onClick={() => setJoinOpen(true)}>＋ 加入新设备</GhostButton>
        <GhostButton onClick={() => setPublishOpen(true)}>⇪ 发布服务</GhostButton>
      </div>

      {/* I5-C2 quick links: web terminal / network params / browser node. */}
      <div className="flex gap-4">
        <a href="#/terminal" className="flex-1">
          <GlassCard className="px-5 py-4 transition hover:bg-white/[0.05]">
            <span className="block text-[15px] font-semibold text-slate-100">▸ 网页终端</span>
            <span className="mt-1 block text-sm text-slate-400">浏览器里连常驻会话，与 nexus ssh 同一个会话；断网自动重连。</span>
          </GlassCard>
        </a>
        <a href="#/network" className="flex-1">
          <GlassCard className="px-5 py-4 transition hover:bg-white/[0.05]">
            <span className="block text-[15px] font-semibold text-slate-100">网络参数</span>
            <span className="mt-1 block text-sm text-slate-400">统一入口、中继池、路由规则摘要、设备级地址与多端口服务组。</span>
          </GlassCard>
        </a>
        <a href="#/browser" className="flex-1">
          <GlassCard className="px-5 py-4 transition hover:bg-white/[0.05]">
            <span className="block text-[15px] font-semibold text-slate-100">浏览器节点</span>
            <span className="mt-1 block text-sm text-slate-400">当前会话与通行密钥：登录最长 12 小时，关页面即离开。</span>
          </GlassCard>
        </a>
      </div>

      <div className="flex gap-4">
        <GlassCard className="flex-1">
          <CardTitle right={<Chip tone="green">{online} 台在线</Chip>}>设备列表</CardTitle>
          <div className="px-5 pb-4">
            {devicesLoad.loading ? (
              <div className="py-6 text-center"><Spinner /></div>
            ) : devicesLoad.error ? (
              <ErrorBox message={devicesLoad.error} onRetry={devicesLoad.retry} />
            ) : devices.length === 0 ? (
              <EmptyState text="暂无设备" />
            ) : (
              <ul className="divide-y divide-white/5">
                {devices.slice(0, 5).map((d) => {
                  const st = deviceStatus(d.online, latencies.get(d.name));
                  return (
                    <li key={d.name} className="flex items-center justify-between py-3">
                      <span>
                        <span className="block text-[15px] text-slate-100">{d.name}</span>
                        <span className="block text-xs text-slate-500">v{d.version || "0.1.0"}</span>
                      </span>
                      <span className="flex items-center gap-4">
                        <StatusDot tone={st.tone} label={st.label} />
                        <span className={`w-16 text-right font-mono text-sm ${st.tone === "amber" ? "text-amber-300" : "text-slate-200"}`}>
                          {d.online ? fmtRtt(latencies.get(d.name)) : "—"}
                        </span>
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
            <a href="#/devices" className="mt-1 inline-block text-sm text-sky-300 hover:underline">
              查看全部设备 →
            </a>
          </div>
        </GlassCard>
        <GlassCard className="flex-1">
          <CardTitle right={<Chip>{services.length} 个已发布</Chip>}>服务列表</CardTitle>
          <div className="px-5 pb-4">
            {servicesLoad.loading ? (
              <div className="py-6 text-center"><Spinner /></div>
            ) : servicesLoad.error ? (
              <ErrorBox message={servicesLoad.error} onRetry={servicesLoad.retry} />
            ) : services.length === 0 ? (
              <EmptyState text="暂无已发布服务" />
            ) : (
              <ul className="divide-y divide-white/5">
                {services.slice(0, 4).map((s: Service) => (
                  <li key={s.name} className="flex items-center justify-between py-3">
                    <span>
                      <span className="block text-[15px] text-slate-100">{s.name.split(".")[0]}</span>
                      <span className="block font-mono text-xs text-slate-500">
                        {s.device} · {s.name}:{s.port}
                      </span>
                    </span>
                    <StatusDot tone={healthTone(s.health)} label={healthLabel(s.health)} />
                  </li>
                ))}
              </ul>
            )}
            {unreachable.length > 0 && (
              <p className="pt-2 text-xs text-amber-300/90">
                未响应：{unreachable.join("、")}（这些设备上的服务未计入）
              </p>
            )}
            <a href="#/services" className="mt-1 inline-block text-sm text-sky-300 hover:underline">
              查看全部服务 →
            </a>
          </div>
        </GlassCard>
      </div>

      <QuestionsCard />

      {/* Bottom banner: only the first warn/fail check, only itself. */}
      {reportLoad.data && firstWarning && (
        <div className="flex items-center justify-between gap-3 rounded-2xl border border-amber-400/30 bg-amber-400/5 px-5 py-4">
          <p className="text-sm text-amber-200">
            ⚠ {firstWarning.name}：{firstWarning.detail}
            {firstWarning.hint ? `（${firstWarning.hint}）` : ""}
          </p>
          <GhostButton onClick={() => setDoctorOpen(true)}>点击重试</GhostButton>
        </div>
      )}

      {doctorOpen && <DoctorModal onClose={() => { setDoctorOpen(false); setMetricsTick((t) => t + 1); }} />}
      {joinOpen && <JoinDeviceModal onClose={() => setJoinOpen(false)} onDone={() => devicesLoad.retry()} />}
      {publishOpen && <PublishServiceModal onClose={() => setPublishOpen(false)} onDone={() => servicesLoad.retry()} />}
    </div>
  );
}
