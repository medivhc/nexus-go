import { useState } from "react";
import type { Path } from "../gen/nexus/v1/common_pb.js";
import type { RelayStatus } from "../gen/nexus/v1/routing_pb.js";
import { useApi } from "../api/context.js";
import {
  CardTitle,
  Chip,
  EmptyState,
  ErrorBox,
  GlassCard,
  PrimaryButton,
  Spinner,
  StatusDot,
  inputClass,
  useLoad,
} from "../components/ui.js";
import {
  fmtLoss,
  fmtRtt,
  scoreLabel,
  viaLabel,
  viaTone,
} from "../components/helpers.js";
import { DoctorModal } from "../components/DoctorModal.js";

interface PathRow {
  from: string;
  to: string;
  path: Path;
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function Paths() {
  const { api } = useApi();
  const [dst, setDst] = useState("code-server");
  const [explain, setExplain] = useState<
    { destination: string; reason: string; via: string; rttMs: bigint } | undefined
  >(undefined);
  const [explainError, setExplainError] = useState<string | undefined>(undefined);
  const [explainBusy, setExplainBusy] = useState(false);
  const [doctorOpen, setDoctorOpen] = useState(false);

  const devicesLoad = useLoad(() => api.listDevices(), [api]);
  const reportLoad = useLoad(() => api.getReport(), [api]);

  const devices = devicesLoad.data?.devices ?? [];

  // Path rows: RoutingService.ListPaths (I4 P1). The response is
  // local-view only (localViewOnly): only paths this node initiates are
  // returned, cross-pairs never are, and a missing row means "not
  // measured from here" — never "down". Path carries no destination
  // field; the destination is the id suffix "<via>:<hex peer[:4]>"
  // (internal/relay/paths.go), resolved to a roster name here.
  const pathsLoad = useLoad(() => api.listPaths(), [api]);
  const paths = pathsLoad.data?.paths ?? [];
  const localViewOnly = pathsLoad.data?.localViewOnly ?? true;
  const byPeerPrefix = new Map(
    devices.map((d) => [hex(d.peerId.slice(0, 4)), d.name]),
  );
  const rows: PathRow[] = paths.map((p) => {
    const i = p.id.indexOf(":");
    const key = i >= 0 ? p.id.slice(i + 1) : p.id;
    return {
      from: "本机",
      to: byPeerPrefix.get(key) ?? "未知设备",
      path: p,
    };
  });

  // Relay pool: RoutingService.ListRelays (I4 P2) — the pool with last
  // probe results. online is the roster's last known state, not a probe
  // verdict; lastRttMs / lastProbeUnix of 0 mean "never probed" and
  // render as "未探测" / "—", never "0 ms".
  const relaysLoad = useLoad(() => api.listRelays(), [api]);
  const relayStatuses: RelayStatus[] = relaysLoad.data ?? [];
  const byPeerId = new Map(devices.map((d) => [hex(d.peerId), d.name]));
  const relayName = (r: RelayStatus): string =>
    byPeerId.get(hex(r.peerId)) ?? "未知中继";

  const runExplain = async () => {
    const q = dst.trim();
    if (!q) return;
    setExplainBusy(true);
    setExplainError(undefined);
    try {
      setExplain(await api.explainRoute(q));
    } catch (e) {
      setExplain(undefined);
      setExplainError(e instanceof Error ? e.message : String(e));
    } finally {
      setExplainBusy(false);
    }
  };

  const report = reportLoad.data;
  const passed = report?.checks.filter((c) => c.status === "pass").length ?? 0;
  const warned = report?.checks.filter((c) => c.status === "warn").length ?? 0;

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-400">
        网络参数（统一入口端口、监听地址、TUN、中继池与服务组总览）在
        <a href="#/network" className="ml-1 text-sky-300 hover:underline">网络参数页 →</a>
      </p>
      {/* 路由解释 */}
      <GlassCard>
        <CardTitle right={<span className="text-xs text-slate-400">输入目标服务名或节点名以模拟路径决策</span>}>
          路由解释
        </CardTitle>
        <div className="flex gap-3 px-5 pb-2">
          <input
            className={`${inputClass} flex-1`}
            value={dst}
            onChange={(e) => setDst(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void runExplain();
            }}
            placeholder="code-server"
          />
          <PrimaryButton onClick={() => void runExplain()} disabled={explainBusy}>
            {explainBusy ? "查询中…" : "查询"}
          </PrimaryButton>
        </div>
        <div className="px-5 pb-5 pt-3">
          {explainError ? (
            <ErrorBox message={explainError} onRetry={() => void runExplain()} />
          ) : explain ? (
            <div className="flex items-center justify-between gap-3 rounded-xl bg-black/40 px-4 py-3">
              <p className="text-sm text-slate-200">
                <StatusDot tone={viaTone(explain.via)} label="" /> 去向：
                <span className="font-mono text-sky-300">
                  {explain.via === "direct" ? "经直连路径到" : explain.via === "relay" ? "经中继到" : explain.via === "transit" ? "经中转到" : "已阻断："}
                  {explain.destination}
                </span>
                ；原因：{explain.reason}；延迟{" "}
                <span className="font-mono text-emerald-300">{fmtRtt(explain.rttMs)}</span>
                {explain.rttMs === 0n && (
                  <span className="text-xs text-slate-400">（未测得：本地目标不拨测，拨测失败亦不编造数值）</span>
                )}
              </p>
              <Chip tone={viaTone(explain.via)}>{viaLabel(explain.via)}</Chip>
            </div>
          ) : (
            <p className="text-sm text-slate-500">输入目标后查询，查看去向、原因与延迟。</p>
          )}
        </div>
      </GlassCard>

      {/* 路径列表 — 仅本机视角：ListPaths 只返回本机发起的路径，
          跨对（别台设备之间）不在响应里，未列出不代表断开。 */}
      <GlassCard>
        <CardTitle right={<span className="text-sm text-slate-400">共 {rows.length} 条活跃隧道{localViewOnly ? " · 仅本机视角" : ""}</span>}>
          路径列表
        </CardTitle>
        {pathsLoad.loading ? (
          <div className="py-10 text-center"><Spinner /></div>
        ) : pathsLoad.error ? (
          <div className="p-4"><ErrorBox message={pathsLoad.error} onRetry={pathsLoad.retry} /></div>
        ) : rows.length === 0 ? (
          <EmptyState text="暂无本机发起的路径（仅本机视角，未列出的设备对不代表断开）" />
        ) : (
          <table className="w-full px-5 text-left text-sm">
            <thead>
              <tr className="text-slate-400">
                <th className="px-5 py-2 font-normal">起点 → 终点</th>
                <th className="px-5 py-2 font-normal">方式</th>
                <th className="px-5 py-2 text-right font-normal">延迟</th>
                <th className="px-5 py-2 text-right font-normal">丢包</th>
                <th className="px-5 py-2 text-right font-normal">评分 / 状态</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {rows.map((r, i) => {
                const score = scoreLabel(r.path.score);
                return (
                  <tr key={`${r.path.id}-${i}`}>
                    <td className="px-5 py-3.5 font-mono text-slate-200">
                      {r.from} → {r.to}
                    </td>
                    <td className="px-5 py-3.5">
                      <Chip tone={viaTone(r.path.via)}>{viaLabel(r.path.via)}</Chip>
                    </td>
                    <td className={`px-5 py-3.5 text-right font-mono ${r.path.rttMs > 100n ? "text-amber-300" : "text-slate-200"}`}>
                      {fmtRtt(r.path.rttMs)}
                    </td>
                    <td className="px-5 py-3.5 text-right font-mono text-slate-200">{fmtLoss(r.path.loss)}</td>
                    <td className="px-5 py-3.5 text-right">
                      <Chip tone={score.tone}>{score.text}</Chip>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </GlassCard>

      <div className="flex gap-4">
        {/* 中继池 — 仅本机视角：ListRelays 的中继成员 + 最近探测。 */}
        <GlassCard className="flex-1">
          <CardTitle right={<Chip>故障时自动切换</Chip>}>中继池 <span className="text-xs font-normal text-slate-400">· 仅本机视角</span></CardTitle>
          <div className="space-y-3 px-5 pb-5">
            {relaysLoad.loading ? (
              <div className="py-6 text-center"><Spinner /></div>
            ) : relaysLoad.error ? (
              <ErrorBox message={relaysLoad.error} onRetry={relaysLoad.retry} />
            ) : relayStatuses.length === 0 ? (
              <EmptyState text="暂无中继" />
            ) : (
              relayStatuses.map((r) => {
                const ago =
                  r.lastProbeUnix === 0n
                    ? null
                    : Math.max(0, Math.floor(Date.now() / 1000) - Number(r.lastProbeUnix));
                const rtt = r.lastRttMs === 0n ? null : r.lastRttMs;
                return (
                  <div key={hex(r.peerId)} className="flex items-center gap-3 rounded-xl bg-black/40 px-4 py-3">
                    <StatusDot tone={r.online ? "green" : "gray"} label="" />
                    <span className="flex-1">
                      <span className="block font-mono text-sm text-slate-100">{relayName(r)}</span>
                      <span className="block text-xs text-slate-500">
                        最近探测：{ago === null ? "未探测" : `${ago} 秒前`}
                      </span>
                    </span>
                    <span className="font-mono text-sm text-slate-200">
                      {fmtRtt(rtt)}
                    </span>
                    <Chip tone={r.online ? "green" : "gray"}>{r.online ? "在线" : "离线"}</Chip>
                  </div>
                );
              })
            )}
          </div>
        </GlassCard>

        {/* 连通性诊断 */}
        <GlassCard className="flex-1">
          <CardTitle
            right={
              <PrimaryButton onClick={() => setDoctorOpen(true)}>▸ 一键体检</PrimaryButton>
            }
          >
            连通性诊断
          </CardTitle>
          <div className="px-5 pb-5">
            {reportLoad.loading ? (
              <div className="py-6 text-center"><Spinner /></div>
            ) : reportLoad.error ? (
              <ErrorBox message={reportLoad.error} onRetry={reportLoad.retry} />
            ) : report ? (
              <div className="rounded-xl bg-black/40 px-4 py-4">
                <p className="text-xs text-slate-400">最近一次诊断结果</p>
                <p className="mt-1 text-lg text-slate-100">{report.summary || "暂无诊断报告"}</p>
                <div className="mt-3 flex gap-2">
                  <Chip tone="green">● {passed} 项通过</Chip>
                  {warned > 0 && <Chip tone="amber">● {warned} 项提示</Chip>}
                </div>
              </div>
            ) : (
              <EmptyState text="暂无诊断报告" />
            )}
          </div>
        </GlassCard>
      </div>

      {doctorOpen && <DoctorModal onClose={() => { setDoctorOpen(false); reportLoad.retry(); }} />}
    </div>
  );
}
