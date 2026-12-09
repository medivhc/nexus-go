import { useMemo, useState } from "react";
import { useApi } from "../api/context.js";
import {
  Chip,
  EmptyState,
  ErrorBox,
  GlassCard,
  GhostButton,
  PrimaryButton,
  Spinner,
  StatusDot,
  inputClass,
  useLoad,
} from "../components/ui.js";
import {
  capsOf,
  deviceStatus,
  fmtRtt,
  useDeviceLatencies,
} from "../components/helpers.js";
import { DoctorModal } from "../components/DoctorModal.js";
import { ConfirmModal, InviteCodeModal, JoinDeviceModal } from "../components/Modals.js";

export function Devices() {
  const { api } = useApi();
  const [query, setQuery] = useState("");
  const [joinOpen, setJoinOpen] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [doctorOpen, setDoctorOpen] = useState(false);
  const [remoteDoctor, setRemoteDoctor] = useState<{ name: string; peerId: Uint8Array<ArrayBuffer> } | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<{ name: string; peerId: Uint8Array<ArrayBuffer> } | null>(null);

  const devicesLoad = useLoad(() => api.listDevices(), [api]);
  const reportLoad = useLoad(() => api.getReport(), [api]);

  const devices = devicesLoad.data?.devices ?? [];
  const latencies = useDeviceLatencies(devices.map((d) => d.name));
  // R148: devices sharing one machine id are nodes on the same
  // physical/virtual machine. Group only on a non-empty id — an
  // empty id means "unknown" (admitted by an older binary), never an
  // identity.
  const sameMachine = useMemo(() => {
    const groups = new Map<string, string[]>();
    for (const d of devices) {
      if (!d.machineId) continue;
      const names = groups.get(d.machineId) ?? [];
      names.push(d.name);
      groups.set(d.machineId, names);
    }
    return groups;
  }, [devices]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter(
      (d) =>
        d.name.toLowerCase().includes(q) ||
        (d.machineId ?? "").toLowerCase().includes(q) ||
        capsOf(d).some((c) => c.toLowerCase().includes(q)),
    );
  }, [devices, query]);

  const report = reportLoad.data;
  const passed = report?.checks.filter((c) => c.status === "pass").length ?? 0;

  return (
    <div className="space-y-4">
      <div className="flex gap-3">
        <input
          className={`${inputClass} flex-1`}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="搜索设备名称或能力…"
        />
        <PrimaryButton onClick={() => setJoinOpen(true)}>＋ 加入新设备</PrimaryButton>
        <GhostButton onClick={() => setInviteOpen(true)}>生成邀请码</GhostButton>
      </div>

      <GlassCard>
        {devicesLoad.loading ? (
          <div className="py-12 text-center"><Spinner /></div>
        ) : devicesLoad.error ? (
          <div className="p-4"><ErrorBox message={devicesLoad.error} onRetry={devicesLoad.retry} /></div>
        ) : filtered.length === 0 ? (
          <EmptyState text={devices.length === 0 ? "名册为空：还没有设备加入网络" : "没有匹配的设备"} />
        ) : (
          <ul className="divide-y divide-white/5">
            {filtered.map((d) => {
              const st = deviceStatus(d.online, latencies.get(d.name));
              return (
                <li key={d.name} className={`flex items-center gap-4 px-5 py-4 ${d.online ? "" : "opacity-60"}`}>
                  <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-white/5 text-lg text-sky-300">
                    {d.name === "手机" ? "▯" : d.caps.relay ? "⌁" : "▣"}
                  </span>
                  <span className="w-44 shrink-0">
                    <span className="block text-[15px] text-slate-100">{d.name}</span>
                    <span className="block font-mono text-xs text-slate-500">v{d.version || "0.1.0"}</span>
                    {d.machineId ? (
                      <span className="block font-mono text-xs text-slate-500">
                        机器 {d.machineId.slice(0, 8)}
                        {(sameMachine.get(d.machineId) ?? []).length > 1
                          ? ` · 与 ${(sameMachine.get(d.machineId) ?? []).filter((n) => n !== d.name).join("、")} 同机`
                          : ""}
                      </span>
                    ) : null}
                  </span>
                  <span className="w-24 shrink-0">
                    <StatusDot tone={st.tone} label={st.label} />
                  </span>
                  <span className="w-28 shrink-0 font-mono text-sm text-slate-200">
                    {d.online ? (
                      <span className={st.tone === "amber" ? "text-amber-300" : ""}>{fmtRtt(latencies.get(d.name))}</span>
                    ) : (
                      <span className="text-slate-400">
                        上次在线 {d.lastSeenUnix > 0n ? `${Math.max(1, Math.round((Date.now() / 1000 - Number(d.lastSeenUnix)) / 3600))} 小时前` : "未知"}
                      </span>
                    )}
                  </span>
                  <span className="flex flex-1 gap-1.5">
                    {capsOf(d).map((c) => (
                      <Chip key={c}>{c}</Chip>
                    ))}
                  </span>
                  <span className="flex shrink-0 gap-2">
                    {d.online ? (
                      <>
                        {/* 远程诊断（P4，I4）：本地 daemon 拨号对端并回流其自检结果。 */}
                        <GhostButton
                          onClick={() => setRemoteDoctor({ name: d.name, peerId: d.peerId })}
                          title={`对 ${d.name} 运行远程诊断`}
                        >
                          远程诊断
                        </GhostButton>
                        <GhostButton disabled title="升级通道未提供（不在 MVP）">
                          升级
                        </GhostButton>
                        <GhostButton danger onClick={() => setRevokeTarget({ name: d.name, peerId: d.peerId })}>
                          吊销
                        </GhostButton>
                      </>
                    ) : (
                      <GhostButton danger onClick={() => setRevokeTarget({ name: d.name, peerId: d.peerId })}>
                        移除
                      </GhostButton>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </GlassCard>

      {/* 本机自检：读 DoctorService.GetReport 的最新报告，不编造数值。 */}
      <GlassCard>
        <div className="flex items-center gap-4 px-5 py-4">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-400/10 text-lg text-emerald-300">
            🛡
          </span>
          <span className="flex-1">
            <span className="block text-[15px] font-semibold text-slate-100">本机自检</span>
            <span className="block text-sm text-slate-400">
              {reportLoad.loading
                ? "读取诊断报告中…"
                : reportLoad.error
                  ? `报告读取失败：${reportLoad.error}`
                  : report
                    ? report.summary || "暂无诊断报告"
                    : "暂无诊断报告"}
            </span>
          </span>
          {report && (
            <Chip tone={report.checks.some((c) => c.status === "fail") ? "red" : "green"}>
              ● {passed}/{report.checks.length} 项通过
            </Chip>
          )}
          <GhostButton onClick={() => setDoctorOpen(true)}>重新检查</GhostButton>
        </div>
      </GlassCard>

      {joinOpen && <JoinDeviceModal onClose={() => setJoinOpen(false)} onDone={() => devicesLoad.retry()} />}
      {inviteOpen && <InviteCodeModal onClose={() => setInviteOpen(false)} />}
      {doctorOpen && <DoctorModal onClose={() => setDoctorOpen(false)} />}
      {remoteDoctor && (
        <DoctorModal
          peer={remoteDoctor.name}
          peerName={remoteDoctor.name}
          onClose={() => setRemoteDoctor(null)}
        />
      )}
      {revokeTarget && (
        <ConfirmModal
          title={`吊销 ${revokeTarget.name}`}
          body="吊销后该设备从名册移除，无法再入网（需管理端重新签发加入码）。此操作与 CLI `nexus revoke` 同一接口、同一结果。"
          confirmLabel="确认吊销"
          onClose={() => setRevokeTarget(null)}
          onConfirm={async () => {
            await api.revoke(revokeTarget.peerId);
            devicesLoad.retry();
          }}
        />
      )}
    </div>
  );
}
