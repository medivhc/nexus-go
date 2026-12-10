import { useMemo, useState } from "react";
import type { Device } from "../gen/nexus/v1/common_pb.js";
import { useApi } from "../api/context.js";
import {
  Chip,
  EmptyState,
  ErrorBox,
  GlassCard,
  GhostButton,
  Modal,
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
  viaLabel,
  viaTone,
} from "../components/helpers.js";
import { DoctorModal } from "../components/DoctorModal.js";
import { ConfirmModal, InviteCodeModal, JoinDeviceModal } from "../components/Modals.js";

/** Device detail (R121): device → detail → paths → services, one
 *  unified path. Fields come from the same RPCs the CLI uses
 *  (ListDevices / ListPaths / ListAllServices); actions jump to the
 *  Terminal page (same session the CLI's `nexus ssh` attaches to)
 *  or open a service through the proxy (R69/R71). */
function DeviceDetail({
  device,
  onClose,
  onTerminal,
  onRemoteDoctor,
}: {
  device: Device;
  onClose: () => void;
  onTerminal: (name: string) => void;
  onRemoteDoctor: (name: string, peerId: Uint8Array<ArrayBuffer>) => void;
}) {
  const { api } = useApi();
  const pathsLoad = useLoad(() => api.listPaths(device.peerId), [api, device]);
  const servicesLoad = useLoad(() => api.listAllServices(), [api]);
  const services = (servicesLoad.data?.services ?? []).filter(
    (s) => s.device === device.name,
  );
  const paths = pathsLoad.data?.paths ?? [];
  return (
    <Modal title={`设备 · ${device.name}`} onClose={onClose}>
      <dl className="mb-4 space-y-2 text-sm">
        <div className="flex justify-between"><dt className="text-slate-400">设备地址（R159）</dt><dd className="font-mono text-slate-100">{device.name.toLowerCase()}.internal</dd></div>
        <div className="flex justify-between"><dt className="text-slate-400">状态</dt><dd><StatusDot tone={device.online ? "green" : "gray"} label={device.online ? "在线" : "离线"} /></dd></div>
        <div className="flex justify-between"><dt className="text-slate-400">版本</dt><dd className="font-mono text-slate-100">v{device.version || "0.1.0"}</dd></div>
        <div className="flex justify-between"><dt className="text-slate-400">候选地址</dt><dd className="font-mono text-slate-100">{(device.addrs ?? []).join("、") || "—"}</dd></div>
        <div className="flex justify-between"><dt className="text-slate-400">能力</dt><dd>{capsOf(device, servicesLoad.loading ? undefined : services.length).join("、") || "—"}</dd></div>
      </dl>
      <h3 className="mb-2 text-sm font-semibold text-slate-200">到本设备的路径</h3>
      {pathsLoad.loading ? (
        <div className="py-4 text-center"><Spinner /></div>
      ) : pathsLoad.error ? (
        <ErrorBox message={pathsLoad.error} onRetry={pathsLoad.retry} />
      ) : paths.length === 0 ? (
        <p className="mb-4 text-sm text-slate-500">暂无已测路径（仅本机视角；缺失不等于断开）。</p>
      ) : (
        <ul className="mb-4 divide-y divide-white/5">
          {paths.map((p) => (
            <li key={p.id} className="flex items-center gap-3 py-2 text-sm">
              <Chip tone={viaTone(p.via)}>{viaLabel(p.via)}</Chip>
              <span className="flex-1 font-mono text-slate-300">{p.id}</span>
              <span className="text-slate-200">{fmtRtt(p.rttMs)}</span>
            </li>
          ))}
        </ul>
      )}
      <h3 className="mb-2 text-sm font-semibold text-slate-200">该设备发布的服务</h3>
      {servicesLoad.loading ? (
        <div className="py-4 text-center"><Spinner /></div>
      ) : servicesLoad.error ? (
        <ErrorBox message={servicesLoad.error} onRetry={servicesLoad.retry} />
      ) : services.length === 0 ? (
        <p className="mb-4 text-sm text-slate-500">该设备未发布服务。</p>
      ) : (
        <ul className="mb-4 divide-y divide-white/5">
          {services.map((s) => (
            <li key={s.name} className="flex items-center gap-3 py-2 text-sm">
              <span className="w-40 text-slate-100">{s.name.split(".")[0]}</span>
              <span className="flex-1 font-mono text-slate-300">{s.name}:{s.port}</span>
              <Chip tone="blue">{s.proto.toUpperCase()}</Chip>
              <GhostButton
                onClick={() => {
                  const url = api.serviceProxyUrl(s.name);
                  if (url) window.open(url, "_blank", "noopener");
                }}
              >
                打开
              </GhostButton>
            </li>
          ))}
        </ul>
      )}
      <div className="flex justify-end gap-2">
        <GhostButton onClick={() => onRemoteDoctor(device.name, device.peerId)}>
          远程诊断
        </GhostButton>
        <PrimaryButton onClick={() => onTerminal(device.name)}>
          打开终端
        </PrimaryButton>
      </div>
    </Modal>
  );
}

export function Devices() {
  const { api } = useApi();
  const [query, setQuery] = useState("");
  const [joinOpen, setJoinOpen] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [doctorOpen, setDoctorOpen] = useState(false);
  const [remoteDoctor, setRemoteDoctor] = useState<{ name: string; peerId: Uint8Array<ArrayBuffer> } | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<{ name: string; peerId: Uint8Array<ArrayBuffer> } | null>(null);
  const [detail, setDetail] = useState<Device | null>(null);

  const devicesLoad = useLoad(() => api.listDevices(), [api]);
  const reportLoad = useLoad(() => api.getReport(), [api]);
  // Service counts for the capability chips come from the live registry
  // (P3), the same RPC the service page uses; a device's chip is "服务 N"
  // (or absent when it has none), never the old "服务未知" placeholder.
  const servicesLoad = useLoad(() => api.listAllServices(), [api]);
  const services = servicesLoad.data?.services ?? [];
  const serviceCount = (name: string): number | undefined =>
    servicesLoad.loading ? undefined : services.filter((s) => s.device === name).length;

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
        capsOf(d, serviceCount(d.name)).some((c) => c.toLowerCase().includes(q)),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [devices, query, servicesLoad.loading, services]);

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
                    {capsOf(d, serviceCount(d.name)).map((c) => (
                      <Chip key={c}>{c}</Chip>
                    ))}
                  </span>
                  <span className="flex shrink-0 gap-2">
                    <GhostButton onClick={() => setDetail(d)}>详情</GhostButton>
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

      {detail && (
        <DeviceDetail
          device={detail}
          onClose={() => setDetail(null)}
          onTerminal={(name) => {
            setDetail(null);
            window.location.hash = `#/terminal?device=${encodeURIComponent(name)}`;
          }}
          onRemoteDoctor={(name, peerId) => {
            setDetail(null);
            setRemoteDoctor({ name, peerId });
          }}
        />
      )}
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
