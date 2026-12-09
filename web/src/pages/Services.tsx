import { useMemo, useState } from "react";
import type { Service } from "../gen/nexus/v1/common_pb.js";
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
  inputClass,
  useLoad,
} from "../components/ui.js";
import { healthLabel, healthTone } from "../components/helpers.js";
import { ConfirmModal, PublishServiceModal } from "../components/Modals.js";

export function Services() {
  const { api } = useApi();
  const [query, setQuery] = useState("");
  const [publishOpen, setPublishOpen] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<Service | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const servicesLoad = useLoad(() => api.listAllServices(), [api]);
  const services = servicesLoad.data?.services ?? [];
  const unreachable = servicesLoad.data?.unreachableDevices ?? [];
  // Revoke only applies to services published on this device: the
  // daemon refuses a remote revoke, so the button is hidden for
  // services the local registry does not hold.
  const localLoad = useLoad(() => api.listServices(), [api]);
  const localNames = new Set((localLoad.data ?? []).map((s) => s.name));
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return services;
    return services.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.device.toLowerCase().includes(q) ||
        String(s.port).includes(q),
    );
  }, [services, query]);

  // Group by device, preserving first-seen device order.
  const groups = useMemo(() => {
    const out: { device: string; services: Service[] }[] = [];
    for (const s of filtered) {
      const g = out.find((x) => x.device === s.device);
      if (g) g.services.push(s);
      else out.push({ device: s.device, services: [s] });
    }
    return out;
  }, [filtered]);

  // R159 groups (local registry only — the frozen proto Service
  // has no group field, so groups come from /web/services).
  const groupedLoad = useLoad(() => api.listGroupedServices(), [api]);
  const portGroups = useMemo(() => {
    const map = new Map<string, { name: string; ports: string[] }>();
    for (const s of groupedLoad.data ?? []) {
      if (!s.group) continue;
      const g = map.get(s.group) ?? { name: s.group, ports: [] };
      g.ports.push(
        `${s.name.split(".")[0]}:${s.port}（${s.proto.toUpperCase()}）`,
      );
      map.set(s.group, g);
    }
    return [...map.values()];
  }, [groupedLoad.data]);

  // R69/R71: open the service through the daemon's proxy in a new
  // tab (per-service memory-only cookie). Without a proxy URL
  // (mock mode) fall back to copying the .internal address.
  const openService = async (s: Service) => {
    const url = api.serviceProxyUrl(s.name);
    if (url) {
      window.open(url, "_blank", "noopener");
      return;
    }
    const addr = `${s.name}:${s.port}`;
    try {
      await navigator.clipboard.writeText(addr);
      setCopied(addr);
      setTimeout(() => setCopied(null), 2000);
    } catch {
      setCopied(addr);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex gap-3">
        <input
          className={`${inputClass} flex-1`}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="搜索服务名称、设备或端口…"
        />
        <PrimaryButton onClick={() => setPublishOpen(true)}>＋ 发布服务</PrimaryButton>
      </div>
      {/* 全网服务：本机 + 远端扇出（P3）；离线设备的服务缺席，见下行提示。 */}
      {unreachable.length > 0 && (
        <p className="text-xs text-amber-300">
          未能联系：{unreachable.join("、")}（其服务未列出）。
        </p>
      )}
      {copied && (
        <p className="text-sm text-emerald-300">已复制地址：{copied}（在网内设备上直接访问即可）</p>
      )}

      {servicesLoad.loading ? (
        <GlassCard className="py-12 text-center"><Spinner /></GlassCard>
      ) : servicesLoad.error ? (
        <GlassCard className="p-4"><ErrorBox message={servicesLoad.error} onRetry={servicesLoad.retry} /></GlassCard>
      ) : groups.length === 0 ? (
        <GlassCard><EmptyState text={services.length === 0 ? "暂无已发布服务" : "没有匹配的服务"} /></GlassCard>
      ) : (
        groups.map((g) => (
          <GlassCard key={g.device}>
            <CardTitle
              right={
                <Chip tone="green">● 在线 · {g.services.length} 个服务</Chip>
              }
            >
              {g.device}
            </CardTitle>
            <ul className="divide-y divide-white/5 px-5 pb-2">
              {g.services.map((s) => (
                <li key={s.name} className="flex items-center gap-4 py-3.5">
                  <StatusDot tone={healthTone(s.health)} label="" />
                  <span className="w-56 shrink-0 text-[15px] text-slate-100">
                    {s.name.split(".")[0]}
                  </span>
                  <span className="flex-1 font-mono text-sm text-slate-300">
                    {s.name}:{s.port}
                  </span>
                  <Chip tone="blue">{s.proto.toUpperCase()}</Chip>
                  <StatusDot tone={healthTone(s.health)} label={healthLabel(s.health)} />
                  <span className="flex gap-2">
                    <GhostButton onClick={() => openService(s)} title="在新标签页经 Nexus 打开（代理直达；Mock 下复制地址）">
                      打开
                    </GhostButton>
                    {localNames.has(s.name) && (
                      <GhostButton onClick={() => setRevokeTarget(s)}>撤销发布</GhostButton>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </GlassCard>
        ))
      )}

      {/* R159: live port groups (replaces the design screen's
          static dev-stack card — the mock serves the same group). */}
      {groupedLoad.error ? (
        <GlassCard className="p-4">
          <ErrorBox message={groupedLoad.error} onRetry={groupedLoad.retry} />
        </GlassCard>
      ) : (
        portGroups.map((g) => (
          <GlassCard key={g.name}>
            <div className="flex items-center gap-4 px-5 py-4">
              <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/5 text-lg text-sky-300">
                ▤
              </span>
              <span className="flex-1 text-[15px] text-slate-100">多端口服务组 · {g.name}</span>
              <span className="rounded-xl bg-black/40 px-4 py-2 font-mono text-sm text-slate-300">
                {g.ports.join("、")}
              </span>
            </div>
          </GlassCard>
        ))
      )}
      <GlassCard>
        <div className="flex items-center gap-4 px-5 py-4">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-400/10 text-lg text-emerald-300">
            ✦
          </span>
          <span>
            <span className="block text-[15px] font-semibold text-slate-100">按名字连接</span>
            <span className="block text-sm text-slate-400">
              在任意已加入网络的设备上，均可直接使用 &lt;服务&gt;.&lt;设备&gt;.internal 访问对应服务，无需记忆 IP 地址。
            </span>
          </span>
        </div>
      </GlassCard>

      {publishOpen && <PublishServiceModal onClose={() => setPublishOpen(false)} onDone={() => servicesLoad.retry()} />}
      {revokeTarget && (
        <ConfirmModal
          title={`撤销发布 ${revokeTarget.name.split(".")[0]}`}
          body={`撤销后 ${revokeTarget.name}:${revokeTarget.port} 将不再能按名字访问。此操作与 DirectoryService.RevokeService 同一接口。`}
          confirmLabel="确认撤销"
          onClose={() => setRevokeTarget(null)}
          onConfirm={async () => {
            await api.revokeService(revokeTarget.name);
            servicesLoad.retry();
          }}
        />
      )}
    </div>
  );
}
