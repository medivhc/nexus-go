// Network page (R157): the network-parameters page the console
// was missing. It shows live values only — every card loads
// independently (single-card failure isolation) and says where its
// number comes from:
//
//   - 统一入口 / 监听 / TUN: GET /web/network (daemon-side values
//     no M3 RPC exposes: entry ports, listen/control addrs, TUN).
//   - 中继池: RoutingService.ListRelays. 路由规则: RoutingService.
//     ListRules (summary + link to the Rules page, which owns
//     editing). 内部 DNS: the .internal naming rule, with this
//     network's device addresses as live examples (R159).
//   - 服务组: DirectoryService.ListServices (R159 groups travel
//     in the proto Service message since I5-C2b).
import { useMemo } from "react";
import { useApi } from "../api/context.js";
import {
  CardTitle,
  Chip,
  EmptyState,
  ErrorBox,
  GlassCard,
  GhostButton,
  Spinner,
  StatusDot,
  useLoad,
} from "../components/ui.js";
import { controllerHint } from "../components/helpers.js";

function hexOf(b: Uint8Array<ArrayBuffer>): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function fmtTime(unix: bigint): string {
  if (unix <= 0n) return "—";
  return new Date(Number(unix) * 1000).toLocaleString();
}

export function Network() {
  const { api } = useApi();
  const netLoad = useLoad(() => api.networkInfo(), [api]);
  const relaysLoad = useLoad(() => api.listRelays(), [api]);
  const rulesLoad = useLoad(() => api.listRules(), [api]);
  const devicesLoad = useLoad(() => api.listDevices(), [api]);
  // R159 port groups (I5-C2b): the proto Service carries the group,
  // so the group summary derives from the local RPC list, not
  // /web/services.
  const groupsLoad = useLoad(() => api.listServices(), [api]);

  const net = netLoad.data;
  const groups = useMemo(() => {
    const map = new Map<string, { name: string; ports: string[] }>();
    for (const s of groupsLoad.data ?? []) {
      if (!s.group) continue;
      const g = map.get(s.group) ?? { name: s.group, ports: [] };
      g.ports.push(`${s.name.split(".")[0]}:${s.port}（${s.proto.toUpperCase()}）`);
      map.set(s.group, g);
    }
    return [...map.values()];
  }, [groupsLoad.data]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <GlassCard>
          <CardTitle>统一入口</CardTitle>
          {netLoad.loading ? (
            <div className="py-8 text-center"><Spinner /></div>
          ) : netLoad.error ? (
            <div className="p-4"><ErrorBox message={netLoad.error} onRetry={netLoad.retry} /></div>
          ) : net ? (
            <dl className="space-y-2 px-5 pb-5 text-sm">
              <div className="flex justify-between"><dt className="text-slate-400">SOCKS5 / HTTP 代理</dt><dd className="font-mono text-slate-100">127.0.0.1:{net.socks5Port} / :{net.httpPort}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">内部交接端口</dt><dd className="font-mono text-slate-100">{net.internalPort}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">入口状态</dt><dd>{net.entryOk ? <StatusDot tone="green" label="运行中" /> : <StatusDot tone="red" label={net.entryError || "未运行"} />}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">管理 API（external-controller）</dt><dd>{!net.controllerAddr ? <span className="text-slate-400">未配置</span> : net.controllerOk === null ? <span className="text-slate-400">未报告</span> : net.controllerOk ? <StatusDot tone="green" label={`运行中 ${net.controllerAddr}`} /> : <StatusDot tone="red" label={`未运行 ${net.controllerAddr}`} />}</dd></div>
              {net.controllerOk === false && net.controllerAddr ? (
                <div className="rounded-lg border border-amber-400/25 bg-amber-400/5 px-3 py-2 text-xs text-amber-200/90">
                  {net.controllerError ? (
                    <p className="break-all font-mono">{net.controllerError}</p>
                  ) : null}
                  <p className="mt-1">{controllerHint(net.controllerAddr, net.controllerError)}</p>
                </div>
              ) : null}
              <div className="flex justify-between"><dt className="text-slate-400">上游 SOCKS5</dt><dd className="font-mono text-slate-100">{net.upstreamSocks5 || "未配置"}</dd></div>
              <p className="pt-1 text-xs text-slate-500">来源：daemon 本机参数（/web/network）。规则变更后入口自动热加载。</p>
            </dl>
          ) : null}
        </GlassCard>

        <GlassCard>
          <CardTitle>监听与控制面</CardTitle>
          {netLoad.loading ? (
            <div className="py-8 text-center"><Spinner /></div>
          ) : netLoad.error ? (
            <div className="p-4"><ErrorBox message={netLoad.error} onRetry={netLoad.retry} /></div>
          ) : net ? (
            <dl className="space-y-2 px-5 pb-5 text-sm">
              <div className="flex justify-between"><dt className="text-slate-400">版本</dt><dd className="font-mono text-slate-100">{net.version || "—"}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">QUIC 监听</dt><dd className="font-mono text-slate-100">{net.listenAddr || "—"}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">控制面回环</dt><dd className="font-mono text-slate-100">{net.controlAddr || "—"}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">启动于</dt><dd className="text-slate-100">{fmtTime(net.startedAtUnix)}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">TUN</dt><dd>{net.tunOk === null ? <span className="text-slate-400">未报告</span> : net.tunOk ? <StatusDot tone="green" label={`${net.tunName || "tun"} ${net.tunAddr || ""}`} /> : <StatusDot tone="gray" label={net.tunError || "未启用"} />}</dd></div>
            </dl>
          ) : null}
        </GlassCard>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <GlassCard>
          <CardTitle
            right={<a href="#/paths" className="text-xs text-sky-300 hover:underline">查看路径页 →</a>}
          >
            中继池
          </CardTitle>
          {relaysLoad.loading ? (
            <div className="py-8 text-center"><Spinner /></div>
          ) : relaysLoad.error ? (
            <div className="p-4"><ErrorBox message={relaysLoad.error} onRetry={relaysLoad.retry} /></div>
          ) : (relaysLoad.data ?? []).length === 0 ? (
            <div className="px-5 pb-5"><EmptyState text="暂无中继" /></div>
          ) : (
            <ul className="divide-y divide-white/5 px-5 pb-3">
              {(relaysLoad.data ?? []).map((r) => {
                const hex = hexOf(r.peerId);
                const named = (devicesLoad.data?.devices ?? []).find(
                  (d) => hexOf(d.peerId) === hex,
                );
                return (
                  <li key={hex} className="flex items-center gap-3 py-2.5 text-sm">
                    <span className="flex-1 text-slate-200">
                      {named ? named.name : hex.slice(0, 8)}
                    </span>
                    <span className="font-mono text-xs text-slate-500">
                      {(r.addrs ?? []).join("、") || "无候选地址"}
                    </span>
                    <span className="text-slate-400">
                      {r.lastRttMs > 0n ? `${r.lastRttMs} ms` : "未探测"}
                    </span>
                    <Chip tone={r.online ? "green" : "gray"}>{r.online ? "在线" : "离线"}</Chip>
                  </li>
                );
              })}
            </ul>
          )}
        </GlassCard>

        <GlassCard>
          <CardTitle
            right={<a href="#/rules" className="text-xs text-sky-300 hover:underline">编辑规则 →</a>}
          >
            路由规则摘要
          </CardTitle>
          {rulesLoad.loading ? (
            <div className="py-8 text-center"><Spinner /></div>
          ) : rulesLoad.error ? (
            <div className="p-4"><ErrorBox message={rulesLoad.error} onRetry={rulesLoad.retry} /></div>
          ) : (
            <div className="px-5 pb-5 text-sm">
              <p className="text-slate-200">{(rulesLoad.data ?? []).length} 条规则（含内置默认规则）。</p>
              <ul className="mt-2 space-y-1 text-slate-400">
                {(rulesLoad.data ?? []).slice(0, 5).map((r, i) => (
                  <li key={i} className="font-mono text-[13px]">
                    {r.domain || r.cidr || "(app 规则)"} → {["", "DIRECT", "VIA", "BLOCK"][r.action] ?? r.action}
                    {r.exact ? "（精确）" : ""}
                  </li>
                ))}
              </ul>
              <p className="mt-2 text-xs text-slate-500">规则编辑（含预览与冲突检查）在规则页；本页只做参数总览。</p>
            </div>
          )}
        </GlassCard>
      </div>

      <GlassCard>
        <CardTitle right={<Chip tone="blue">.internal 永不外泄</Chip>}>
          设备级地址（R159）
        </CardTitle>
        {devicesLoad.loading ? (
          <div className="py-8 text-center"><Spinner /></div>
        ) : devicesLoad.error ? (
          <div className="p-4"><ErrorBox message={devicesLoad.error} onRetry={devicesLoad.retry} /></div>
        ) : (devicesLoad.data?.devices ?? []).length === 0 ? (
          <div className="px-5 pb-5"><EmptyState text="名册为空" /></div>
        ) : (
          <ul className="divide-y divide-white/5 px-5 pb-3">
            {(devicesLoad.data?.devices ?? []).map((d) => (
              <li key={d.name} className="flex items-center gap-3 py-2.5 text-sm">
                <span className="w-44 text-slate-100">{d.name}</span>
                <span className="flex-1 font-mono text-slate-300">{d.name.toLowerCase()}.internal</span>
                <span className="font-mono text-xs text-slate-500">
                  {(d.addrs ?? []).join("、") || "无候选地址"}
                </span>
                <StatusDot tone={d.online ? "green" : "gray"} label={d.online ? "在线" : "离线"} />
              </li>
            ))}
          </ul>
        )}
        <p className="px-5 pb-4 text-xs text-slate-500">
          设备名即地址：&lt;设备&gt;.internal 解析到该设备；服务地址是 &lt;服务&gt;.&lt;设备&gt;.internal:&lt;端口&gt;，端口由发布方决定。
        </p>
      </GlassCard>

      <GlassCard>
        <CardTitle>多端口服务组（R159）</CardTitle>
        {groupsLoad.loading ? (
          <div className="py-8 text-center"><Spinner /></div>
        ) : groupsLoad.error ? (
          <div className="p-4"><ErrorBox message={groupsLoad.error} onRetry={groupsLoad.retry} /></div>
        ) : groups.length === 0 ? (
          <div className="px-5 pb-5">
            <EmptyState text="暂无服务组：用 nexus publish --group <组名> 把同一应用的多个端口发布为一组" />
          </div>
        ) : (
          <ul className="divide-y divide-white/5 px-5 pb-3">
            {groups.map((g) => (
              <li key={g.name} className="flex items-center gap-4 py-3.5">
                <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/5 text-lg text-sky-300">▤</span>
                <span className="w-44 text-[15px] text-slate-100">{g.name}</span>
                <span className="flex-1 font-mono text-sm text-slate-300">{g.ports.join("、")}</span>
                <GhostButton
                  onClick={() => {
                    window.location.hash = "#/services";
                  }}
                >
                  在服务页查看
                </GhostButton>
              </li>
            ))}
          </ul>
        )}
      </GlassCard>
    </div>
  );
}
