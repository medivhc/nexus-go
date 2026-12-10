const NAV: { hash: string; label: string; icon: string; disabled?: string }[] = [
  { hash: "#/", label: "总览", icon: "▦" },
  { hash: "#/devices", label: "设备", icon: "▣" },
  { hash: "#/services", label: "服务", icon: "▤" },
  { hash: "#/paths", label: "路径", icon: "↝" },
  // Terminal is 5th, not last (M8): the design draft puts it after
  // Paths and before Rules — it is a primary workspace, not an
  // afterthought.
  { hash: "#/terminal", label: "终端", icon: "▸" },
  { hash: "#/rules", label: "规则", icon: "⚖" },
  { hash: "#/vault", label: "Vault", icon: "⚿" },
];

export function Sidebar({ route }: { route: string }) {
  return (
    <aside className="flex w-[248px] shrink-0 flex-col border-r border-white/5 bg-black/30 px-4 py-5">
      <div className="mb-8 flex items-center gap-3 px-2">
        <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-400/30 bg-sky-400/10 text-xl text-sky-300">
          ✦
        </span>
        <span>
          <span className="block text-[17px] font-bold leading-tight text-slate-50">
            Nexus Go
          </span>
          <span className="block text-xs text-slate-400">管理控制台</span>
        </span>
      </div>
      <nav className="flex flex-col gap-1">
        {NAV.map((item) =>
          item.disabled ? (
            <span
              key={item.label}
              title={item.disabled}
              className="flex cursor-not-allowed items-center gap-3 rounded-xl px-3 py-2.5 text-[15px] text-slate-600"
            >
              <span className="w-5 text-center">{item.icon}</span>
              {item.label}
              <span className="ml-auto text-[11px]">MVP 外</span>
            </span>
          ) : (
            <a
              key={item.hash}
              href={item.hash}
              className={`flex items-center gap-3 rounded-xl px-3 py-2.5 text-[15px] ${
                route === item.hash
                  ? "bg-sky-400/10 text-sky-300 ring-1 ring-sky-400/20"
                  : "text-slate-300 hover:bg-white/5"
              }`}
            >
              <span className="w-5 text-center">{item.icon}</span>
              {item.label}
            </a>
          ),
        )}
      </nav>
      <div className="mt-auto">
        <div className="flex items-center gap-2 rounded-xl border border-white/10 bg-white/[0.03] px-3 py-2.5">
          <span className="h-2 w-2 rounded-full bg-emerald-400" />
          {/* No device name is invented here (same M4 rule as the
              overview topology): the proto has no self marker. */}
          <span className="text-[13px] text-slate-300">本机</span>
        </div>
      </div>
    </aside>
  );
}
