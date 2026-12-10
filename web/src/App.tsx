import { Component, useEffect, useMemo, useState, type ReactNode } from "react";
import { createApi } from "./api/index.js";
import { ApiContext } from "./api/context.js";
import { Sidebar } from "./components/Sidebar.js";
import { Overview } from "./pages/Overview.js";
import { Devices } from "./pages/Devices.js";
import { Services } from "./pages/Services.js";
import { Paths } from "./pages/Paths.js";
import { Rules } from "./pages/Rules.js";
import { Vault } from "./pages/Vault.js";
import { Terminal } from "./pages/Terminal.js";
import { Network } from "./pages/Network.js";
import { Browser } from "./pages/Browser.js";
import { Desktop } from "./pages/Desktop.js";
import { SharePage } from "./pages/Share.js";
import { Chip } from "./components/ui.js";

const TITLES: Record<string, string> = {
  "#/": "总览",
  "#/devices": "设备",
  "#/services": "服务",
  "#/paths": "路径",
  "#/rules": "规则",
  "#/vault": "Vault",
  "#/terminal": "终端",
  "#/network": "网络参数",
  "#/browser": "浏览器节点",
  "#/desktop": "远程桌面",
  "#/share": "分享",
};

function routeFromHash(): string {
  const h = (window.location.hash || "#/").split("?")[0];
  if (TITLES[h]) return h;
  // Desktop and Share are opened from a service or a share link,
  // never from the sidebar — match by prefix.
  if (h.startsWith("#/desktop")) return "#/desktop";
  if (h.startsWith("#/share/")) return "#/share";
  return "#/";
}

/** Page-level error boundary: a crashing page shows its own fallback and
 *  never takes the nav down. key={route} remounts it per page. */
class PageGuard extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <div className="rounded-2xl border border-red-400/30 bg-red-400/5 px-5 py-6 text-sm text-red-200">
          本页渲染失败：{this.state.error.message}。请刷新页面，或检查控制台报错。
        </div>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const handle = useMemo(() => createApi(), []);
  const [route, setRoute] = useState(routeFromHash);
  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // R32 — closing the page leaves: revoke the web session on
  // pagehide (beacon with keepalive; best-effort — the server
  // expires the session anyway). The session token itself lives
  // only in JS memory, never in storage.
  useEffect(() => {
    const onHide = () => {
      void handle.api.revokeWebSession();
    };
    window.addEventListener("pagehide", onHide);
    return () => window.removeEventListener("pagehide", onHide);
  }, [handle]);

  return (
    <ApiContext.Provider value={handle}>
      <div className="flex min-h-screen bg-[#05080e] text-slate-200">
        <Sidebar route={route} />
        <main className="min-w-0 flex-1 px-6 py-5">
          <header className="mb-5 flex items-center justify-between">
            <h1 className="text-[22px] font-bold text-slate-50">
              Nexus Go <span className="mx-1 text-slate-600">|</span>
              <span className="text-sky-300">{TITLES[route]}</span>
              {route === "#/paths" && (
                <span className="ml-3 align-middle">
                  <Chip tone="blue">QUIC 传输</Chip>
                </span>
              )}
            </h1>
            <div className="flex items-center gap-3">
              {handle.mode === "mock" ? (
                <Chip tone="amber">Mock 数据 · {handle.detail}</Chip>
              ) : (
                <Chip tone="green">实时 API · {handle.detail}</Chip>
              )}
              <span className="flex items-center gap-1.5 rounded-full border border-emerald-400/30 bg-emerald-400/10 px-3 py-1 text-sm text-emerald-300">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                在线
              </span>
              <a
                href="#/browser"
                className="flex h-9 items-center rounded-full border border-white/10 bg-white/5 px-3 text-sm text-slate-300 hover:bg-white/10"
                title="浏览器临时节点：会话与通行密钥（R28/R29/R32）"
              >
                浏览器节点
              </a>
              <span
                className="flex h-9 w-9 items-center justify-center rounded-full border border-white/10 bg-white/5 text-slate-400"
                title="通知（未接线）"
              >
                🔔
              </span>
              <span
                className="flex h-9 w-9 items-center justify-center rounded-full border border-white/10 bg-white/5 text-slate-400"
                title="设置（未接线）"
              >
                ⚙
              </span>
            </div>
          </header>
          <PageGuard key={route}>
            {route === "#/" && <Overview />}
            {route === "#/devices" && <Devices />}
            {route === "#/services" && <Services />}
            {route === "#/paths" && <Paths />}
            {route === "#/rules" && <Rules />}
            {route === "#/vault" && <Vault />}
            {route === "#/terminal" && <Terminal />}
            {route === "#/network" && <Network />}
            {route === "#/browser" && <Browser />}
            {route === "#/desktop" && <Desktop />}
            {route === "#/share" && <SharePage />}
          </PageGuard>
          <footer className="mt-8 text-center text-xs text-slate-600">
            Nexus Go v0.1.0 · 管理控制台（M10）· 数据只走 M3 Connect API
          </footer>
        </main>
      </div>
    </ApiContext.Provider>
  );
}
