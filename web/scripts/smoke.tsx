// Smoke test: render the real App in jsdom against the MockApi and assert
// all eleven pages show their design-screen content without console errors.
// Run: `npm run smoke` (bundles this file with esbuild, runs it in node).
// Not part of `npm run build`; it lives outside src/ so it never ships.
import { JSDOM } from "jsdom";
import { controllerHint } from "../src/components/helpers.js";

const dom = new JSDOM(
  `<!doctype html><html><body><div id="root"></div></body></html>`,
  { url: "http://localhost:4173/", pretendToBeVisual: true },
);
const { window } = dom as unknown as { window: Window & Record<string, unknown> };

// Minimal browser globals React + our code need.
function setGlobal(name: string, value: unknown) {
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}
function installGlobals(w: Window & Record<string, unknown>) {
  setGlobal("window", w);
  setGlobal("document", w.document);
  setGlobal("navigator", w.navigator);
  setGlobal("location", w.location);
  setGlobal("HTMLElement", w.HTMLElement);
  setGlobal("Element", w.Element);
  setGlobal("Node", w.Node);
  setGlobal("Event", w.Event);
  setGlobal("CustomEvent", w.CustomEvent);
  // noVNC reads MutationObserver at module load (core/util/events.js).
  setGlobal("MutationObserver", w.MutationObserver);
  setGlobal("getComputedStyle", (w.getComputedStyle as typeof getComputedStyle).bind(w));
  setGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => setTimeout(cb, 0));
  setGlobal("cancelAnimationFrame", (id: number) => clearTimeout(id));
}
installGlobals(window);

const consoleErrors: string[] = [];
const origError = console.error;
console.error = (...args: unknown[]) => {
  consoleErrors.push(args.map(String).join(" "));
  origError(...args);
};

async function main(): Promise<void> {
  const { createRoot } = await import("react-dom/client");
  const { App } = await import("../src/App.js");

  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  function expectContains(page: string, needles: string[]) {
    const text = document.body.textContent ?? "";
    const missing = needles.filter((n) => !text.includes(n));
    if (missing.length > 0) {
      throw new Error(`[${page}] missing in DOM: ${missing.join(", ")}`);
    }
    console.log(`[${page}] ok: ${needles.join(" | ")}`);
  }

  const root = createRoot(document.getElementById("root")!);
  root.render(<App />);
  // Mock latency ~120-300ms per call + streaming; give the overview time.
  await sleep(4000);
  expectContains("overview", [
    "在线设备数",
    "已发布服务数",
    "路径健康",
    "平均延迟",
    "实时网络拓扑图",
    "xc-pc-linux",
    "NU-SH-1217",
    "code-server",
    "一键体检",
    // Questions card (I5 C1, m8 push): the mock's pending question.
    "待回答的问题",
    "是否把这次构建部署到测试节点？",
    // v0.1.1 M2: the overview counts every published service (P3
    // ListAllServices), exactly like the service page — the mock has 8.
    "8 个已发布",
  ]);

  // v0.1.1 M1 regression: every roster device owns its topology node and
  // no two node boxes (124x36) overlap. The old fixed-name layout fell
  // back to a circle and stacked rk-e4 on NU-SH-1217 in the live roster;
  // the mock roster (7 devices) exercises the same path.
  {
    const nodes = Array.from(document.querySelectorAll("[data-node]")).map((el) => ({
      name: el.getAttribute("data-node") ?? "",
      x: Number(el.getAttribute("data-x")),
      y: Number(el.getAttribute("data-y")),
    }));
    if (nodes.length !== 7) {
      throw new Error(`[topology] ${nodes.length} nodes, want 7 (${nodes.map((n) => n.name).join(", ")})`);
    }
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = Math.abs(nodes[i].x - nodes[j].x);
        const dy = Math.abs(nodes[i].y - nodes[j].y);
        if (dx < 124 && dy < 36) {
          throw new Error(
            `[topology] nodes overlap: ${nodes[i].name}(${nodes[i].x},${nodes[i].y}) vs ${nodes[j].name}(${nodes[j].x},${nodes[j].y})`,
          );
        }
      }
    }
    if (!nodes.some((n) => n.name === "xc-pc-linux")) {
      throw new Error("[topology] local device node missing");
    }
    console.log("[topology] ok: 7 distinct nodes, no overlap");
  }

  // Sidebar order (M8): Terminal is 5th, per the design draft —
  // Overview, Devices, Services, Paths, Terminal, Rules, Vault.
  {
    const links = Array.from(document.querySelectorAll("aside nav a")).map(
      (a) => a.textContent ?? "",
    );
    const want = ["总览", "设备", "服务", "路径", "终端", "规则", "Vault"];
    if (links.length !== want.length) {
      throw new Error(`[sidebar] ${links.length} nav links, want ${want.length}`);
    }
    for (let i = 0; i < want.length; i++) {
      if (!links[i].includes(want[i])) {
        throw new Error(
          `[sidebar] link ${i} = ${JSON.stringify(links[i])}, want ${want[i]} (order: ${links.join(" / ")})`,
        );
      }
    }
    console.log(`[sidebar] ok: ${want.join(" / ")}`);
  }

  window.location.hash = "#/devices";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  if (!document.querySelector('input[placeholder*="搜索设备名称"]')) {
    throw new Error("[devices] search input missing");
  }
  expectContains("devices", [
    "加入新设备",
    "MacBook Pro",
    "高延迟",
    "nas-home",
    "离线",
    "本机自检",
  ]);
  // v0.1.1 m1: capabilities come from the live service registry, so the
  // stale "服务未知" placeholder is gone and the real counts show.
  if ((document.body.textContent ?? "").includes("服务未知")) {
    throw new Error('[devices] stale placeholder "服务未知" still rendered');
  }
  expectContains("devices-caps", ["服务 3"]);

  window.location.hash = "#/services";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  if (!document.querySelector('input[placeholder*="搜索服务名称"]')) {
    throw new Error("[services] search input missing");
  }
  expectContains("services", [
    "发布服务",
    "PostgreSQL",
    "Immich 相册",
    "Grafana",
    "异常",
    "按名字连接",
    "多端口服务组",
    // Remote desktop section (I5 C1, R77/R78).
    "远程桌面",
    "发现本机桌面服务",
  ]);

  // Share page (I5 C1, R73/R160/R161): the mock resolves any sh_
  // token. Only the page chrome and the tier text are asserted —
  // the file listing loads async from the same mock.
  window.location.hash = "#/share/sh_demo00000000000000000000000000";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  expectContains("share", [
    "分享",
    "tcp 分享",
    "访客方式",
    "在浏览器里查看桌面",
    "nexus connect --share",
  ]);

  // Desktop page (I5 C1, R78): jsdom has no live VNC server, so
  // the viewer ends disconnected — assert the page chrome renders
  // (title, service, read-only chip) instead of connecting.
  window.location.hash =
    "#/desktop?share=sh_demo00000000000000000000000000&service=vnc.xc-pc-linux.internal";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  expectContains("desktop", [
    "远程桌面",
    "vnc.xc-pc-linux.internal",
    "只读查看",
  ]);

  window.location.hash = "#/paths";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(3500);
  expectContains("paths", [
    "路由解释",
    "路径列表",
    "中继池",
    "连通性诊断",
    "sg-relay-01",
    "racknerd-1e8245e",
    "项通过",
  ]);

  window.location.hash = "#/terminal";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  expectContains("terminal", [
    "新建会话",
    "服务端会话",
    "列出服务端全部会话",
  ]);

  // Terminal Tab (I5-E route B round 3): the input box is a React
  // controlled input — typing only changes local state. Tab must
  // send the box content plus the Tab, and clear the box; the
  // completion echoes into the <pre> (the mock echoes sent text
  // after ~120ms). Old code fails both assertions (sends only
  // "\t", leaves "ec" in the box).
  {
    const btn = Array.from(document.querySelectorAll("button")).find((b) =>
      (b.textContent ?? "").includes("新建会话"),
    );
    if (!btn) throw new Error("[terminal-tab] 新建会话 button missing");
    (btn as HTMLButtonElement).click();
    const input = await (async () => {
      const deadline = Date.now() + 5000;
      for (;;) {
        const el = document.querySelector(
          'input[placeholder*="输入命令"]',
        ) as HTMLInputElement | null;
        if (el && !el.disabled) return el;
        if (Date.now() > deadline) {
          throw new Error("[terminal-tab] terminal input never enabled");
        }
        await sleep(200);
      }
    })();
    // Set the value the way a user types: native setter + input
    // event, so React's onChange fires.
    const setter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      "value",
    )!.set!;
    setter.call(input, "ec");
    input.dispatchEvent(new window.Event("input", { bubbles: true }));
    await sleep(200);
    if (input.value !== "ec") {
      throw new Error(
        `[terminal-tab] input value = ${JSON.stringify(input.value)}, want "ec"`,
      );
    }
    input.dispatchEvent(
      new window.KeyboardEvent("keydown", {
        key: "Tab",
        bubbles: true,
        cancelable: true,
      }),
    );
    await sleep(800);
    const pre = document.querySelector("pre");
    if (!pre?.textContent?.includes("ec\t")) {
      throw new Error(
        `[terminal-tab] <pre> missing "ec\\t" after Tab; pre tail = ${JSON.stringify(pre?.textContent?.slice(-200))}`,
      );
    }
    if (input.value !== "") {
      throw new Error(
        `[terminal-tab] input not cleared after Tab: ${JSON.stringify(input.value)}`,
      );
    }
    console.log("[terminal-tab] ok: ec + Tab sends ec\\t, box cleared");
  }

  window.location.hash = "#/rules";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  expectContains("rules", [
    "路由规则",
    "新增 / 替换规则",
    "解释去向",
    "内置默认",
    "预览影响",
    "回滚策略",
  ]);

  window.location.hash = "#/vault";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  if (!document.querySelector('input[placeholder*="搜索秘密名称"]')) {
    throw new Error("[vault] search input missing");
  }
  expectContains("vault", [
    "存入秘密",
    "恢复码永不进 Vault",
    "github-token",
    "wifi-password",
    "查看",
  ]);

  window.location.hash = "#/network";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  expectContains("network", [
    "统一入口",
    "监听与控制面",
    "中继池",
    "路由规则摘要",
    "设备级地址",
    "多端口服务组",
  ]);
  // v0.1.1 m2: a controller failure must print a next step, not just the
  // daemon's OS error. The mock's controller is up, so the branch is
  // checked on the pure helper the page renders.
  {
    const hint = controllerHint(
      "127.0.0.1:9090",
      "external-controller 127.0.0.1:9090 already in use: listen tcp 127.0.0.1:9090: bind: address already in use",
    );
    for (const needle of ["下一步", "9090", "ss -ltnp"]) {
      if (!hint.includes(needle)) {
        throw new Error(`[network] controller hint missing ${needle}: ${hint}`);
      }
    }
    console.log("[network] ok: controller failure carries a next step");
  }

  window.location.hash = "#/browser";
  window.dispatchEvent(new window.Event("hashchange"));
  await sleep(2500);
  expectContains("browser", [
    "浏览器临时节点",
    "当前会话",
    "通行密钥",
    "登记通行密钥",
  ]);

  // Empty scenario: fresh JSDOM with ?mock=empty, overview must show empty states.
  const dom2 = new JSDOM(
    `<!doctype html><html><body><div id="root"></div></body></html>`,
    { url: "http://localhost:4173/?mock=empty", pretendToBeVisual: true },
  );
  const w2 = dom2.window as unknown as Window & Record<string, unknown>;
  installGlobals(w2);
  const root2 = createRoot(w2.document.getElementById("root")!);
  root2.render(<App />);
  await sleep(2500);
  {
    const text = w2.document.body.textContent ?? "";
    for (const n of ["名册为空", "暂无已发布服务"]) {
      if (!text.includes(n)) throw new Error(`[empty] missing in DOM: ${n}`);
    }
    console.log("[empty] ok: 名册为空 | 暂无已发布服务");
  }

  const reactErrors = consoleErrors.filter(
    (m) =>
      !m.includes("Warning:") &&
      !m.includes("not wrapped in act") &&
      // jsdom artifacts, not app errors: the smoke origin is plain
      // http (noVNC wants a secure context; the real console runs
      // on loopback, which is one), and jsdom has no canvas 2d
      // context (the Desktop page only draws when frames arrive).
      !m.includes("requires a secure context") &&
      !m.includes("HTMLCanvasElement's getContext()"),
  );
  if (reactErrors.length > 0) {
    throw new Error(`console errors:\n${reactErrors.join("\n")}`);
  }
  console.log("SMOKE OK: 11 pages + empty scenario, no console errors");
  process.exit(0);

}

main().catch((e: unknown) => {
  console.error(e);
  process.exit(1);
});
