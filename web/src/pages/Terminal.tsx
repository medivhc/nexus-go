// Terminal page (R30/R34/R156): the web terminal. Sessions are
// persistent in the daemon (M4 TerminalService): opening one here
// is the same session `nexus ssh` would attach to, and detaching
// (or closing the tab) leaves it running. Re-attach replays the
// scrollback first, then live output (R06).
//
// Auto-reconnect (R34): when the attach stream breaks, the page
// re-attaches with backoff and the server replays the scrollback,
// so a network drop looks like a pause, not a lost session. A
// browser offline event also shows the reconnecting state at once
// and drops the stalled stream: a fetch stream does not error while
// the network is down, it stalls, so without this the indicator
// never appears during an offline window (I5-E route B round 2).
//
// Listing (I5-C2b, R156): the sidebar lists every session the
// daemon knows via TerminalService.ListSessions — local and remote,
// attached or detached, live or dead — not just the ones this tab
// created. Attach by id still works for a session that has not
// appeared in the list yet (the list refreshes after attach).
import { useCallback, useEffect, useRef, useState } from "react";
import { TerminalSession } from "../gen/nexus/v1/terminal_pb.js";
import { useApi } from "../api/context.js";
import {
  Chip,
  EmptyState,
  ErrorBox,
  GlassCard,
  GhostButton,
  PrimaryButton,
  Spinner,
  inputClass,
  useLoad,
} from "../components/ui.js";
import { errMsg } from "../components/ui.js";
import type { TerminalAttach } from "../api/types.js";

const MAX_BUFFER = 200 * 1024;

// stripAnsi removes ANSI escape sequences from pty output before
// rendering: the <pre> shows them raw otherwise (prompt colours,
// window-title sequences), and the console has no ANSI parser
// (I5-E route B round 3). Covers CSI (ESC [ ... final byte, with
// parameter and intermediate bytes, e.g. ESC[>4;2m and ESC[1 q),
// OSC (ESC ] ... BEL or ESC \) and non-CSI escapes with an
// intermediate byte (e.g. charset switch ESC(B), I5-E route B
// round 4 / m-RB3-3). Single-byte escapes with no intermediate
// byte (e.g. ESC c) are not stripped — vanishingly rare in shell
// output. A sequence split across two stream chunks can leave a
// fragment visible; the scrollback replay and ordinary output
// arrive whole, so this is the cosmetic case, not a parser.
function stripAnsi(text: string): string {
  return text
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b\[[\x30-\x3F]*[\x20-\x2F]*[\x40-\x7E]/g, "")
    .replace(/\x1b[\x20-\x2F]+[\x30-\x7E]/g, "")
    .replace(/\x07/g, "");
}

function stateLabel(state: string): string {
  switch (state) {
    case "attached":
      return "已附着";
    case "detached":
      return "已分离";
    case "dead":
      return "已结束";
    default:
      return state || "未知";
  }
}

type ConnState =
  | { kind: "idle" }
  | { kind: "connecting" }
  | { kind: "live" }
  | { kind: "reconnecting"; attempt: number; nextInMs: number }
  | { kind: "ended" }
  | { kind: "error"; message: string };

function connLabel(s: ConnState): { text: string; tone: "green" | "amber" | "red" | "gray" } {
  switch (s.kind) {
    case "idle":
      return { text: "未附着", tone: "gray" };
    case "connecting":
      return { text: "连接中…", tone: "amber" };
    case "live":
      return { text: "● 已连接", tone: "green" };
    case "reconnecting":
      return { text: `重连中（第 ${s.attempt} 次）`, tone: "amber" };
    case "ended":
      return { text: "会话已结束（进程退出）", tone: "gray" };
    case "error":
      return { text: `连接失败：${s.message}`, tone: "red" };
  }
}

export function Terminal() {
  const { api, mode } = useApi();
  const [activeId, setActiveId] = useState<string | null>(null);
  // Preselect the device from #/terminal?device=<name> (the Devices
  // page's "打开终端" link).
  const [device, setDevice] = useState(
    () =>
      new URLSearchParams(
        window.location.hash.split("?")[1] ?? "",
      ).get("device") ?? "",
  );
  const [command, setCommand] = useState("");
  const [attachId, setAttachId] = useState("");
  const [output, setOutput] = useState("");
  const [conn, setConn] = useState<ConnState>({ kind: "idle" });
  const [input, setInput] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const devicesLoad = useLoad(() => api.listDevices(), [api]);
  const devices = devicesLoad.data?.devices ?? [];
  // Server-side session list (ListSessions): every session the
  // daemon knows, refreshed after create/close/attach-by-id.
  const sessionsLoad = useLoad(() => api.listSessions(), [api]);
  const sessions = sessionsLoad.data ?? [];
  const attachRef = useRef<TerminalAttach | null>(null);
  const genRef = useRef(0);
  const outputRef = useRef<HTMLPreElement | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const activeIdRef = useRef<string | null>(null);
  activeIdRef.current = activeId;

  const appendOutput = useCallback((text: string) => {
    setOutput((prev) => {
      const next = prev + stripAnsi(text);
      return next.length > MAX_BUFFER
        ? next.slice(next.length - MAX_BUFFER)
        : next;
    });
  }, []);

  // Auto-scroll to the bottom on new output.
  useEffect(() => {
    const el = outputRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [output]);

  const detach = useCallback(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    genRef.current += 1;
    attachRef.current?.close();
    attachRef.current = null;
  }, []);

  // Attach (with auto-reconnect, R34). Each attach replays the
  // scrollback from the start, so a re-attach resets the buffer.
  const attach = useCallback(
    (sessionId: string) => {
      detach();
      const gen = genRef.current + 1;
      genRef.current = gen;
      setConn({ kind: "connecting" });
      let attempt = 0;
      let cancelled = false;
      const tryAttach = () => {
        if (cancelled || genRef.current !== gen) return;
        if (timerRef.current) {
          clearTimeout(timerRef.current);
          timerRef.current = null;
        }
        // First chunk of a (re-)attach is the scrollback replay: it
        // replaces the buffer; later chunks append.
        let firstChunk = true;
        const handle = api.attachSession(sessionId, {
          onData: (data) => {
            if (genRef.current !== gen) return;
            const text = new TextDecoder().decode(data);
            if (firstChunk) {
              firstChunk = false;
              setOutput(stripAnsi(text));
            } else {
              appendOutput(text);
            }
            setConn({ kind: "live" });
          },
          onEnd: () => {
            if (genRef.current !== gen) return;
            setConn({ kind: "ended" });
          },
          onError: () => {
            if (genRef.current !== gen) return;
            attempt += 1;
            const delay = Math.min(30000, 1000 * 2 ** (attempt - 1));
            setConn({ kind: "reconnecting", attempt, nextInMs: delay });
            timerRef.current = setTimeout(tryAttach, delay);
          },
        });
        attachRef.current = handle;
        // Resize once, so the pty matches the page's terminal size.
        handle.resize(120, 30);
      };
      // Browser offline/online (R34): a fetch stream does not error
      // while the network is down — it stalls — so the stream-error
      // path above cannot show the reconnecting state during an
      // offline window; the retry only starts once the stream errors,
      // which may be after the network is back. The offline event
      // shows the indicator at once and drops the stalled stream so
      // the scheduled retry actually re-attaches; the online event
      // retries early instead of waiting out the backoff. (If the
      // browser — or the Playwright offline emulation — does not
      // dispatch these events, behaviour is unchanged from before:
      // the stream error path still reconnects.)
      const onOffline = () => {
        if (cancelled || genRef.current !== gen) return;
        attempt += 1;
        const delay = Math.min(30000, 1000 * 2 ** (attempt - 1));
        setConn({ kind: "reconnecting", attempt, nextInMs: delay });
        if (timerRef.current) return; // a retry is already pending
        // Close only the handle, not the generation: detach() bumps
        // gen, which would make the scheduled tryAttach below refuse
        // to run. The handle's own closed flag suppresses its onError,
        // so no second retry is scheduled from the stalled stream.
        attachRef.current?.close();
        attachRef.current = null;
        timerRef.current = setTimeout(tryAttach, delay);
      };
      const onOnline = () => {
        if (cancelled || genRef.current !== gen) return;
        if (!timerRef.current) return; // live, or already retrying now
        clearTimeout(timerRef.current);
        timerRef.current = null;
        tryAttach();
      };
      window.addEventListener("offline", onOffline);
      window.addEventListener("online", onOnline);
      // The generation guard above resets the buffer on re-attach
      // only when output already holds a previous generation; clear
      // explicitly here so the first replay is clean.
      setOutput("");
      tryAttach();
      return () => {
        cancelled = true;
        window.removeEventListener("offline", onOffline);
        window.removeEventListener("online", onOnline);
      };
    },
    [api, detach],
  );

  // (Re-)attach when the active session changes; detach on unmount.
  useEffect(() => {
    if (!activeId) {
      detach();
      setConn({ kind: "idle" });
      setOutput("");
      return;
    }
    const cancel = attach(activeId);
    return () => {
      cancel();
      detach();
    };
  }, [activeId, attach, detach]);

  const createSession = async () => {
    setError("");
    setBusy(true);
    try {
      const target = device || devices.find((d) => d.online)?.name || "";
      if (!target) throw new Error("没有可用的设备：请先在设备页加入一台设备");
      const id = await api.openSession(target, command.trim());
      sessionsLoad.retry();
      setActiveId(id);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const closeSession = async (kill: boolean) => {
    if (!activeId) return;
    const id = activeId;
    setError("");
    try {
      detach();
      setActiveId(null);
      await api.closeSession(id, kill);
      sessionsLoad.retry();
    } catch (e) {
      setError(errMsg(e));
    }
  };

  const sendInput = (text: string) => {
    if (!attachRef.current || !text) return;
    attachRef.current.send(new TextEncoder().encode(text));
  };

  const status = connLabel(conn);
  // The active session may not be in the list yet (attached by id
  // before the next refresh): render a placeholder row for it.
  const active =
    sessions.find((s) => s.sessionId === activeId) ??
    (activeId
      ? new TerminalSession({ sessionId: activeId, device: "?", command: "?" })
      : null);

  return (
    <div className="space-y-4">
      <GlassCard>
        <div className="flex flex-wrap items-center gap-3 px-5 py-4">
          <select
            className={`${inputClass} w-56`}
            value={device}
            onChange={(e) => setDevice(e.target.value)}
          >
            <option value="">默认设备（在线的第一台）</option>
            {devices.map((d) => (
              <option key={d.name} value={d.name}>
                {d.name}
                {d.online ? "" : "（离线）"}
              </option>
            ))}
          </select>
          <input
            className={`${inputClass} flex-1`}
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            placeholder="命令（留空为默认 shell）"
          />
          <PrimaryButton onClick={createSession} disabled={busy}>
            {busy ? "新建中…" : "＋ 新建会话"}
          </PrimaryButton>
          {mode === "mock" && <Chip tone="amber">Mock 演示终端</Chip>}
        </div>
        <div className="flex flex-wrap items-center gap-3 border-t border-white/5 px-5 py-3">
          <input
            className={`${inputClass} w-72`}
            value={attachId}
            onChange={(e) => setAttachId(e.target.value)}
            placeholder="已知会话 ID（附着到已有会话）"
          />
          <GhostButton
            onClick={() => {
              const id = attachId.trim();
              if (!id) return;
              sessionsLoad.retry();
              setActiveId(id);
            }}
          >
            附着
          </GhostButton>
          <span className="text-xs text-slate-500">
            列出服务端全部会话（含其他标签页与 nexus ssh 创建的）；也可按 ID 附着未列出的会话。
          </span>
        </div>
        {error && (
          <div className="px-5 pb-4">
            <ErrorBox message={error} />
          </div>
        )}
      </GlassCard>

      <div className="flex gap-4">
        <GlassCard className="w-64 shrink-0">
          <div className="flex items-center justify-between px-4 pt-4 pb-2">
            <span className="text-sm font-semibold text-slate-200">服务端会话</span>
            <GhostButton onClick={() => sessionsLoad.retry()}>刷新</GhostButton>
          </div>
          {sessionsLoad.loading ? (
            <div className="py-8 text-center">
              <Spinner />
            </div>
          ) : sessionsLoad.error ? (
            <div className="px-4 pb-4">
              <ErrorBox message={sessionsLoad.error} onRetry={sessionsLoad.retry} />
            </div>
          ) : sessions.length === 0 ? (
            <div className="px-4 pb-4">
              <EmptyState text="还没有会话：新建一个，或附着已知会话 ID" />
            </div>
          ) : (
            <ul className="divide-y divide-white/5 pb-2">
              {sessions.map((s) => (
                <li key={s.sessionId}>
                  <button
                    onClick={() => setActiveId(s.sessionId)}
                    className={`block w-full px-4 py-3 text-left hover:bg-white/5 ${
                      s.sessionId === activeId ? "bg-sky-400/10" : ""
                    }`}
                  >
                    <span className="block truncate font-mono text-[13px] text-slate-100">
                      {s.sessionId}
                    </span>
                    <span className="block text-xs text-slate-500">
                      {s.device} · {s.command || "shell"} · {stateLabel(s.state)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </GlassCard>

        <GlassCard className="min-w-0 flex-1">
          <div className="flex items-center justify-between px-5 pt-4 pb-2">
            <h2 className="text-[17px] font-semibold text-slate-100">
              {active ? `${active.device} · ${active.sessionId}` : "终端"}
            </h2>
            <span className="flex items-center gap-3">
              <Chip tone={status.tone}>{status.text}</Chip>
              {conn.kind === "reconnecting" && (
                <span className="text-xs text-slate-400">
                  {Math.round(conn.nextInMs / 1000)}s 后重试
                </span>
              )}
              {active && (
                <>
                  <GhostButton
                    onClick={() => {
                      detach();
                      setActiveId(null);
                    }}
                    title="只断开附着，会话在服务端继续运行（R05）"
                  >
                    断开附着
                  </GhostButton>
                  <GhostButton danger onClick={() => closeSession(true)}>
                    结束会话
                  </GhostButton>
                </>
              )}
            </span>
          </div>
          {devicesLoad.error && (
            <div className="px-5 pb-2">
              <ErrorBox message={devicesLoad.error} />
            </div>
          )}
          {devicesLoad.loading ? (
            <div className="py-12 text-center">
              <Spinner />
            </div>
          ) : !active ? (
            <div className="px-5 pb-5">
              <EmptyState text="选择左侧会话，或新建一个——与 nexus ssh 连的是同一个常驻会话" />
            </div>
          ) : (
            <div className="px-5 pb-5">
              <pre
                ref={outputRef}
                className="h-[420px] overflow-y-auto whitespace-pre-wrap break-words rounded-xl bg-black/50 p-4 font-mono text-[13px] leading-relaxed text-emerald-100/90"
              >
                {output || "（等待输出…）"}
              </pre>
              <div className="mt-3 flex gap-2">
                <input
                  className={`${inputClass} flex-1 font-mono`}
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      sendInput(input + "\n");
                      setInput("");
                    } else if (e.key === "c" && e.ctrlKey) {
                      e.preventDefault();
                      sendInput("\x03");
                      setInput("");
                    } else if (e.key === "d" && e.ctrlKey) {
                      e.preventDefault();
                      sendInput("\x04");
                    } else if (e.key === "Tab") {
                      e.preventDefault();
                      // The input box is a React controlled input:
                      // typing only changes local state, nothing
                      // reaches the pty until Enter. A bare Tab
                      // therefore arrives at an empty readline line
                      // and only rings the bell (I5-E route B
                      // round 3). Send the box content first, then
                      // the Tab; the completion echoes into the
                      // output area. The box is cleared because its
                      // content now lives in the pty's line buffer.
                      sendInput(input + "\t");
                      setInput("");
                    }
                  }}
                  placeholder="输入命令，回车发送（Ctrl+C 中断、Ctrl+D 退出、Tab 补全）"
                  disabled={conn.kind !== "live" && conn.kind !== "reconnecting"}
                />
                <PrimaryButton
                  onClick={() => {
                    sendInput(input + "\n");
                    setInput("");
                  }}
                  disabled={!input}
                >
                  发送
                </PrimaryButton>
                <GhostButton onClick={() => sendInput("\x03")}>Ctrl+C</GhostButton>
              </div>
              <p className="mt-2 text-xs text-slate-500">
                断网后页面自动重连会话（R34）；关页面只结束浏览器登录，会话本身在服务端继续运行（R32/R66）。
              </p>
            </div>
          )}
        </GlassCard>
      </div>
    </div>
  );
}
