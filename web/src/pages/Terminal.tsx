// Terminal page (R30/R34/R156): the web terminal. Sessions are
// persistent in the daemon (M4 TerminalService): opening one here
// is the same session `nexus ssh` would attach to, and detaching
// (or closing the tab) leaves it running. Re-attach replays the
// scrollback first, then live output (R06).
//
// Auto-reconnect (R34): when the attach stream breaks, the page
// re-attaches with backoff and the server replays the scrollback,
// so a network drop looks like a pause, not a lost session.
//
// Listing limit (honest): TerminalService has no ListSessions RPC,
// so this page lists only the sessions this tab created, plus any
// session id typed in for attach. A ListSessions RPC is proposed
// to the coordinator in I5-fix-c2.md (proto change, needs approval);
// until then the server-side list stays a CLI matter
// (`nexus` lists sessions from the daemon's sessions.json).
import { useCallback, useEffect, useRef, useState } from "react";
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

type TabSession = {
  id: string;
  device: string;
  command: string;
  createdAt: number;
};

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
  const [sessions, setSessions] = useState<TabSession[]>([]);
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
  const attachRef = useRef<TerminalAttach | null>(null);
  const genRef = useRef(0);
  const outputRef = useRef<HTMLPreElement | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const activeIdRef = useRef<string | null>(null);
  activeIdRef.current = activeId;

  const appendOutput = useCallback((text: string) => {
    setOutput((prev) => {
      const next = prev + text;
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
        // First chunk of a (re-)attach is the scrollback replay: it
        // replaces the buffer; later chunks append.
        let firstChunk = true;
        const handle = api.attachSession(sessionId, {
          onData: (data) => {
            if (genRef.current !== gen) return;
            const text = new TextDecoder().decode(data);
            if (firstChunk) {
              firstChunk = false;
              setOutput(text);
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
      // The generation guard above resets the buffer on re-attach
      // only when output already holds a previous generation; clear
      // explicitly here so the first replay is clean.
      setOutput("");
      tryAttach();
      return () => {
        cancelled = true;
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
      const tab: TabSession = {
        id,
        device: target,
        command: command.trim() || "shell",
        createdAt: Date.now(),
      };
      setSessions((prev) => [tab, ...prev]);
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
      setSessions((prev) => prev.filter((s) => s.id !== id));
    } catch (e) {
      setError(errMsg(e));
    }
  };

  const sendInput = (text: string) => {
    if (!attachRef.current || !text) return;
    attachRef.current.send(new TextEncoder().encode(text));
  };

  const status = connLabel(conn);
  const active = sessions.find((s) => s.id === activeId) ?? null;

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
              setSessions((prev) =>
                prev.some((s) => s.id === id)
                  ? prev
                  : [{ id, device: "?", command: "?", createdAt: Date.now() }, ...prev],
              );
              setActiveId(id);
            }}
          >
            附着
          </GhostButton>
          <span className="text-xs text-slate-500">
            只列出本标签页创建的会话；服务端会话列表需 ListSessions RPC（proto 提案，见报告）。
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
          <div className="px-4 pt-4 pb-2 text-sm font-semibold text-slate-200">
            本页会话
          </div>
          {sessions.length === 0 ? (
            <div className="px-4 pb-4">
              <EmptyState text="还没有会话：新建一个，或附着已知会话 ID" />
            </div>
          ) : (
            <ul className="divide-y divide-white/5 pb-2">
              {sessions.map((s) => (
                <li key={s.id}>
                  <button
                    onClick={() => setActiveId(s.id)}
                    className={`block w-full px-4 py-3 text-left hover:bg-white/5 ${
                      s.id === activeId ? "bg-sky-400/10" : ""
                    }`}
                  >
                    <span className="block truncate font-mono text-[13px] text-slate-100">
                      {s.id}
                    </span>
                    <span className="block text-xs text-slate-500">
                      {s.device} · {s.command}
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
              {active ? `${active.device} · ${active.id}` : "终端"}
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
                      sendInput("\t");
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
