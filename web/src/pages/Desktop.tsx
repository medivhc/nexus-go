// Desktop: VNC in the browser (R78, I5 C1). The viewer is noVNC
// (an existing solution — Nexus never builds a viewer); Nexus only
// carries the frames: the browser opens a WebSocket to this
// daemon's /vnc/ws, and the daemon proxies it to the VNC server
// through the share's read-only filter (guest) or the owner's
// loopback token (owner). No plaintext bridge: the VNC bytes
// travel inside the Nexus WebSocket, never as a bare TCP forward
// the guest could reach directly.
//
// Routes (not in the sidebar — a desktop is opened from a service
// or a share, never browsed to):
//   #/desktop?share=<token>&service=<name>   guest, via a share
//   #/desktop?service=<name>                 owner, via the token
// The owner token comes from the ApiClient's in-memory loopback
// token (api.loopbackToken()), never from the page URL: the app
// strips ?token= at startup (R32), so window.location.search is
// empty by the time any page reads it, and the hash token below is
// only a fallback for hand-made direct links.
import { useEffect, useRef, useState } from "react";
import RFB from "@novnc/novnc";
import { useApi } from "../api/context.js";
import { Chip, EmptyState, GlassCard, PrimaryButton } from "../components/ui.js";

function desktopQuery(): { share: string; service: string; token: string } {
  const hash = window.location.hash || "";
  const q = hash.includes("?") ? hash.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const search = new URLSearchParams(window.location.search);
  return {
    share: params.get("share") ?? "",
    service: params.get("service") ?? "",
    token: params.get("token") ?? search.get("token") ?? "",
  };
}

function wsUrl(service: string, share: string, token: string): string {
  const proto = window.location.protocol === "https:" ? "wss://" : "ws://";
  const q = new URLSearchParams({ service });
  if (share) q.set("share", share);
  else q.set("token", token);
  return `${proto}${window.location.host}/vnc/ws?${q.toString()}`;
}

export function Desktop() {
  const { api } = useApi();
  const screenRef = useRef<HTMLDivElement>(null);
  const rfbRef = useRef<RFB | null>(null);
  const [status, setStatus] = useState("连接中…");
  const [desktopName, setDesktopName] = useState("");
  const [needPassword, setNeedPassword] = useState(false);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [viewOnly, setViewOnly] = useState(true);

  useEffect(() => {
    // Owner token: the ApiClient's in-memory loopback token first
    // (the only reliable source — the app strips ?token= at
    // startup, R32), the URL token only as a fallback for
    // hand-made direct links.
    const { share, service } = desktopQuery();
    const token = api.loopbackToken() ?? desktopQuery().token;
    if (!service) {
      setError("缺少 service 参数：从服务页的“在浏览器中打开”进入，或用分享链接。");
      setStatus("未连接");
      return;
    }
    if (!share && !token) {
      setError("缺少凭证：分享链接（share）或本机 token 都没有，无法连接。");
      setStatus("未连接");
      return;
    }
    let cancelled = false;
    (async () => {
      // Guest mode: learn the share's read-only flag first, so a
      // read-write share actually lets the guest type.
      let readOnly = true;
      if (share) {
        try {
          const res = await api.resolveShare(share);
          readOnly = res.share?.readOnly ?? true;
        } catch (e) {
          if (!cancelled) {
            setError(`分享无法解析：${e instanceof Error ? e.message : String(e)}`);
            setStatus("未连接");
          }
          return;
        }
      } else {
        readOnly = false; // owner mode: the loopback token is the owner
      }
      if (cancelled || !screenRef.current) return;
      setViewOnly(readOnly);
      const el = screenRef.current;
      el.innerHTML = "";
      let rfb: RFB;
      try {
        // No password here on purpose (route B, I5-E): noVNC only
        // fires `credentialsrequired` — the page's password box —
        // when the password is undefined. An empty password goes
        // straight to VncAuth and is rejected ("Authentication
        // failure"), so the box never appeared and the owner
        // could never type the real password.
        //
        // Guest read-only shares are the exception (I5-E route B
        // round 3): the daemon answers the VNC-Auth challenge
        // itself, and the filter discards whatever response the
        // viewer computes — so the viewer needs a password
        // configured, or it would prompt for one the guest does
        // not have. Hand it a dummy non-secret placeholder: it is
        // not the real password, cannot authenticate on its own,
        // and never reaches the server. Read-write guest shares
        // keep `credentials: {}` so the guest can type the real
        // password in the box (as before).
        const GUEST_DUMMY_PASSWORD = "nexus-guest";
        rfb = new RFB(el, wsUrl(service, share, token), {
          shared: true,
          credentials:
            share && readOnly ? { password: GUEST_DUMMY_PASSWORD } : {},
        });
      } catch (e) {
        // A browser without canvas/WebSocket (or jsdom) cannot run
        // the viewer at all: say so on the page instead of
        // white-screening — the share itself is still fine.
        if (!cancelled) {
          setError(`浏览器无法启动 VNC 查看器：${e instanceof Error ? e.message : String(e)}`);
          setStatus("未连接");
        }
        return;
      }
      rfb.viewOnly = readOnly;
      rfb.scaleViewport = true;
      rfb.resizeSession = true;
      rfbRef.current = rfb;
      rfb.addEventListener("connect", () => {
        if (!cancelled) setStatus("已连接");
      });
      rfb.addEventListener("disconnect", (e: { detail?: { clean?: boolean } }) => {
        if (!cancelled) {
          setStatus(e.detail?.clean ? "已断开" : "连接断开");
        }
      });
      rfb.addEventListener("desktopName", (e: { detail?: { name?: string } }) => {
        if (!cancelled && e.detail?.name) setDesktopName(e.detail.name);
      });
      rfb.addEventListener("credentialsrequired", () => {
        if (!cancelled) setNeedPassword(true);
      });
      rfb.addEventListener("securityfailure", (e: { detail?: { reason?: string } }) => {
        if (!cancelled) {
          setError(`VNC 认证失败：${e.detail?.reason ?? "服务器拒绝了连接"}`);
          setStatus("未连接");
        }
      });
    })();
    return () => {
      cancelled = true;
      try {
        rfbRef.current?.disconnect();
      } catch {
        /* already gone */
      }
      rfbRef.current = null;
    };
  }, [api]);

  const sendPassword = () => {
    rfbRef.current?.sendCredentials({ password });
    setNeedPassword(false);
    setPassword("");
  };

  const { share, service } = desktopQuery();
  return (
    <div className="space-y-4">
      <GlassCard>
        <div className="flex flex-wrap items-center gap-3 px-5 py-3">
          <span className="text-[15px] font-semibold text-slate-100">
            远程桌面 {desktopName ? `· ${desktopName}` : ""}
          </span>
          <Chip tone={status === "已连接" ? "green" : "amber"}>{status}</Chip>
          {viewOnly && <Chip tone="blue">只读查看</Chip>}
          {!viewOnly && <Chip tone="amber">可操作</Chip>}
          <span className="flex-1" />
          <span className="font-mono text-xs text-slate-400">
            {service} {share ? "(分享访客)" : "(本机)"}
          </span>
          <button
            className="rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 text-sm text-slate-200 hover:bg-white/10"
            onClick={() => rfbRef.current?.sendCtrlAltDel()}
            disabled={viewOnly}
            title={viewOnly ? "只读模式下不发送按键" : "发送 Ctrl-Alt-Del"}
          >
            Ctrl-Alt-Del
          </button>
          <button
            className="rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 text-sm text-slate-200 hover:bg-white/10"
            onClick={() => {
              try {
                rfbRef.current?.disconnect();
              } catch {
                /* already gone */
              }
              setStatus("已断开");
            }}
          >
            断开
          </button>
        </div>
      </GlassCard>

      {error ? (
        <GlassCard>
          <EmptyState text={error} />
        </GlassCard>
      ) : (
        <GlassCard>
          <div
            ref={screenRef}
            className="min-h-[480px] overflow-hidden rounded-xl bg-black"
            style={{ aspectRatio: "16 / 10" }}
          />
          <p className="px-5 pb-4 pt-2 text-xs text-slate-500">
            画面与输入经 Nexus 传输，不建明文桥。只读分享下键盘与指针输入由 Nexus 侧丢弃，
            与查看器无关——换一个客户端也发不进去。
          </p>
        </GlassCard>
      )}

      {needPassword && (
        <GlassCard>
          <div className="flex items-center gap-3 px-5 py-4">
            <span className="text-sm text-slate-200">该 VNC 服务器需要密码：</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") sendPassword();
              }}
              className="flex-1 rounded-lg border border-white/10 bg-black/40 px-3 py-2 text-sm text-slate-100 outline-none"
              placeholder="VNC 密码"
              autoFocus
            />
            <PrimaryButton onClick={sendPassword}>连接</PrimaryButton>
          </div>
        </GlassCard>
      )}
    </div>
  );
}
