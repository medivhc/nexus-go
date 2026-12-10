// Browser page (R28/R29/R32): the browser as a temporary node.
// This tab's login is a web session, not a device in the roster:
// it lives only in memory (server store + this page's JS memory),
// expires after 12h at most, and closing the page ends it — the
// page sends a revoke beacon on pagehide, and the server drops the
// session either way (R32). Nothing is kept in localStorage, and
// the loopback bootstrap token is stripped from the URL right after
// the exchange, so no credential survives the tab.
//
// Login here is by passkey (R29) — register one while logged in
// with the loopback token (`nexus ui`), then later browsers log in
// with the passkey alone. A remote browser cannot reach this page:
// the console is served on loopback only; joining from another
// device still needs that device's own `nexus ui` (see I5-fix-c2.md).
import { useState } from "react";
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

function fmtTime(unix: bigint): string {
  if (unix <= 0n) return "—";
  return new Date(Number(unix) * 1000).toLocaleString();
}

export function Browser() {
  const { api, mode } = useApi();
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const sessionLoad = useLoad(() => api.webSession(), [api]);
  const passkeysLoad = useLoad(() => api.listPasskeys(), [api]);
  const session = sessionLoad.data ?? null;
  const passkeys = passkeysLoad.data ?? [];

  const run = async (fn: () => Promise<void>) => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <GlassCard>
        <div className="px-5 py-4">
          <h2 className="text-[17px] font-semibold text-slate-100">浏览器临时节点</h2>
          <p className="mt-1 text-sm text-slate-400">
            任意浏览器登录即成临时节点（R28），零安装接入。本标签页的登录只存在于内存中：
            最长 12 小时，关页面即离开（R32），不留密钥或凭据。通行密钥是登录方式，不是动作权限。
          </p>
          {mode === "mock" && (
            <p className="mt-2 text-xs text-amber-300">
              Mock 演示：没有真实 daemon，下面的会话与通行密钥都是演示数据。
            </p>
          )}
        </div>
      </GlassCard>

      <GlassCard>
        <div className="flex items-center justify-between px-5 pt-4 pb-2">
          <h2 className="text-[17px] font-semibold text-slate-100">当前会话</h2>
          {session?.valid ? (
            <Chip tone="green">● 已登录</Chip>
          ) : (
            <Chip tone="gray">未登录</Chip>
          )}
        </div>
        {sessionLoad.loading ? (
          <div className="py-8 text-center"><Spinner /></div>
        ) : sessionLoad.error ? (
          <div className="p-4"><ErrorBox message={sessionLoad.error} onRetry={sessionLoad.retry} /></div>
        ) : session?.valid ? (
          <div className="px-5 pb-5 text-sm">
            <dl className="space-y-2">
              <div className="flex justify-between"><dt className="text-slate-400">登录方式</dt><dd className="text-slate-100">{session.via === "passkey" ? "通行密钥" : session.via === "loopback" ? "回环令牌（nexus ui）" : session.via}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">登录于</dt><dd className="text-slate-100">{fmtTime(session.createdUnix)}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-400">到期</dt><dd className="text-slate-100">{fmtTime(session.expiresUnix)}</dd></div>
            </dl>
            <div className="mt-4 flex gap-2">
              <GhostButton
                danger
                onClick={() =>
                  run(async () => {
                    await api.revokeWebSession();
                    sessionLoad.retry();
                    setNotice("已离开：本页会话已撤销。刷新后需重新登录。");
                  })
                }
              >
                离开（撤销会话）
              </GhostButton>
              <GhostButton
                onClick={() => {
                  window.location.hash = "#/terminal";
                }}
              >
                打开网页终端 →
              </GhostButton>
            </div>
          </div>
        ) : (
          <div className="px-5 pb-5">
            <EmptyState text="未登录：用通行密钥登录，或用 nexus ui 打开控制台（回环令牌自动登录）" />
            <div className="mt-3">
              <PrimaryButton
                onClick={() =>
                  run(async () => {
                    const s = await api.loginWithPasskey();
                    setNotice(`通行密钥登录成功，有效期至 ${fmtTime(s.expiresUnix)}。`);
                    sessionLoad.retry();
                  })
                }
                disabled={busy || passkeys.length === 0}
              >
                用通行密钥登录
              </PrimaryButton>
              {passkeys.length === 0 && (
                <p className="mt-2 text-xs text-slate-500">
                  还没有登记通行密钥：先用 nexus ui 登录（回环令牌），再在下方登记。
                </p>
              )}
            </div>
          </div>
        )}
        {notice && <p className="px-5 pb-4 text-sm text-emerald-300">{notice}</p>}
        {error && (
          <div className="px-5 pb-4"><ErrorBox message={error} /></div>
        )}
      </GlassCard>

      <GlassCard>
        <div className="flex items-center justify-between px-5 pt-4 pb-2">
          <h2 className="text-[17px] font-semibold text-slate-100">通行密钥（WebAuthn）</h2>
          <Chip tone="blue">公钥在服务端 · 私钥不出认证器</Chip>
        </div>
        {passkeysLoad.loading ? (
          <div className="py-8 text-center"><Spinner /></div>
        ) : passkeysLoad.error ? (
          <div className="p-4"><ErrorBox message={passkeysLoad.error} onRetry={passkeysLoad.retry} /></div>
        ) : passkeys.length === 0 ? (
          <div className="px-5 pb-5"><EmptyState text="还没有通行密钥" /></div>
        ) : (
          <ul className="divide-y divide-white/5 px-5 pb-2">
            {passkeys.map((p) => (
              <li key={p.id} className="flex items-center gap-4 py-3.5">
                <span className="flex-1">
                  <span className="block text-[15px] text-slate-100">{p.name}</span>
                  <span className="block font-mono text-xs text-slate-500">
                    {p.alg === -7 ? "ES256" : p.alg === -8 ? "EdDSA" : `alg ${p.alg}`} · 登记于 {fmtTime(p.createdUnix)} · 已用 {p.signCount} 次
                  </span>
                </span>
                <GhostButton
                  danger
                  onClick={() =>
                    run(async () => {
                      await api.revokePasskey(p.id);
                      passkeysLoad.retry();
                      setNotice(`已撤销通行密钥「${p.name}」。`);
                    })
                  }
                >
                  撤销
                </GhostButton>
              </li>
            ))}
          </ul>
        )}
        <div className="flex gap-3 border-t border-white/5 px-5 py-4">
          <input
            className={`${inputClass} flex-1`}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="新通行密钥名称，如 MacBook Pro 触控 ID"
          />
          <PrimaryButton
            onClick={() =>
              run(async () => {
                const name = label.trim() || "通行密钥";
                await api.registerPasskey(name);
                setLabel("");
                passkeysLoad.retry();
                setNotice(`已登记通行密钥「${name}」。下次用它登录即可。`);
              })
            }
            disabled={busy || !session?.valid}
          >
            登记通行密钥
          </PrimaryButton>
        </div>
        {!session?.valid && (
          <p className="px-5 pb-4 text-xs text-slate-500">
            登记需要先登录（回环令牌或已登记的通行密钥）。
          </p>
        )}
        <p className="px-5 pb-4 text-xs text-slate-500">
          服务端只接受 ES256 / EdDSA 凭据与 fmt=none 或 packed 自证明 attestation；带 x5c 证书链的
          attestation 会被拒绝（本 daemon 不带 attestation CA 根，见报告）。
        </p>
      </GlassCard>
    </div>
  );
}
