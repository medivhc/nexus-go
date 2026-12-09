// Share: the guest share page (R73/R160/R161, I5 C1). A guest who
// opens /#/share/<token> on any daemon in the network sees what the
// token opens and the three guest tiers — browser (this page),
// `nexus connect --share`, and a native client. Resolving is free;
// one use is spent per data-plane session (a download, a view, a
// forward), at the origin.
//
// The page is not in the sidebar: it is reached from a share link
// or a QR code, never browsed to.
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
  useLoad,
} from "../components/ui.js";
import type { ResolveShareResponse } from "../gen/nexus/v1/share_pb.js";

function shareToken(): string {
  const hash = window.location.hash || "";
  const m = hash.match(/^#\/share\/([^/?#]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

function fmtExpiry(unix: bigint): string {
  if (unix === 0n) return "永不过期";
  return new Date(Number(unix) * 1000).toLocaleString();
}

export function SharePage() {
  const { api } = useApi();
  const token = shareToken();
  const [relPath, setRelPath] = useState("");
  const [copied, setCopied] = useState(false);

  const resolved = useLoad(
    () => (token ? api.resolveShare(token) : Promise.reject(new Error("分享链接缺少 token"))),
    [api, token],
  );
  const data: ResolveShareResponse | undefined = resolved.data;
  const share = data?.share;
  const filesLoad = useLoad(
    () =>
      share?.kind === "file"
        ? api.listShareFiles(token, relPath)
        : Promise.resolve([]),
    [api, token, relPath, share?.kind],
  );

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      /* clipboard unavailable: the text is still visible to copy */
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const downloadUrl = (rel: string) =>
    `/share/${encodeURIComponent(token)}/f/${rel.split("/").map(encodeURIComponent).join("/")}`;

  return (
    <div className="space-y-4">
      {resolved.loading ? (
        <GlassCard className="py-12 text-center"><Spinner /></GlassCard>
      ) : resolved.error || !share ? (
        <GlassCard className="p-4">
          <ErrorBox
            message={resolved.error ?? "分享不存在或已失效"}
            onRetry={resolved.retry}
          />
          <p className="mt-3 px-1 text-sm text-slate-400">
            分享过期、用完次数或被撤销时，与一个从未存在过的 token 看起来完全一样——
            这是有意的：不存在的分享不透露自己曾经存在过。
          </p>
        </GlassCard>
      ) : (
        <>
          <GlassCard>
            <div className="flex flex-wrap items-center gap-3 px-5 py-4">
              <span className="text-[15px] font-semibold text-slate-100">
                {share.kind} 分享 · {share.target}
              </span>
              <Chip tone={share.status === "active" ? "green" : "red"}>
                {share.status === "active" ? "有效" : share.status}
              </Chip>
              {share.readOnly ? <Chip tone="blue">只读</Chip> : <Chip tone="amber">可写</Chip>}
              <span className="flex-1" />
              <span className="text-sm text-slate-400">
                来自 {data?.originDevice ?? share.device} · 到期 {fmtExpiry(share.expiresAtUnix)}
                {share.maxUses > 0n && ` · 已用 ${share.uses}/${share.maxUses} 次`}
              </span>
            </div>
          </GlassCard>

          {/* Tier 1: this page. Tier 2/3: the CLI and the native client. */}
          <GlassCard>
            <div className="space-y-3 px-5 py-4">
              <p className="text-sm font-semibold text-slate-100">访客方式（三选一）</p>
              <div className="space-y-2 text-sm text-slate-300">
                <p>
                  <span className="text-slate-100">1. 浏览器（本页）：</span>
                  {share.kind === "file" && " 下方直接浏览与下载文件。"}
                  {share.kind === "http" && (
                    <>
                      {" "}
                      <a
                        className="text-sky-300 underline"
                        href={`/share/${encodeURIComponent(token)}/`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        在新标签页打开该服务
                      </a>
                      （经 Nexus 代理，不直连源站）。
                    </>
                  )}
                  {share.kind === "tcp" && (
                    <>
                      {" "}
                      <a
                        className="text-sky-300 underline"
                        href={`#/desktop?share=${encodeURIComponent(token)}&service=${encodeURIComponent(share.target)}`}
                      >
                        在浏览器里查看桌面
                      </a>
                      （只读，画面经 Nexus 传输）。
                    </>
                  )}
                  {share.kind === "terminal" && " 下方是只读查看的操作指引。"}
                </p>
                <p className="flex items-center gap-2">
                  <span className="shrink-0 text-slate-100">2. 命令行：</span>
                  <code className="rounded bg-black/40 px-2 py-1 font-mono text-xs text-slate-200">
                    {data?.connectCommand ?? `nexus connect --share ${token}`}
                  </code>
                  <GhostButton onClick={() => copy(data?.connectCommand ?? "")}>复制</GhostButton>
                  {copied && <span className="text-emerald-300">已复制</span>}
                </p>
                <p>
                  <span className="text-slate-100">3. 原生客户端：</span> {data?.nativeHint ?? ""}
                </p>
              </div>
            </div>
          </GlassCard>

          {share.kind === "file" && (
            <GlassCard>
              <div className="px-5 py-4">
                <p className="mb-3 text-sm font-semibold text-slate-100">
                  文件 {relPath ? `· ${relPath}` : "· 根目录"}
                </p>
                {relPath && (
                  <GhostButton
                    onClick={() =>
                      setRelPath(relPath.split("/").slice(0, -1).join("/"))
                    }
                  >
                    ← 上一级
                  </GhostButton>
                )}
                {filesLoad.loading ? (
                  <div className="py-8 text-center"><Spinner /></div>
                ) : filesLoad.error ? (
                  <ErrorBox message={filesLoad.error} onRetry={filesLoad.retry} />
                ) : (filesLoad.data ?? []).length === 0 ? (
                  <EmptyState text="此目录为空" />
                ) : (
                  <ul className="divide-y divide-white/5">
                    {(filesLoad.data ?? []).map((f) => {
                      const rel = relPath ? `${relPath}/${f.name}` : f.name;
                      return (
                        <li key={rel} className="flex items-center gap-3 py-2.5">
                          <span className="w-8 text-center text-slate-400">
                            {f.isDir ? "📁" : "📄"}
                          </span>
                          <span className="flex-1 text-[15px] text-slate-100">{f.name}</span>
                          {!f.isDir && (
                            <span className="font-mono text-xs text-slate-400">
                              {Number(f.size).toLocaleString()} B
                            </span>
                          )}
                          {f.isDir ? (
                            <GhostButton onClick={() => setRelPath(rel)}>打开</GhostButton>
                          ) : (
                            <a
                              className="rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 text-sm text-slate-200 hover:bg-white/10"
                              href={downloadUrl(rel)}
                            >
                              下载
                            </a>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
                <p className="mt-3 text-xs text-slate-500">
                  每次下载消耗一次分享次数（在源头计数）。目录浏览不消耗次数。
                </p>
              </div>
            </GlassCard>
          )}

          {share.kind === "terminal" && (
            <GlassCard>
              <div className="space-y-2 px-5 py-4 text-sm text-slate-300">
                <p className="font-semibold text-slate-100">终端会话只读查看</p>
                <p>
                  在本机运行
                  <code className="mx-1 rounded bg-black/40 px-2 py-1 font-mono text-xs text-slate-200">
                    {data?.connectCommand ?? ""}
                  </code>
                  即可实时查看该会话的输出；键盘输入会被丢弃，会话本身不受影响。
                </p>
                <p className="text-xs text-slate-500">
                  浏览器里没有终端页（那是 C2 的工作）；终端分享的访客入口就是命令行。
                </p>
              </div>
            </GlassCard>
          )}

          {share.kind === "tcp" && (
            <GlassCard>
              <div className="px-5 py-4">
                <PrimaryButton
                  onClick={() => {
                    window.location.hash = `#/desktop?share=${encodeURIComponent(token)}&service=${encodeURIComponent(share.target)}`;
                  }}
                >
                  在浏览器里查看桌面
                </PrimaryButton>
              </div>
            </GlassCard>
          )}
        </>
      )}
    </div>
  );
}
