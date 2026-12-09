import { useMemo, useState } from "react";
import { useApi } from "../api/context.js";
import {
  EmptyState,
  ErrorBox,
  Field,
  GlassCard,
  GhostButton,
  PrimaryButton,
  Spinner,
  errMsg,
  inputClass,
  useLoad,
} from "../components/ui.js";

// Vault page (M8, R74/R145, R157): the same PutSecret/GetSecret/
// ListSecrets the CLI uses, through the same Api interface — no
// second implementation. Values are fetched on demand (never listed)
// and shown only until hidden again; the page never stores a secret
// outside the daemon.
export function Vault() {
  const { api } = useApi();
  const [query, setQuery] = useState("");
  const [name, setName] = useState("");
  const [secret, setSecret] = useState("");
  const [showSecretInput, setShowSecretInput] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | undefined>();
  const [saved, setSaved] = useState<string | undefined>();
  const [revealed, setRevealed] = useState<{ name: string; value: string } | null>(null);
  const [revealError, setRevealError] = useState<string | undefined>();
  const [copied, setCopied] = useState(false);

  const secretsLoad = useLoad(() => api.listSecrets(), [api]);
  const names = secretsLoad.data ?? [];
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return names;
    return names.filter((n) => n.toLowerCase().includes(q));
  }, [names, query]);

  const save = async () => {
    setSaveError(undefined);
    setSaved(undefined);
    if (!name.trim() || !secret) {
      setSaveError("名称与秘密值不能为空。");
      return;
    }
    setSaving(true);
    try {
      await api.putSecret(name.trim(), secret);
      setSaved(name.trim());
      setName("");
      setSecret("");
      secretsLoad.retry();
    } catch (e: unknown) {
      // Server errors surface verbatim — including the R145 refusal
      // when a recovery code is offered as a secret.
      setSaveError(errMsg(e));
    } finally {
      setSaving(false);
    }
  };

  const reveal = async (n: string) => {
    setRevealError(undefined);
    setCopied(false);
    try {
      const value = await api.getSecret(n);
      setRevealed({ name: n, value });
    } catch (e: unknown) {
      setRevealError(errMsg(e));
    }
  };

  const copyRevealed = async () => {
    if (!revealed) return;
    try {
      await navigator.clipboard.writeText(revealed.value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-4">
      <p className="text-xs text-slate-500">
        秘密以本机密钥加密后存储，并同步到你的其他设备。恢复码永不进 Vault（R145）——存恢复码会被拒绝。
        本页把秘密当 UTF-8 文本处理；二进制秘密请用 CLI（nexus vault put）。
      </p>

      <GlassCard>
        <h2 className="mb-3 text-[15px] font-semibold text-slate-100">存入秘密</h2>
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="sm:w-64">
            <Field label="名称（字母、数字、. _ -）">
              <input
                className={inputClass}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="github-token"
              />
            </Field>
          </div>
          <div className="flex-1">
            <Field label="秘密值">
              <div className="flex gap-2">
                <input
                  className={inputClass}
                  type={showSecretInput ? "text" : "password"}
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder="粘贴秘密值"
                />
                <GhostButton onClick={() => setShowSecretInput((v) => !v)}>
                  {showSecretInput ? "隐藏" : "显示"}
                </GhostButton>
              </div>
            </Field>
          </div>
          <div className="flex items-end pb-3">
            <PrimaryButton onClick={save} disabled={saving}>
              {saving ? "存入中…" : "存入"}
            </PrimaryButton>
          </div>
        </div>
        {saveError && <ErrorBox message={saveError} />}
        {saved && <p className="mt-2 text-sm text-emerald-300">已存入秘密「{saved}」，正在同步到其他设备。</p>}
      </GlassCard>

      <div className="flex gap-3">
        <input
          className={`${inputClass} flex-1`}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="搜索秘密名称…"
        />
      </div>

      {revealed && (
        <GlassCard>
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-sm text-slate-400">秘密「{revealed.name}」的值：</p>
              <p className="mt-1 break-all font-mono text-sm text-slate-100">{revealed.value}</p>
              {copied && <p className="mt-1 text-sm text-emerald-300">已复制到剪贴板。</p>}
            </div>
            <div className="flex shrink-0 gap-2">
              <GhostButton onClick={copyRevealed}>复制</GhostButton>
              <GhostButton onClick={() => setRevealed(null)}>隐藏</GhostButton>
            </div>
          </div>
        </GlassCard>
      )}
      {revealError && <ErrorBox message={revealError} />}

      {secretsLoad.loading ? (
        <GlassCard className="py-12 text-center">
          <Spinner />
        </GlassCard>
      ) : secretsLoad.error ? (
        <ErrorBox message={secretsLoad.error} onRetry={secretsLoad.retry} />
      ) : filtered.length === 0 ? (
        <GlassCard>
          <EmptyState
            text={names.length === 0 ? "还没有秘密，上面存入第一个吧。" : "没有匹配该搜索的秘密。"}
          />
        </GlassCard>
      ) : (
        <GlassCard>
          <ul className="divide-y divide-white/5">
            {filtered.map((n) => (
              <li key={n} className="flex items-center justify-between gap-3 py-2.5">
                <span className="font-mono text-sm text-slate-100">{n}</span>
                <GhostButton onClick={() => reveal(n)}>查看</GhostButton>
              </li>
            ))}
          </ul>
        </GlassCard>
      )}
    </div>
  );
}
