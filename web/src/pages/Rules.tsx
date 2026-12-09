// Rules: the routing-rule page (R157/I4). One interface with the CLI:
// ListRules / SetRule / Simulate / RollbackPolicy / ExplainRoute over
// the same RoutingService. Rules are matched in four layers (R150):
// app+domain, app only, domain/CIDR only, then the built-in default
// (.internal -> direct, last row, marked 内置).
//
// Via rules carry their target in Rule.via_target (socks5://… or
// exit:<device>); region/fixed are the R107 exit constraints. An
// exit:<device> target is selected by the engine but refused by the
// SOCKS5 layer until the exit-forward protocol lands (I5) — never
// a silent drift.
import { useState } from "react";
import { Rule, RuleAction } from "../gen/nexus/v1/routing_pb.js";
import { useApi } from "../api/context.js";
import {
  CardTitle,
  Chip,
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

function actionLabel(a: RuleAction): string {
  switch (a) {
    case RuleAction.DIRECT:
      return "直连";
    case RuleAction.VIA:
      return "经出口";
    case RuleAction.BLOCK:
      return "阻断";
    default:
      return "未指定";
  }
}

function actionTone(a: RuleAction): "green" | "blue" | "red" | "amber" {
  switch (a) {
    case RuleAction.DIRECT:
      return "green";
    case RuleAction.VIA:
      return "blue";
    case RuleAction.BLOCK:
      return "red";
    default:
      return "amber";
  }
}

/** The built-in default rule: last in ListRules order, .internal. */
function isDefaultRule(r: Rule): boolean {
  return r.domain === ".internal" && r.priority === 0 && !r.app && !r.cidr;
}

function displayDomain(r: Rule): { text: string; exact: boolean } {
  return { text: r.domain, exact: r.exact };
}

export function Rules() {
  const { api } = useApi();
  const rulesLoad = useLoad(() => api.listRules(), [api]);
  const rules = rulesLoad.data ?? [];

  const [app, setApp] = useState("");
  const [domain, setDomain] = useState("");
  const [exact, setExact] = useState(false);
  const [cidr, setCidr] = useState("");
  const [action, setAction] = useState<RuleAction>(RuleAction.BLOCK);
  const [priority, setPriority] = useState("10");
  const [viaTarget, setViaTarget] = useState("");
  const [region, setRegion] = useState("");
  const [fixed, setFixed] = useState(false);

  const [simResult, setSimResult] = useState<{
    summary: string;
    affected: string[];
  } | null>(null);
  const [saveMsg, setSaveMsg] = useState("");
  const [busy, setBusy] = useState<"sim" | "save" | null>(null);
  const [formError, setFormError] = useState("");

  const [explainDst, setExplainDst] = useState("");
  const [explainApp, setExplainApp] = useState("");
  const [explainResult, setExplainResult] = useState<{
    via: string;
    reason: string;
    rttMs: bigint;
  } | null>(null);
  const [explainError, setExplainError] = useState("");
  const [explainBusy, setExplainBusy] = useState(false);

  const [rollbackVersion, setRollbackVersion] = useState("");
  const [rollbackMsg, setRollbackMsg] = useState("");
  const [rollbackBusy, setRollbackBusy] = useState(false);

  const buildRule = (): Rule | null => {
    if (!app.trim() && !domain.trim() && !cidr.trim()) {
      setFormError("规则至少需要 app、域名或地址段中的一个");
      return null;
    }
    if (action === RuleAction.VIA && !viaTarget.trim()) {
      setFormError("经出口规则需要出口目标（socks5://… 或 exit:<设备名>）");
      return null;
    }
    const prio = Number.parseInt(priority, 10);
    if (Number.isNaN(prio)) {
      setFormError("优先级必须是整数");
      return null;
    }
    setFormError("");
    return new Rule({
      app: app.trim(),
      domain: domain.trim(),
      exact,
      cidr: cidr.trim(),
      action,
      priority: prio,
      viaTarget: action === RuleAction.VIA ? viaTarget.trim() : "",
      region: action === RuleAction.VIA ? region.trim() : "",
      fixed: action === RuleAction.VIA ? fixed : false,
    });
  };

  const onSimulate = async () => {
    const rule = buildRule();
    if (!rule) return;
    setBusy("sim");
    setSaveMsg("");
    try {
      setSimResult(await api.simulate(rule));
    } catch (e) {
      setFormError(errMsg(e));
    } finally {
      setBusy(null);
    }
  };

  const onSave = async () => {
    const rule = buildRule();
    if (!rule) return;
    setBusy("save");
    setSaveMsg("");
    try {
      const version = await api.setRule(rule);
      setSaveMsg(`规则已保存（策略版本 ${version}）`);
      setSimResult(null);
      rulesLoad.retry();
    } catch (e) {
      setFormError(errMsg(e));
    } finally {
      setBusy(null);
    }
  };

  const onExplain = async () => {
    const dst = explainDst.trim();
    if (!dst) {
      setExplainError("请输入要解释的目标");
      return;
    }
    setExplainBusy(true);
    setExplainError("");
    try {
      setExplainResult(await api.explainRoute(dst, explainApp.trim()));
    } catch (e) {
      setExplainError(errMsg(e));
      setExplainResult(null);
    } finally {
      setExplainBusy(false);
    }
  };

  const onRollback = async () => {
    const text = rollbackVersion.trim();
    if (!/^\d+$/.test(text)) {
      setRollbackMsg("版本号须为非负整数（保存规则时返回的策略版本）");
      return;
    }
    setRollbackBusy(true);
    setRollbackMsg("");
    try {
      const now = await api.rollbackPolicy(BigInt(text));
      setRollbackMsg(`已回滚到策略版本 ${now}`);
      rulesLoad.retry();
    } catch (e) {
      setRollbackMsg(errMsg(e));
    } finally {
      setRollbackBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <GlassCard>
        <CardTitle>路由规则</CardTitle>
        <p className="px-5 pb-2 text-sm text-slate-400">
          四层优先级：应用 × 域名/地址段 → 仅应用 → 仅域名/地址段 → 内置默认。同一层内优先级高的先匹配。
        </p>
        {rulesLoad.loading && <Spinner />}
        {rulesLoad.error && (
          <ErrorBox message={rulesLoad.error} onRetry={rulesLoad.retry} />
        )}
        {!rulesLoad.loading && !rulesLoad.error && rules.length === 0 && (
          <EmptyState text="暂无规则" />
        )}
        {!rulesLoad.loading && !rulesLoad.error && rules.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-white/10 text-slate-400">
                  <th className="py-2 pr-3 font-medium">应用</th>
                  <th className="py-2 pr-3 font-medium">域名</th>
                  <th className="py-2 pr-3 font-medium">地址段</th>
                  <th className="py-2 pr-3 font-medium">动作</th>
                  <th className="py-2 pr-3 font-medium">出口</th>
                  <th className="py-2 pr-3 font-medium">优先级</th>
                  <th className="py-2 font-medium" />
                </tr>
              </thead>
              <tbody>
                {rules.map((r, i) => {
                  const d = displayDomain(r);
                  return (
                    <tr
                      key={`${r.app}|${r.domain}|${r.cidr}|${i}`}
                      className="border-b border-white/5 last:border-0"
                    >
                      <td className="py-2 pr-3 text-slate-200">
                        {r.app || "—"}
                      </td>
                      <td className="py-2 pr-3 text-slate-200">
                        {d.text || "—"}
                        {d.exact && (
                          <span className="ml-2">
                            <Chip tone="amber">精确</Chip>
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-slate-200">
                        {r.cidr || "—"}
                      </td>
                      <td className="py-2 pr-3">
                        <Chip tone={actionTone(r.action)}>
                          {actionLabel(r.action)}
                        </Chip>
                      </td>
                      <td className="py-2 pr-3 text-slate-200">
                        {r.viaTarget || "—"}
                        {r.region && (
                          <span className="ml-2 text-slate-400">
                            {r.region}
                            {r.fixed ? " · 固定" : ""}
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-slate-200">
                        {r.priority}
                      </td>
                      <td className="py-2 text-right">
                        {isDefaultRule(r) && (
                          <Chip tone="blue">内置默认</Chip>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </GlassCard>

      <GlassCard>
        <CardTitle>新增 / 替换规则</CardTitle>
        <p className="px-5 pb-2 text-sm text-slate-400">
          同一选择器（应用 + 域名 + 地址段）的规则会被替换，而不是重复添加。保存前先预览影响。
        </p>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="应用（留空 = 全部应用）">
            <input
              className={inputClass}
              value={app}
              onChange={(e) => setApp(e.target.value)}
              placeholder="例如 chrome"
            />
          </Field>
          <Field label="域名（留空 = 不限域名）">
            <input
              className={inputClass}
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="例如 example.com（不填 = 匹配子域名）"
            />
          </Field>
          <Field label="地址段 CIDR（留空 = 不限地址）">
            <input
              className={inputClass}
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              placeholder="例如 10.0.0.0/8"
            />
          </Field>
          <Field label="优先级（数字越大越先匹配）">
            <input
              className={inputClass}
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
              inputMode="numeric"
            />
          </Field>
          {action === RuleAction.VIA && (
            <>
              <Field label="出口目标（socks5://host:port 或 exit:<设备名>）">
                <input
                  className={inputClass}
                  value={viaTarget}
                  onChange={(e) => setViaTarget(e.target.value)}
                  placeholder="例如 socks5://127.0.0.1:11080"
                />
              </Field>
              <Field label="地域约束（留空 = 不限地域）">
                <input
                  className={inputClass}
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  placeholder="例如 cn-east"
                />
              </Field>
            </>
          )}
        </div>
        <div className="mb-4 flex flex-wrap items-center gap-4">
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <input
              type="checkbox"
              checked={exact}
              onChange={(e) => setExact(e.target.checked)}
            />
            精确域名（只匹配该域名本身，不含子域名）
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-300">
            动作
            <select
              className="rounded-xl border border-white/10 bg-black/40 px-3 py-2 text-sm text-slate-100 focus:border-sky-400/60 focus:outline-none"
              value={action}
              onChange={(e) =>
                setAction(Number(e.target.value) as RuleAction)
              }
            >
              <option value={RuleAction.DIRECT}>直连</option>
              <option value={RuleAction.VIA}>经出口</option>
              <option value={RuleAction.BLOCK}>阻断</option>
            </select>
          </label>
          {action === RuleAction.VIA && (
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                checked={fixed}
                onChange={(e) => setFixed(e.target.checked)}
              />
              固定出口（约束不满足即阻断，不漂移到其他出口）
            </label>
          )}
        </div>
        {action === RuleAction.VIA && (
          <p className="mb-4 text-xs text-slate-500">
            exit:&lt;设备名&gt; 需要网内出口转发协议（I5）：引擎能选出该出口，但
            SOCKS5 层在协议落地前会明确拒绝，不会静默直连或漂移。
          </p>
        )}
        {formError && (
          <div className="mb-3">
            <ErrorBox message={formError} />
          </div>
        )}
        {saveMsg && (
          <p className="mb-3 text-sm text-emerald-300">{saveMsg}</p>
        )}
        {simResult && (
          <div className="mb-3 rounded-xl border border-white/10 bg-black/30 px-4 py-3 text-sm">
            <p className="text-slate-200">{simResult.summary}</p>
            {simResult.affected.length > 0 && (
              <ul className="mt-2 list-disc pl-5 text-slate-400">
                {simResult.affected.map((a) => (
                  <li key={a} className="break-all">
                    {a}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        <div className="flex gap-3">
          <GhostButton onClick={onSimulate} disabled={busy !== null}>
            {busy === "sim" ? "模拟中…" : "预览影响"}
          </GhostButton>
          <PrimaryButton onClick={onSave} disabled={busy !== null}>
            {busy === "save" ? "保存中…" : "保存规则"}
          </PrimaryButton>
        </div>
      </GlassCard>

      <GlassCard>
        <CardTitle>解释去向</CardTitle>
        <p className="px-5 pb-2 text-sm text-slate-400">
          输入一个目标，看它走哪条路、为什么——与 CLI 的 nexus route explain 同一套接口、同一结果。填应用时按该应用的规则解释。
        </p>
        <div className="flex gap-3">
          <input
            className={inputClass}
            value={explainDst}
            onChange={(e) => setExplainDst(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void onExplain();
            }}
            placeholder="例如 code-server.xc-pc-linux.internal 或 example.com"
          />
          <input
            className={`${inputClass} w-40 shrink-0`}
            value={explainApp}
            onChange={(e) => setExplainApp(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void onExplain();
            }}
            placeholder="应用（可选）"
          />
          <PrimaryButton onClick={onExplain} disabled={explainBusy}>
            {explainBusy ? "解释中…" : "解释"}
          </PrimaryButton>
        </div>
        {explainError && (
          <div className="mt-3">
            <ErrorBox message={explainError} />
          </div>
        )}
        {explainResult && (
          <div className="mt-3 rounded-xl border border-white/10 bg-black/30 px-4 py-3 text-sm">
            <p>
              <span className="text-slate-400">去向：</span>
              <span className="ml-2">
                <Chip
                  tone={
                    explainResult.via === "blocked"
                      ? "red"
                      : explainResult.via === "via"
                        ? "blue"
                        : "green"
                  }
                >
                  {explainResult.via}
                </Chip>
              </span>
              {explainResult.rttMs > 0n && (
                <span className="ml-3 text-slate-400">
                  RTT {explainResult.rttMs.toString()} ms
                </span>
              )}
            </p>
            <p className="mt-2 text-slate-300">{explainResult.reason}</p>
          </div>
        )}
      </GlassCard>

      <GlassCard>
        <CardTitle>回滚策略</CardTitle>
        <p className="px-5 pb-2 text-sm text-slate-400">
          恢复到某次保存规则时返回的策略版本；daemon 会用该版本的规则重载入口。
        </p>
        <div className="flex gap-3 px-5 pb-5">
          <input
            className={inputClass}
            value={rollbackVersion}
            onChange={(e) => setRollbackVersion(e.target.value)}
            inputMode="numeric"
            placeholder="策略版本号"
          />
          <PrimaryButton onClick={onRollback} disabled={rollbackBusy}>
            {rollbackBusy ? "回滚中…" : "回滚"}
          </PrimaryButton>
        </div>
        {rollbackMsg && (
          <p className="px-5 pb-4 text-sm text-slate-300">{rollbackMsg}</p>
        )}
      </GlassCard>
    </div>
  );
}
