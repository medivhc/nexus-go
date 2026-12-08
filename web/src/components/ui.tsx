import { useEffect, useState, type ReactNode } from "react";

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Per-card load state: a failed card shows its own error + retry and never
 *  takes the rest of the page down (DESIGN M10: single-card failure isolation). */
export function useLoad<T>(
  fn: () => Promise<T>,
  deps: unknown[],
): { data: T | undefined; error: string | undefined; loading: boolean; retry: () => void } {
  const [tick, setTick] = useState(0);
  const [state, setState] = useState<{
    data: T | undefined;
    error: string | undefined;
    loading: boolean;
  }>({ data: undefined, error: undefined, loading: true });
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true, error: undefined }));
    fn()
      .then((data) => {
        if (alive) setState({ data, error: undefined, loading: false });
      })
      .catch((e: unknown) => {
        if (alive) setState((s) => ({ ...s, error: errMsg(e), loading: false }));
      });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { ...state, retry: () => setTick((t) => t + 1) };
}

export function GlassCard({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-2xl border border-white/10 bg-white/[0.03] shadow-[0_8px_30px_rgba(0,0,0,0.35)] backdrop-blur-xl ${className}`}
    >
      {children}
    </section>
  );
}

export function CardTitle({
  children,
  right,
}: {
  children: ReactNode;
  right?: ReactNode;
}) {
  return (
    <div className="flex items-center justify-between px-5 pt-4 pb-2">
      <h2 className="text-[17px] font-semibold text-slate-100">{children}</h2>
      {right}
    </div>
  );
}

const DOT_COLORS: Record<string, string> = {
  green: "bg-emerald-400",
  amber: "bg-amber-400",
  red: "bg-red-400",
  gray: "bg-slate-500",
  blue: "bg-sky-400",
};

const TEXT_COLORS: Record<string, string> = {
  green: "text-emerald-300",
  amber: "text-amber-300",
  red: "text-red-300",
  gray: "text-slate-400",
  blue: "text-sky-300",
};

/** Status is always colour + text (never colour alone). */
export function StatusDot({
  tone,
  label,
  className = "",
}: {
  tone: keyof typeof DOT_COLORS;
  label: string;
  className?: string;
}) {
  return (
    <span className={`inline-flex items-center gap-1.5 ${TEXT_COLORS[tone]} ${className}`}>
      <span className={`inline-block h-2 w-2 rounded-full ${DOT_COLORS[tone]}`} />
      <span className="text-[13px]">{label}</span>
    </span>
  );
}

export function Chip({
  children,
  tone = "gray",
}: {
  children: ReactNode;
  tone?: keyof typeof DOT_COLORS;
}) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs ${
        tone === "green"
          ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
          : tone === "amber"
            ? "border-amber-400/30 bg-amber-400/10 text-amber-300"
            : tone === "red"
              ? "border-red-400/30 bg-red-400/10 text-red-300"
              : tone === "blue"
                ? "border-sky-400/30 bg-sky-400/10 text-sky-300"
                : "border-white/15 bg-white/5 text-slate-300"
      }`}
    >
      {children}
    </span>
  );
}

export function Spinner() {
  return (
    <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-slate-500 border-t-sky-400" />
  );
}

export function ErrorBox({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-400/30 bg-amber-400/5 px-4 py-3">
      <p className="text-sm text-amber-200">加载失败：{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="shrink-0 rounded-lg border border-white/15 bg-white/5 px-3 py-1 text-sm text-slate-200 hover:bg-white/10"
        >
          点击重试
        </button>
      )}
    </div>
  );
}

export function EmptyState({ text }: { text: string }) {
  return (
    <div className="px-5 py-8 text-center text-sm text-slate-400">{text}</div>
  );
}

export function PrimaryButton({
  children,
  onClick,
  disabled,
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      title={title}
      className="rounded-xl bg-sky-400 px-4 py-2 text-sm font-semibold text-slate-950 shadow-[0_0_24px_rgba(56,189,248,0.35)] hover:bg-sky-300 disabled:cursor-not-allowed disabled:opacity-40 disabled:shadow-none"
    >
      {children}
    </button>
  );
}

export function GhostButton({
  children,
  onClick,
  disabled,
  title,
  danger,
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  title?: string;
  danger?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      title={title}
      className={`rounded-lg border px-3 py-1.5 text-sm hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-40 ${
        danger
          ? "border-red-400/30 bg-red-400/5 text-red-300"
          : "border-white/15 bg-white/5 text-slate-200"
      }`}
    >
      {children}
    </button>
  );
}

export function Modal({
  title,
  children,
  onClose,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-white/10 bg-[#0b1220] p-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-lg font-semibold text-slate-100">{title}</h3>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg px-2 py-1 text-slate-400 hover:bg-white/10 hover:text-slate-200"
            aria-label="关闭"
          >
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function Field({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <label className="mb-3 block">
      <span className="mb-1 block text-sm text-slate-300">{label}</span>
      {children}
    </label>
  );
}

export const inputClass =
  "w-full rounded-xl border border-white/10 bg-black/40 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400/60 focus:outline-none";
