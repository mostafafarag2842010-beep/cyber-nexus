import type { ReactNode } from "react";
import { useEffect } from "react";
import { AlertTriangle, CheckCircle2, Info, Loader2, X } from "lucide-react";
import type { Severity } from "../lib/types";

const SEVERITY_STYLE: Record<string, string> = {
  critical: "bg-rose-500/12 text-rose-300 border-rose-500/35",
  high: "bg-orange-500/12 text-orange-300 border-orange-500/35",
  medium: "bg-amber-500/12 text-amber-300 border-amber-500/35",
  low: "bg-emerald-500/12 text-emerald-300 border-emerald-500/35",
  info: "bg-slate-500/12 text-slate-300 border-slate-500/35",
};

const SEVERITY_LABEL: Record<string, string> = {
  critical: "حرج",
  high: "عالي",
  medium: "متوسط",
  low: "منخفض",
  info: "معلومة",
};

export function SeverityBadge({ severity, score }: { severity: Severity | string; score?: number }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
        SEVERITY_STYLE[severity] ?? SEVERITY_STYLE.info
      }`}
    >
      {SEVERITY_LABEL[severity] ?? severity}
      {typeof score === "number" && score > 0 ? <span className="mono opacity-80">{score.toFixed(1)}</span> : null}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const map: Record<string, string> = {
    completed: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
    running: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10",
    queued: "text-slate-300 border-slate-500/40 bg-slate-500/10",
    failed: "text-rose-300 border-rose-500/40 bg-rose-500/10",
    cancelled: "text-slate-400 border-slate-600/40 bg-slate-600/10",
    approved: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
    active: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
    pending_approval: "text-amber-300 border-amber-500/40 bg-amber-500/10",
    draft: "text-slate-300 border-slate-500/40 bg-slate-500/10",
    open: "text-rose-300 border-rose-500/40 bg-rose-500/10",
    fixed: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  };
  return (
    <span className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${map[status] ?? map.queued}`}>
      {status}
    </span>
  );
}

export function Card({
  title,
  subtitle,
  actions,
  children,
  className = "",
  tone = "default",
}: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  tone?: "default" | "danger" | "accent";
}) {
  const border = tone === "danger" ? "border-rose-500/30" : tone === "accent" ? "border-cyan-500/25" : "border-line";
  return (
    <section className={`card ${border} ${className}`}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-3 border-b border-line/70 px-4 py-3">
          <div>
            {title && <h2 className="text-sm font-semibold text-slate-100">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
          </div>
          {actions}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Stat({
  label,
  value,
  hint,
  tone = "accent",
  icon,
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: "accent" | "danger" | "warn" | "ok" | "muted";
  icon?: ReactNode;
}) {
  const colors: Record<string, string> = {
    accent: "text-cyan-300",
    danger: "text-rose-400",
    warn: "text-amber-300",
    ok: "text-emerald-300",
    muted: "text-slate-300",
  };
  return (
    <div className="card px-4 py-3">
      <div className="flex items-center justify-between">
        <span className="text-[11px] uppercase tracking-wide text-muted">{label}</span>
        <span className={colors[tone]}>{icon}</span>
      </div>
      <div className={`mt-1 text-2xl font-bold mono ${colors[tone]}`}>{value}</div>
      {hint && <div className="mt-0.5 text-[11px] text-muted">{hint}</div>}
    </div>
  );
}

export function Button({
  children,
  onClick,
  type = "button",
  variant = "primary",
  size = "md",
  disabled,
  loading,
  className = "",
}: {
  children: ReactNode;
  onClick?: () => void;
  type?: "button" | "submit";
  variant?: "primary" | "ghost" | "danger" | "subtle";
  size?: "sm" | "md";
  disabled?: boolean;
  loading?: boolean;
  className?: string;
}) {
  const variants: Record<string, string> = {
    primary: "bg-cyan-500/15 text-cyan-200 border border-cyan-400/40 hover:bg-cyan-500/25",
    ghost: "bg-transparent text-slate-300 border border-line hover:bg-white/5",
    danger: "bg-rose-500/15 text-rose-200 border border-rose-400/40 hover:bg-rose-500/25",
    subtle: "bg-white/5 text-slate-200 border border-line hover:bg-white/10",
  };
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center gap-2 rounded-lg font-medium ${
        size === "sm" ? "px-2.5 py-1.5 text-xs" : "px-3.5 py-2 text-sm"
      } ${variants[variant]} disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
    >
      {loading && <Loader2 size={14} className="animate-spin" />}
      {children}
    </button>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <div>
      <label>{label}</label>
      {children}
      {hint && <p className="mt-1 text-[11px] text-muted">{hint}</p>}
    </div>
  );
}

export function Progress({ value, tone = "accent" }: { value: number; tone?: "accent" | "danger" | "ok" }) {
  const colors = { accent: "bg-cyan-400", danger: "bg-rose-400", ok: "bg-emerald-400" };
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/5">
      <div className={`h-full rounded-full ${colors[tone]} transition-all`} style={{ width: `${Math.min(100, value)}%` }} />
    </div>
  );
}

export function Empty({ title, hint, icon }: { title: string; hint?: string; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
      <div className="text-muted">{icon ?? <Info size={22} />}</div>
      <p className="text-sm text-slate-300">{title}</p>
      {hint && <p className="max-w-md text-xs text-muted">{hint}</p>}
    </div>
  );
}

export function Toast({
  message,
  tone = "ok",
  onClose,
}: {
  message: string;
  tone?: "ok" | "error";
  onClose: () => void;
}) {
  useEffect(() => {
    const timer = setTimeout(onClose, 6000);
    return () => clearTimeout(timer);
  }, [onClose, message]);
  return (
    <div
      className={`fixed bottom-5 left-5 z-50 flex max-w-md items-start gap-2 rounded-lg border px-3.5 py-2.5 text-sm shadow-lg ${
        tone === "ok"
          ? "border-emerald-500/40 bg-emerald-950/90 text-emerald-200"
          : "border-rose-500/40 bg-rose-950/90 text-rose-200"
      }`}
    >
      {tone === "ok" ? <CheckCircle2 size={16} className="mt-0.5" /> : <AlertTriangle size={16} className="mt-0.5" />}
      <span className="flex-1">{message}</span>
      <button onClick={onClose} className="opacity-60 hover:opacity-100">
        <X size={14} />
      </button>
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
  wide,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <div className="fixed inset-0 z-40 flex items-start justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-sm">
      <div className={`card my-6 w-full ${wide ? "max-w-4xl" : "max-w-xl"}`}>
        <header className="flex items-center justify-between border-b border-line px-4 py-3">
          <h3 className="text-sm font-semibold">{title}</h3>
          <button onClick={onClose} className="text-muted hover:text-slate-200">
            <X size={16} />
          </button>
        </header>
        <div className="max-h-[75vh] overflow-y-auto p-4">{children}</div>
      </div>
    </div>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-sm text-muted">
      <Loader2 size={16} className="animate-spin" />
      {label ?? "جارٍ التحميل…"}
    </div>
  );
}

export function KeyValue({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
      {rows.map(([key, value]) => (
        <div key={key} className="flex flex-col gap-0.5">
          <dt className="text-muted">{key}</dt>
          <dd className="text-slate-200">{value}</dd>
        </div>
      ))}
    </dl>
  );
}
