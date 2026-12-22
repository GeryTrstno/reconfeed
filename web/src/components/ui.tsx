// Small pieces shared by the pages.
import { Check, Copy } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

/** Copies a text and shows for a moment that it worked. */
export function CopyButton({ text, label, children, className = "" }: { text: string | (() => string); label: string; children?: ReactNode; className?: string }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), 1600);
    return () => clearTimeout(t);
  }, [state]);
  const copy = () =>
    navigator.clipboard
      .writeText(typeof text === "function" ? text() : text)
      .then(() => setState("done"), () => setState("failed"));
  const Icon = state === "done" ? Check : Copy;
  return (
    <button
      type="button"
      onClick={copy}
      title={label}
      aria-label={children ? undefined : state === "done" ? "Tersalin" : label}
      className={`inline-flex shrink-0 items-center gap-1.5 transition ${state === "done" ? "text-emerald-300" : ""} ${className}`}
    >
      <Icon className="size-3.5" aria-hidden />
      {children && <span>{state === "done" ? "Tersalin" : state === "failed" ? "Gagal menyalin" : children}</span>}
    </button>
  );
}

/** One command line, ready to copy. */
export function Command({ text, prompt = "$" }: { text: string; prompt?: string }) {
  return (
    <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-black/30 py-1 pr-1 pl-2.5 font-mono text-xs text-slate-200">
      <span className="shrink-0 text-slate-600 select-none" aria-hidden>{prompt}</span>
      <code className="scrollbar-none min-w-0 flex-1 overflow-x-auto py-1 whitespace-nowrap">{text}</code>
      <CopyButton text={text} label="Salin perintah" className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100" />
    </div>
  );
}

/** Heading of a page outside the feed. */
export function PageTitle({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end gap-x-4 gap-y-3 pt-4 pb-4 lg:pt-7">
      <div className="min-w-0 flex-1 basis-80">
        <h2 className="text-xl font-semibold text-slate-100">{title}</h2>
        {children && <p className="mt-1 max-w-3xl text-sm text-slate-400">{children}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export const btn = "inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-200 transition hover:bg-slate-800 disabled:opacity-40";
export const btnPrimary = "inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-2 text-sm font-medium text-white transition hover:bg-cyan-500 disabled:opacity-40";

/** On/off choice in a row of filters. */
export function Pill({ on, onClick, children, tone }: { on: boolean; onClick: () => void; children: ReactNode; tone?: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={on}
      className={`shrink-0 rounded-full border px-3 py-1 text-xs font-medium transition ${
        on ? (tone ?? "border-cyan-500 bg-cyan-500/15 text-cyan-200") : "border-slate-700 text-slate-400 hover:text-slate-200"
      }`}
    >
      {children}
    </button>
  );
}

/** The switch used in lists: alert on or off, with a word next to it. */
export function Switch({ on, onChange, label, disabled }: { on: boolean; onChange: (on: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      disabled={disabled}
      onClick={() => onChange(!on)}
      className="inline-flex items-center gap-2 text-sm text-slate-300 hover:text-slate-100 disabled:opacity-40"
    >
      <span className={`flex h-4 w-7 shrink-0 items-center rounded-full p-0.5 transition ${on ? "bg-cyan-500" : "bg-slate-700"}`} aria-hidden>
        <span className={`size-3 rounded-full bg-white transition ${on ? "translate-x-3" : ""}`} />
      </span>
      {label}
    </button>
  );
}
