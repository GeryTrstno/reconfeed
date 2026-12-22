// Small charts for the trends page. Sizes and colours are SVG attributes: the page's CSP does not allow inline styles.
import { useState } from "react";

/** Validated against the card colour: lightness, chroma and contrast for a dark surface. */
const ACCENT = "#0ea5c6";
const CONTEXT = "#64748b";

interface ColumnsProps {
  values: readonly number[];
  /** What each column stands for, for the tooltip: "15 sampai 21 Des". */
  labels: readonly string[];
  /** Average to compare the last column with. */
  average: number;
  /** Describes the chart to a screen reader. */
  summary: string;
}

const HEIGHT = 72;

/** One series over time; the current period stands out, the rest is context. */
export function Columns({ values, labels, average, summary }: ColumnsProps) {
  const [active, setActive] = useState<number | null>(null);
  const max = Math.max(1, ...values);
  const slot = 100 / values.length;
  const last = values.length - 1;
  const y = (v: number) => HEIGHT - Math.round((v / max) * (HEIGHT - 4));
  const move = (e: React.KeyboardEvent) => {
    const step = e.key === "ArrowLeft" ? -1 : e.key === "ArrowRight" ? 1 : 0;
    if (!step) return;
    e.preventDefault();
    setActive((i) => Math.min(Math.max((i ?? last) + step, 0), last));
  };
  return (
    <div className="relative" tabIndex={0} role="group" aria-label={`${summary} Panah kiri dan kanan membacakan tiap minggu.`} onKeyDown={move} onFocus={() => setActive(last)} onBlur={() => setActive(null)} onPointerLeave={() => setActive(null)}>
      <svg width="100%" height={HEIGHT} role="img" aria-label={summary} className="block overflow-hidden">
        {values.map((v, i) => (
          // The round corners at the bottom fall outside the picture: square at the baseline.
          <rect
            key={labels[i]}
            x={`${i * slot + slot * 0.08}%`}
            width={`${slot * 0.84}%`}
            y={y(v)}
            height={HEIGHT - y(v) + 6}
            rx={2.5}
            fill={i === last ? ACCENT : CONTEXT}
            opacity={active === null || active === i ? 1 : 0.45}
          />
        ))}
        {average > 0 && <line x1="0" x2="100%" y1={y(average)} y2={y(average)} stroke="#94a3b8" strokeWidth={1.5} strokeDasharray="6 4" opacity={0.7} />}
        {/* Hit areas over the full height, wider than the columns. */}
        {values.map((_, i) => (
          <rect key={labels[i]} x={`${i * slot}%`} width={`${slot}%`} y={0} height={HEIGHT} fill="transparent" onPointerEnter={() => setActive(i)} onPointerDown={() => setActive(i)} />
        ))}
        <line x1="0" x2="100%" y1={HEIGHT - 0.5} y2={HEIGHT - 0.5} stroke="#334155" />
      </svg>
      {active !== null && (
        <div role="status" className={`pointer-events-none absolute -top-9 z-10 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs whitespace-nowrap shadow-lg ${active > last / 2 ? "right-0" : "left-0"}`}>
          <span className="font-semibold text-slate-100">{values[active]}</span>
          <span className="ml-1.5 text-slate-400">{labels[active]}</span>
        </div>
      )}
    </div>
  );
}

/** The shape of the last weeks inside a table row; the numbers stand next to it. */
export function Spark({ values, label }: { values: readonly number[]; label: string }) {
  const max = Math.max(1, ...values);
  const w = 7;
  return (
    <svg width={values.length * (w + 2) - 2} height={22} role="img" aria-label={label} className="shrink-0">
      <title>{label}</title>
      {values.map((v, i) => {
        const h = v ? Math.max(2, Math.round((v / max) * 20)) : 1;
        return <rect key={i} x={i * (w + 2)} y={22 - h} width={w} height={h + 3} rx={1.5} fill={i === values.length - 1 ? ACCENT : CONTEXT} />;
      })}
    </svg>
  );
}

export interface BarRow {
  key: string;
  label: string;
  value: number;
  /** Extra line for the tooltip. */
  hint?: string;
  onClick?: () => void;
}

/** Names by size, largest first. */
export function RankedBars({ rows }: { rows: readonly BarRow[] }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="space-y-0.5">
      {rows.map((r) => (
        <li key={r.key}>
          <button onClick={r.onClick} title={r.hint} className="group grid w-full grid-cols-[minmax(0,9rem)_minmax(0,1fr)_2.5rem] items-center gap-3 rounded-md px-2 py-1.5 text-left text-sm hover:bg-slate-800/60">
            <span className="truncate text-slate-300 group-hover:text-slate-100">{r.label}</span>
            <svg width="100%" height={10} aria-hidden className="block">
              <rect x={-4} y={0} width={`${(r.value / max) * 100}%`} height={10} rx={4} fill={ACCENT} transform="translate(2)" />
            </svg>
            <span className="text-right font-medium text-slate-200 tabular-nums">{r.value}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}
