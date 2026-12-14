import { RotateCcw, X } from "lucide-react";
import { useEffect, useState } from "react";
import { sourceLabel } from "../format";
import { activeFilters, clearedFilters, SEVERITIES } from "../filters";
import type { Category, Facets, Filters } from "../types";

interface Props {
  open: boolean;
  onClose: () => void;
  f: Filters;
  update: (patch: Partial<Filters>) => void;
  facets: Facets | null;
  tags: { tag: string; n: number }[];
  /** Number of items currently shown, for the footer button. */
  count: string;
}

const CATEGORY_LABEL: Record<Category, string> = {
  cve: "CVE & Advisory",
  news: "Berita",
  event: "Event & CTF",
  biz: "Bisnis",
  bounty: "Bug Bounty",
  job: "Lowongan",
};

const DAY_PRESETS = [
  { v: 1, label: "24 jam" },
  { v: 3, label: "3 hari" },
  { v: 7, label: "7 hari" },
  { v: 30, label: "30 hari" },
  { v: 90, label: "90 hari" },
];
const CVSS_PRESETS = [
  { min: 0, label: "Semua" },
  { min: 4, label: "≥ 4" },
  { min: 7, label: "≥ 7" },
  { min: 9, label: "≥ 9" },
];
const EPSS_PRESETS = [
  { v: 0, label: "Semua" },
  { v: 0.01, label: "≥ 1%" },
  { v: 0.1, label: "≥ 10%" },
  { v: 0.5, label: "≥ 50%" },
  { v: 0.9, label: "≥ 90%" },
];

function Pill({ on, onClick, children, tone }: { on: boolean; onClick: () => void; children: React.ReactNode; tone?: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={on}
      className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
        on ? (tone ?? "border-cyan-500 bg-cyan-500/15 text-cyan-200") : "border-slate-700 text-slate-400 hover:text-slate-200"
      }`}
    >
      {children}
    </button>
  );
}

function Section({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section className="border-b border-slate-800/80 py-4 last:border-0">
      <h3 className="text-sm font-medium text-slate-200">{title}</h3>
      {hint && <p className="mt-0.5 text-xs text-slate-500">{hint}</p>}
      <div className="mt-2.5">{children}</div>
    </section>
  );
}

/** Number input that only commits on blur/Enter, so typing "7.5" doesn't fire a request for "7" first. */
function NumField({ value, onCommit, min, max, step, label, suffix }: { value: number; onCommit: (v: number) => void; min: number; max: number; step: number; label: string; suffix?: string }) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  const commit = () => {
    const n = Number(text.replace(",", "."));
    if (text.trim() === "" || !Number.isFinite(n)) return setText(String(value));
    const v = Math.min(Math.max(n, min), max);
    setText(String(v));
    if (v !== value) onCommit(v);
  };
  return (
    <label className="flex items-center gap-1.5 text-xs text-slate-400">
      {label}
      <input
        inputMode="decimal"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => e.key === "Enter" && commit()}
        className="w-16 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-100 outline-none focus:border-cyan-500"
      />
      {suffix}
    </label>
  );
}

export function FilterSheet({ open, onClose, f, update, facets, tags, count }: Props) {
  const [tagInput, setTagInput] = useState("");
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const toggleIn = <T,>(xs: T[], x: T) => (xs.includes(x) ? xs.filter((y) => y !== x) : [...xs, x]);
  const active = activeFilters(f, sourceLabel).length;
  const custom = !!(f.from || f.to);

  // Group sources by category; on a category tab only that category's sources make sense.
  const groups = new Map<Category, { source: string; n: number }[]>();
  for (const s of facets?.sources ?? []) {
    if (f.tab !== "all" && f.tab !== "bookmarks" && s.category !== f.tab) continue;
    const g = groups.get(s.category) ?? [];
    const prev = g.find((x) => x.source === s.source);
    if (prev) prev.n += s.n;
    else g.push({ source: s.source, n: s.n });
    groups.set(s.category, g);
  }
  // Keep already-selected sources visible even if they fell out of the facet list.
  const listed = new Set([...groups.values()].flat().map((s) => s.source));
  const orphanSources = f.sources.filter((s) => !listed.has(s));

  const tagOptions = [...new Set([...f.tags, ...tags.map((t) => t.tag)])];
  const addTag = (e: React.FormEvent) => {
    e.preventDefault();
    const t = tagInput.trim().replace(/^#/, "").toLowerCase();
    if (t && !f.tags.includes(t)) update({ tags: [...f.tags, t] });
    setTagInput("");
  };

  return (
    <div className="fixed inset-0 z-40 flex items-end bg-black/60 backdrop-blur-sm sm:items-stretch sm:justify-end" onClick={onClose}>
      <aside
        role="dialog"
        aria-label="Filter"
        className="flex max-h-[88dvh] w-full flex-col rounded-t-2xl border-t border-slate-800 bg-[#0d1526] sm:h-full sm:max-h-none sm:max-w-md sm:rounded-none sm:border-t-0 sm:border-l"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-slate-800 px-5 py-3.5">
          <h2 className="text-lg font-semibold">Filter</h2>
          {active > 0 && <span className="rounded-full bg-cyan-500/20 px-2 text-xs text-cyan-200">{active} aktif</span>}
          <button
            onClick={() => update(clearedFilters(f))}
            disabled={!active && !custom}
            className="ml-auto inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-100 disabled:opacity-40"
          >
            <RotateCcw className="size-3.5" /> Reset
          </button>
          <button onClick={onClose} className="rounded-md p-1.5 hover:bg-slate-800" aria-label="Tutup">
            <X className="size-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-5">
          <Section title="Status">
            <div className="flex flex-wrap gap-2">
              <Pill on={f.critical} onClick={() => update({ critical: !f.critical })} tone="border-red-500 bg-red-500/15 text-red-200">
                🔴 Kritis
              </Pill>
              <Pill on={f.kev} onClick={() => update({ kev: !f.kev })} tone="border-red-500 bg-red-500/15 text-red-200">
                CISA KEV
              </Pill>
              <Pill on={f.exploit} onClick={() => update({ exploit: !f.exploit })} tone="border-orange-500 bg-orange-500/15 text-orange-200">
                Ada exploit
              </Pill>
              <Pill on={f.watch} onClick={() => update({ watch: !f.watch })}>★ Watchlist</Pill>
              <Pill on={f.unread} onClick={() => update({ unread: !f.unread })}>Belum dibaca</Pill>
            </div>
          </Section>

          <Section title="Severity" hint="Untuk CVE & advisory. GHSA “moderate” dihitung sebagai Medium.">
            <div className="flex flex-wrap gap-2">
              {SEVERITIES.map((s) => (
                <Pill key={s.key} on={f.severity.includes(s.key)} tone={s.tone} onClick={() => update({ severity: toggleIn(f.severity, s.key) })}>
                  {s.label}
                </Pill>
              ))}
            </div>
          </Section>

          <Section title="Skor CVSS" hint="Item tanpa skor CVSS ikut tersaring keluar kalau rentang ini dipakai.">
            <div className="flex flex-wrap gap-2">
              {CVSS_PRESETS.map((p) => (
                <Pill key={p.min} on={f.cvssMin === p.min && f.cvssMax === 10} onClick={() => update({ cvssMin: p.min, cvssMax: 10 })}>
                  {p.label}
                </Pill>
              ))}
            </div>
            <div className="mt-3 flex items-center gap-3">
              <NumField label="Dari" value={f.cvssMin} min={0} max={10} step={0.1} onCommit={(v) => update({ cvssMin: v, cvssMax: Math.max(v, f.cvssMax) })} />
              <NumField label="sampai" value={f.cvssMax} min={0} max={10} step={0.1} onCommit={(v) => update({ cvssMax: v, cvssMin: Math.min(v, f.cvssMin) })} />
            </div>
          </Section>

          <Section title="EPSS" hint="Peluang CVE dieksploitasi dalam 30 hari ke depan (FIRST.org).">
            <div className="flex flex-wrap gap-2">
              {EPSS_PRESETS.map((p) => (
                <Pill key={p.v} on={f.epssMin === p.v} onClick={() => update({ epssMin: p.v })}>
                  {p.label}
                </Pill>
              ))}
            </div>
            <div className="mt-3">
              <NumField
                label="Minimal"
                suffix="%"
                value={+(f.epssMin * 100).toFixed(2)}
                min={0}
                max={100}
                step={0.1}
                onCommit={(v) => update({ epssMin: v / 100 })}
              />
            </div>
          </Section>

          {f.tab !== "event" && f.tab !== "bookmarks" && (
            <Section title="Tanggal terbit" hint="Rentang custom memakai tanggal WIB dan menggantikan preset.">
              <div className="flex flex-wrap gap-2">
                {DAY_PRESETS.map((p) => (
                  <Pill key={p.v} on={!custom && f.days === p.v} onClick={() => update({ days: p.v, from: "", to: "" })}>
                    {p.label}
                  </Pill>
                ))}
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <input
                  type="date"
                  value={f.from}
                  max={f.to || undefined}
                  onChange={(e) => update({ from: e.target.value })}
                  aria-label="Dari tanggal"
                  className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-100"
                />
                <span>sampai</span>
                <input
                  type="date"
                  value={f.to}
                  min={f.from || undefined}
                  onChange={(e) => update({ to: e.target.value })}
                  aria-label="Sampai tanggal"
                  className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-100"
                />
              </div>
            </Section>
          )}

          <Section title="Sumber" hint={f.sources.length ? `${f.sources.length} dipilih` : "Kosong berarti semua sumber."}>
            <div className="space-y-3">
              {[...groups.entries()].map(([cat, list]) => (
                <div key={cat}>
                  {groups.size > 1 && <p className="mb-1.5 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">{CATEGORY_LABEL[cat] ?? cat}</p>}
                  <div className="flex flex-wrap gap-1.5">
                    {list.map((s) => (
                      <Pill key={s.source} on={f.sources.includes(s.source)} onClick={() => update({ sources: toggleIn(f.sources, s.source) })}>
                        {sourceLabel(s.source)} <span className="text-slate-500">{s.n}</span>
                      </Pill>
                    ))}
                  </div>
                </div>
              ))}
              {orphanSources.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {orphanSources.map((s) => (
                    <Pill key={s} on onClick={() => update({ sources: toggleIn(f.sources, s) })}>
                      {sourceLabel(s)}
                    </Pill>
                  ))}
                </div>
              )}
              {!facets && <p className="text-xs text-slate-500">Memuat daftar sumber…</p>}
            </div>
          </Section>

          <Section title="Tag" hint="Cocok dengan salah satu tag yang dipilih.">
            <form onSubmit={addTag} className="mb-2.5 flex gap-2">
              <input
                value={tagInput}
                onChange={(e) => setTagInput(e.target.value)}
                placeholder="Tambah tag, mis. rce, cwe-79"
                maxLength={60}
                className="min-w-0 flex-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm outline-none focus:border-cyan-500"
              />
              <button className="rounded-md border border-slate-700 px-3 text-sm hover:bg-slate-800">Tambah</button>
            </form>
            <div className="flex flex-wrap gap-1.5">
              {tagOptions.map((t) => (
                <Pill key={t} on={f.tags.includes(t)} onClick={() => update({ tags: toggleIn(f.tags, t) })}>
                  #{t}
                </Pill>
              ))}
            </div>
          </Section>
        </div>

        <div className="border-t border-slate-800 p-3 pb-[max(0.75rem,env(safe-area-inset-bottom))]">
          <button onClick={onClose} className="w-full rounded-lg bg-cyan-600 py-2.5 text-sm font-medium text-white hover:bg-cyan-500">
            Tampilkan {count} item
          </button>
        </div>
      </aside>
    </div>
  );
}
