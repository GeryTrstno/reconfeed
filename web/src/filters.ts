import type { Filters, Severity } from "./types";

export const SEVERITIES: { key: Severity; label: string; tone: string }[] = [
  { key: "critical", label: "Critical", tone: "border-red-500 bg-red-500/15 text-red-200" },
  { key: "high", label: "High", tone: "border-orange-500 bg-orange-500/15 text-orange-200" },
  { key: "medium", label: "Medium", tone: "border-yellow-500 bg-yellow-500/15 text-yellow-200" },
  { key: "low", label: "Low", tone: "border-emerald-500 bg-emerald-500/15 text-emerald-200" },
];

/** Every tab the URL hash can name; the sidebar shows them in its own order. */
export const TAB_KEYS: readonly Filters["tab"][] = ["all", "cve", "news", "event", "biz", "bounty", "job", "bookmarks"];

export const DEFAULT_FILTERS: Filters = {
  tab: "all",
  q: "",
  tags: [],
  sources: [],
  severity: [],
  cvssMin: 0,
  cvssMax: 10,
  epssMin: 0,
  kev: false,
  exploit: false,
  critical: false,
  watch: false,
  escalated: false,
  unread: false,
  sort: "recent",
  days: 7,
  from: "",
  to: "",
};

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const splitList = (v: string | null) => (v ? v.split(",").map((s) => s.trim()).filter(Boolean) : []);
const numIn = (v: string | null, lo: number, hi: number, dflt: number) => {
  const n = v == null || v === "" ? NaN : Number(v);
  return Number.isFinite(n) ? Math.min(Math.max(n, lo), hi) : dflt;
};

/** Parse filters from the URL hash. Accepts the old single `tag=` form too. */
export function parseFilters(hash: string, tabs: readonly string[]): Filters {
  const p = new URLSearchParams(hash.replace(/^#/, ""));
  const D = DEFAULT_FILTERS;
  const tab = p.get("tab");
  return {
    tab: (tab && tabs.includes(tab) ? tab : "all") as Filters["tab"],
    q: p.get("q") ?? "",
    tags: splitList(p.get("tags") ?? p.get("tag")).map((t) => t.toLowerCase()),
    sources: splitList(p.get("sources")),
    severity: splitList(p.get("severity")).filter((s): s is Severity => SEVERITIES.some((x) => x.key === s)),
    cvssMin: numIn(p.get("cvssMin"), 0, 10, D.cvssMin),
    cvssMax: numIn(p.get("cvssMax"), 0, 10, D.cvssMax),
    epssMin: numIn(p.get("epssMin"), 0, 1, D.epssMin),
    kev: p.get("kev") === "1",
    exploit: p.get("exploit") === "1",
    critical: p.get("critical") === "1",
    watch: p.get("watch") === "1",
    escalated: p.get("escalated") === "1",
    unread: p.get("unread") === "1",
    sort: p.get("sort") === "priority" ? "priority" : "recent",
    days: numIn(p.get("days"), 1, 365, D.days),
    from: DATE_RE.test(p.get("from") ?? "") ? p.get("from")! : "",
    to: DATE_RE.test(p.get("to") ?? "") ? p.get("to")! : "",
  };
}

/** Serialise only what differs from the defaults, so a clean view has a clean URL. */
export function serializeFilters(f: Filters): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) {
    const d = (DEFAULT_FILTERS as any)[k];
    if (Array.isArray(v)) {
      if (v.length) p.set(k, v.join(","));
    } else if (v !== d) {
      p.set(k, typeof v === "boolean" ? "1" : String(v));
    }
  }
  return p.toString();
}

/** Query string for GET /api/items. */
export function itemsParams(f: Filters, offset = 0): string {
  const p = new URLSearchParams();
  if (f.tab === "bookmarks") p.set("bookmarked", "1");
  else if (f.tab !== "all") p.set("category", f.tab);
  if (f.q) p.set("q", f.q);
  if (f.tags.length) p.set("tag", f.tags.join(","));
  if (f.sources.length) p.set("source", f.sources.join(","));
  if (f.severity.length) p.set("severity", f.severity.join(","));
  if (f.cvssMin > 0) p.set("cvss_min", String(f.cvssMin));
  if (f.cvssMax < 10) p.set("cvss_max", String(f.cvssMax));
  if (f.epssMin > 0) p.set("epss_min", String(f.epssMin));
  if (f.kev) p.set("kev", "1");
  if (f.exploit) p.set("exploit", "1");
  if (f.critical) p.set("critical", "1");
  if (f.watch) p.set("watch", "1");
  if (f.escalated) p.set("escalated", "1");
  if (f.unread) p.set("unread", "1");
  p.set("sort", f.sort);
  windowParams(f, p);
  if (offset) p.set("offset", String(offset));
  return p.toString();
}

export type TimeWindow = Pick<Filters, "days" | "from" | "to">;

function windowParams(w: TimeWindow, p: URLSearchParams) {
  if (w.from || w.to) {
    if (w.from) p.set("from", w.from);
    if (w.to) p.set("to", w.to);
  } else {
    p.set("days", String(w.days));
  }
}

/** Query for /stats: only the time window, so the badges count what the list would show for each category. */
export function statsParams(w: TimeWindow): string {
  const p = new URLSearchParams();
  windowParams(w, p);
  return p.toString();
}

export interface ActiveFilter {
  key: string;
  label: string;
  clear: Partial<Filters>;
}

const pct = (x: number) => `${+(x * 100).toFixed(1)}%`;

/** Every narrowing filter currently on, as removable chips. Tab, search, sort and the day window are not chips. */
export function activeFilters(f: Filters, sourceLabel: (s: string) => string = (s) => s): ActiveFilter[] {
  const out: ActiveFilter[] = [];
  if (f.critical) out.push({ key: "critical", label: "Kritis", clear: { critical: false } });
  if (f.watch) out.push({ key: "watch", label: "Watchlist", clear: { watch: false } });
  if (f.escalated) out.push({ key: "escalated", label: "Eskalasi", clear: { escalated: false } });
  if (f.unread) out.push({ key: "unread", label: "Belum dibaca", clear: { unread: false } });
  for (const s of f.severity)
    out.push({ key: `sev:${s}`, label: SEVERITIES.find((x) => x.key === s)?.label ?? s, clear: { severity: f.severity.filter((x) => x !== s) } });
  if (f.cvssMin > 0 || f.cvssMax < 10) {
    const label = f.cvssMax >= 10 ? `CVSS ≥ ${f.cvssMin}` : f.cvssMin <= 0 ? `CVSS ≤ ${f.cvssMax}` : `CVSS ${f.cvssMin}–${f.cvssMax}`;
    out.push({ key: "cvss", label, clear: { cvssMin: 0, cvssMax: 10 } });
  }
  if (f.epssMin > 0) out.push({ key: "epss", label: `EPSS ≥ ${pct(f.epssMin)}`, clear: { epssMin: 0 } });
  if (f.kev) out.push({ key: "kev", label: "CISA KEV", clear: { kev: false } });
  if (f.exploit) out.push({ key: "exploit", label: "Ada exploit", clear: { exploit: false } });
  for (const s of f.sources) out.push({ key: `src:${s}`, label: sourceLabel(s), clear: { sources: f.sources.filter((x) => x !== s) } });
  for (const t of f.tags) out.push({ key: `tag:${t}`, label: `#${t}`, clear: { tags: f.tags.filter((x) => x !== t) } });
  if (f.from || f.to) out.push({ key: "date", label: `${f.from || "…"} → ${f.to || "hari ini"}`, clear: { from: "", to: "" } });
  return out;
}

/** Reset every narrowing filter but keep where the user is (tab, search, sort). */
export function clearedFilters(f: Filters): Filters {
  return { ...DEFAULT_FILTERS, tab: f.tab, q: f.q, sort: f.sort, days: f.days };
}
