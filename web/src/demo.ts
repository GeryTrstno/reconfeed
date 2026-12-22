// Read-only demo backend: serves the API from static snapshots (public/demo*.json, exported daily by the fetcher) so
// the UI can be tried on GitHub Pages without Cloudflare Access. Everything a visitor marks or saves lives only in this
// tab's memory.
import type { EngagementInput } from "./api";
import { countArrivals, decorate, facets, highlights, isOfProgram, queryItems, stats, topTags, type LocalState, type Snapshot } from "./demoQuery";
import { EXAMPLE_STACK } from "./example";
import { parseFilters, TAB_KEYS, type TimeWindow } from "./filters";
import type { ProductKey, ProductRow } from "./products";
import { parseStack } from "./stack";
import type { KbResult } from "./stackCheck";
import type {
  AlertSettings, Engagement, EngagementSummary, Facets, Filters, HealthReport, Highlights, Item, Program, ProgramDetail, SavedView, Stats, Trends, WatchTerm,
} from "./types";

export const IS_DEMO = import.meta.env.VITE_DEMO === "1";

/** A snapshot file, loaded once and only when a page needs it. */
function lazy<T>(file: string): () => Promise<T> {
  let data: Promise<T> | null = null;
  const load = async (): Promise<T> => {
    const r = await fetch(`${import.meta.env.BASE_URL}${file}`);
    if (!r.ok) throw new Error(`${file}: ${r.status}`);
    return r.json();
  };
  return () =>
    (data ??= load().catch((e) => {
      data = null;
      throw e;
    }));
}
const snapshotFile = lazy<Snapshot>("demo.json");
const kbFile = lazy<KbResult[]>("demo-kb.json");
const programsFile = lazy<(Program & { list: ProgramDetail["targets"] })[]>("demo-programs.json");
const trendsFile = lazy<Trends | null>("demo-trends.json");

const isoTime = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");
const nowIso = () => isoTime(Date.now());

let decorated: Item[] | null = null;
const state: LocalState = { read: new Map(), bookmarks: new Map(), follows: new Set() };
/** Filled from the snapshot, then changed by the visitor. */
let terms: WatchTerm[] = [];
let views: (Omit<SavedView, "fresh"> & { seen: string })[] = [];
let engagements: Engagement[] = [];
let alerts: AlertSettings = { escalation: "kev", programs: true };
let nextId = 100;

let ready: Promise<Snapshot> | null = null;
const load = (): Promise<Snapshot> =>
  (ready ??= snapshotFile().then((s) => {
    const daysBefore = (n: number) => isoTime(Date.parse(s.generated_at) - n * 86400_000);
    terms = s.watchlist;
    views = [{ id: 1, name: "CVE yang baru dieksploitasi", query: "tab=cve&escalated=1", alert: false, seen: daysBefore(1) }];
    engagements = [{ id: 1, name: "Contoh: intranet dan VPN", stack: EXAMPLE_STACK, components: [], alert: false, checked_at: daysBefore(7), updated_at: daysBefore(7) }];
    return s;
  }));

async function view(): Promise<{ s: Snapshot; items: Item[]; now: Date }> {
  const s = await load();
  decorated ??= s.items.map((i) => decorate(i, terms, state));
  return { s, items: decorated, now: new Date(s.generated_at) };
}
const refresh = () => {
  decorated = null;
};

export async function snapshotTime(): Promise<string> {
  return (await load()).generated_at;
}

const OK = { ok: true } as const;
const noTelegram = async () => ({ sent: false, reason: "Mode demo: Telegram tidak aktif" });
/** Replaces the row with this id, or fails like the API's 404. */
function change<T extends { id: number }>(rows: T[], id: number, patch: Partial<T>): T[] {
  if (!rows.some((r) => r.id === id)) throw new Error("404");
  return rows.map((r) => (r.id === id ? { ...r, ...patch } : r));
}

export const demoApi = {
  items: async (f: Filters, offset = 0) => {
    const { items, now } = await view();
    return queryItems(items, f, now, offset);
  },
  stats: async (w: TimeWindow): Promise<Stats> => {
    const { s, items, now } = await view();
    return stats(items, s.sources, now, w);
  },
  highlights: async (): Promise<Highlights> => {
    const { items, now } = await view();
    return highlights(items, now);
  },
  // The snapshot carries each source's last run but not per-feed health (that is ops data of the private
  // dashboard); the panel shows sources only.
  health: async (): Promise<HealthReport> => {
    const s = await load();
    return { stale_hours: 6, stalled: false, failing: [], sources: s.sources, feeds: [] };
  },
  facets: async (): Promise<Facets> => {
    const { items, now } = await view();
    return facets(items, now);
  },
  tags: async () => {
    const { items, now } = await view();
    return topTags(items, now);
  },
  setRead: async (id: string, on: boolean) => {
    if (on) state.read.set(id, nowIso());
    else state.read.delete(id);
    refresh();
    return OK;
  },
  setBookmark: async (id: string, on: boolean) => {
    if (on) state.bookmarks.set(id, nowIso());
    else state.bookmarks.delete(id);
    refresh();
    return OK;
  },
  readAll: async (category?: string) => {
    const { items } = await view();
    const cats = category?.split(",");
    for (const i of items) if (!cats || cats.includes(i.category)) state.read.set(i.id, state.read.get(i.id) ?? nowIso());
    refresh();
    return OK;
  },
  watchlist: async () => {
    await load();
    return [...terms].sort((a, b) => b.weight - a.weight || a.term.localeCompare(b.term));
  },
  addWatch: async (term: string, kind: string, weight: number) => {
    await load();
    terms = [...terms.filter((t) => t.term.toLowerCase() !== term.toLowerCase()), { id: nextId++, term, kind: kind as WatchTerm["kind"], weight }];
    refresh();
    return OK;
  },
  delWatch: async (id: number) => {
    terms = terms.filter((t) => t.id !== id);
    refresh();
    return OK;
  },
  testDigest: noTelegram,
  testAlert: noTelegram,
  settings: async () => ({ alerts, telegram: false }),
  saveSettings: async (next: AlertSettings) => {
    alerts = next;
    return { alerts, telegram: false };
  },

  views: async (): Promise<SavedView[]> => {
    const { items, now } = await view();
    return views.map(({ seen, ...v }) => ({ ...v, fresh: countArrivals(items, parseFilters(v.query, TAB_KEYS), seen, now) }));
  },
  addView: async (name: string, query: string, alert: boolean) => {
    const id = nextId++;
    views = [...views, { id, name, query, alert, seen: nowIso() }];
    return { id };
  },
  putView: async (id: number, { seen, ...patch }: { name?: string; alert?: boolean; seen?: true }) => {
    views = change(views, id, { ...patch, ...(seen ? { seen: nowIso() } : {}) });
    return OK;
  },
  delView: async (id: number) => {
    views = views.filter((v) => v.id !== id);
    return OK;
  },

  kbProducts: async (): Promise<ProductRow[]> => (await kbFile()).map((r) => [r.product, r.vendor, r.total] as const),
  kbMatch: async (keys: ProductKey[]): Promise<KbResult[]> => {
    const kb = await kbFile();
    return keys.map(([product, vendor]) => kb.find((r) => r.product === product && r.vendor === vendor) ?? { product, vendor, total: 0, cves: [] });
  },
  engagements: async (): Promise<EngagementSummary[]> => {
    await load();
    return engagements.map(({ stack, components, ...e }) => ({ ...e, components: components.length || parseStack(stack).length, fresh: 0 }));
  },
  engagement: async (id: number): Promise<Engagement> => {
    await load();
    const found = engagements.find((e) => e.id === id);
    if (!found) throw new Error("404");
    return found;
  },
  addEngagement: async (e: EngagementInput) => {
    const id = nextId++;
    engagements = [{ ...e, id, checked_at: nowIso(), updated_at: nowIso() }, ...engagements];
    return { id };
  },
  putEngagement: async (id: number, { checked, ...patch }: Partial<EngagementInput> & { checked?: true }) => {
    engagements = change(engagements, id, { ...patch, ...(patch.stack === undefined ? {} : { updated_at: nowIso() }), ...(checked ? { checked_at: nowIso() } : {}) });
    return OK;
  },
  delEngagement: async (id: number) => {
    engagements = engagements.filter((e) => e.id !== id);
    return OK;
  },

  programs: async () => ({ programs: (await programsFile()).map(({ list: _targets, ...p }): Program => p), followed: [...state.follows] }),
  program: async (id: string): Promise<ProgramDetail> => {
    const program = (await programsFile()).find((p) => p.id === id);
    if (!program) throw new Error("404");
    const { items } = await view();
    const activity = items.filter((i) => isOfProgram(i.id, id)).sort((a, b) => (b.published_at ?? "").localeCompare(a.published_at ?? "")).slice(0, 10);
    return { targets: program.list, activity };
  },
  follow: async (id: string, on: boolean) => {
    if (on) state.follows.add(id);
    else state.follows.delete(id);
    refresh();
    return OK;
  },
  trends: () => trendsFile(),
};
