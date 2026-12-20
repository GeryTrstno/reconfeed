// Read-only demo backend: serves the API from a static snapshot (public/demo.json, exported daily by the
// fetcher) so the UI can be tried on GitHub Pages without Cloudflare Access. Marks and watchlist edits
// live only in this tab's memory.
import { decorate, facets, highlights, queryItems, stats, topTags, type LocalState, type Snapshot } from "./demoQuery";
import type { Facets, Filters, HealthReport, Highlights, Item, Stats, WatchTerm } from "./types";
import type { TimeWindow } from "./filters";

export const IS_DEMO = import.meta.env.VITE_DEMO === "1";

let snap: Promise<Snapshot> | null = null;
let decorated: Item[] | null = null;
let terms: WatchTerm[] = [];
const state: LocalState = { read: new Map(), bookmarks: new Map() };

function load(): Promise<Snapshot> {
  snap ??= fetch(`${import.meta.env.BASE_URL}demo.json`).then((r) => {
    if (!r.ok) throw new Error(`demo snapshot: ${r.status}`);
    return r.json() as Promise<Snapshot>;
  }).then((s) => {
    terms = s.watchlist;
    return s;
  });
  return snap;
}

async function view(): Promise<{ s: Snapshot; items: Item[]; now: Date }> {
  const s = await load();
  decorated ??= s.items.map((i) => decorate(i, terms, state));
  return { s, items: decorated, now: new Date(s.generated_at) };
}

const nowIso = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
const refresh = () => {
  decorated = null;
};

export async function snapshotTime(): Promise<string> {
  return (await load()).generated_at;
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
    return { ok: true };
  },
  setBookmark: async (id: string, on: boolean) => {
    if (on) state.bookmarks.set(id, nowIso());
    else state.bookmarks.delete(id);
    refresh();
    return { ok: true };
  },
  readAll: async (category?: string) => {
    const { items } = await view();
    const cats = category?.split(",");
    for (const i of items) if (!cats || cats.includes(i.category)) state.read.set(i.id, state.read.get(i.id) ?? nowIso());
    refresh();
    return { ok: true };
  },
  watchlist: async () => {
    await load();
    return [...terms].sort((a, b) => b.weight - a.weight || a.term.localeCompare(b.term));
  },
  addWatch: async (term: string, kind: string, weight: number) => {
    await load();
    const id = Math.max(0, ...terms.map((t) => t.id)) + 1;
    terms = [...terms.filter((t) => t.term.toLowerCase() !== term.toLowerCase()), { id, term, kind: kind as WatchTerm["kind"], weight }];
    refresh();
    return { ok: true };
  },
  delWatch: async (id: number) => {
    terms = terms.filter((t) => t.id !== id);
    refresh();
    return { ok: true };
  },
  testDigest: async () => ({ sent: false, reason: "Mode demo: digest Telegram tidak aktif" }),
};
