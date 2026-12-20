// The API's queries, reimplemented over an in-memory snapshot for the public read-only demo
// (GitHub Pages has no Worker or D1). Pure functions, so they are unit-tested against the same
// expectations as the SQL in worker/query.ts and worker/index.ts.
import type { Facets, Filters, Highlights, Item, Stats, WatchTerm } from "./types";
import { termPattern, watchText } from "./watchMatch";
import type { TimeWindow } from "./filters";

export type RawItem = Omit<Item, "read_at" | "bookmarked_at" | "watch_hits" | "priority" | "is_critical">;

export interface Snapshot {
  generated_at: string;
  items: RawItem[];
  watchlist: WatchTerm[];
  sources: Stats["sources"];
}

export interface LocalState {
  read: Map<string, string>;
  bookmarks: Map<string, string>;
}

export const PAGE_SIZE = 30;
const MIXED_FEED = ["cve", "news"];
const DAY = 86400_000;
const sortAt = (i: { published_at: string | null; fetched_at: string }) => Date.parse(i.published_at ?? i.fetched_at);

/** Cluster members (other outlets' copies of a story) whose lead item is in the snapshot. */
function members(items: Item[]): Map<string, Item[]> {
  const ids = new Set(items.map((i) => i.id));
  const out = new Map<string, Item[]>();
  for (const i of items) {
    if (!i.cluster_lead || i.cluster_lead === i.id || !ids.has(i.cluster_lead)) continue;
    out.set(i.cluster_lead, [...(out.get(i.cluster_lead) ?? []), i]);
  }
  return out;
}
const memberIds = (m: Map<string, Item[]>) => new Set([...m.values()].flat().map((i) => i.id));

/** Priority and critical flags, exactly as the v_items view computes them. */
export function decorate(raw: RawItem, terms: WatchTerm[], state: LocalState): Item {
  const text = watchText(raw.title, raw.summary, raw.tags);
  const hits = terms.filter((t) => termPattern(t.term).test(text));
  const cvss = raw.cvss ?? -1;
  const epss = raw.epss ?? -1;
  const priority =
    (raw.category === "cve" ? 10 : raw.category === "news" ? 5 : 0) +
    (cvss >= 9 ? 40 : cvss >= 7 ? 15 : 0) +
    (raw.in_kev ? 50 : 0) +
    (raw.has_exploit ? 20 : 0) +
    (epss >= 0.5 ? 20 : epss >= 0.1 ? 5 : 0) +
    Math.max(0, ...hits.map((h) => h.weight));
  return {
    ...raw,
    read_at: state.read.get(raw.id) ?? null,
    bookmarked_at: state.bookmarks.get(raw.id) ?? null,
    watch_hits: hits.map((h) => h.term),
    priority,
    is_critical: raw.in_kev || cvss >= 9,
  };
}

/** WIB (UTC+7) day boundaries, like the API's from/to. */
const wibDay = (d: string) => Date.parse(`${d}T00:00:00+07:00`);

export function queryItems(items: Item[], f: Filters, now: Date, offset = 0): { items: Item[]; next_offset: number | null } {
  const t = now.getTime();
  const bookmarked = f.tab === "bookmarks";
  const events = f.tab === "event";
  const tokens = f.q.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const sev = new Set(f.severity);
  const tags = new Set(f.tags.map((x) => x.toLowerCase()));
  const sources = new Set(f.sources);
  // One card per story, like the API: not in bookmarks/events, a search or a source filter.
  const clusters = members(items);
  const hidden = !bookmarked && !events && !tokens.length && !sources.size ? memberIds(clusters) : new Set<string>();

  const out = items.filter((i) => {
    if (hidden.has(i.id)) return false;
    if (bookmarked) {
      if (!i.bookmarked_at) return false;
    } else if (f.tab === "all") {
      if (!tokens.length && !MIXED_FEED.includes(i.category)) return false;
    } else if (i.category !== f.tab) return false;

    if (events) {
      if (Date.parse(i.event_end ?? i.event_start ?? "") < t || !(i.event_end ?? i.event_start)) return false;
    } else if (f.from || f.to) {
      if (f.from && sortAt(i) < wibDay(f.from)) return false;
      if (f.to && sortAt(i) >= wibDay(f.to) + DAY) return false;
    } else if (!bookmarked && sortAt(i) < t - f.days * DAY) return false;

    if (tokens.length) {
      const text = `${i.id} ${i.title} ${i.summary ?? ""} ${i.tags.join(" ")}`.toLowerCase();
      const bySource = i.source.replace(/-/g, "") === f.q.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (!bySource && !tokens.every((tok) => text.includes(tok))) return false;
    }
    if (tags.size && !i.tags.some((x) => tags.has(x))) return false;
    if (sources.size && !sources.has(i.source)) return false;
    if (sev.size && !sev.has((i.severity === "moderate" ? "medium" : (i.severity ?? "")) as never)) return false;
    if (f.cvssMin > 0 && !(i.cvss != null && i.cvss >= f.cvssMin)) return false;
    if (f.cvssMax < 10 && !(i.cvss != null && i.cvss <= f.cvssMax)) return false;
    if (f.epssMin > 0 && !(i.epss != null && i.epss >= f.epssMin)) return false;
    if (f.kev && !i.in_kev) return false;
    if (f.exploit && !i.has_exploit) return false;
    if (f.critical && !i.is_critical) return false;
    if (f.watch && !i.watch_hits.length) return false;
    if (f.unread && i.read_at) return false;
    return true;
  });

  out.sort((a, b) =>
    events
      ? Date.parse(a.event_start ?? "") - Date.parse(b.event_start ?? "")
      : bookmarked
        ? (b.bookmarked_at ?? "").localeCompare(a.bookmarked_at ?? "")
        : f.sort === "priority"
          ? b.priority - a.priority || sortAt(b) - sortAt(a)
          : sortAt(b) - sortAt(a),
  );
  const page = out.slice(offset, offset + PAGE_SIZE).map((i) => {
    const m = clusters.get(i.id);
    if (!m) return i;
    const related = [...m]
      .sort((a, b) => sortAt(a) - sortAt(b))
      .slice(0, 10)
      .map((r) => ({ id: r.id, source: r.source, title: r.title, url: r.url, published_at: r.published_at ?? r.fetched_at }));
    return { ...i, related };
  });
  return { items: page, next_offset: offset + PAGE_SIZE < out.length ? offset + PAGE_SIZE : null };
}

const within = (i: Item, now: number, days: number) => sortAt(i) >= now - days * DAY;
const upcoming = (i: Item, now: number) => i.category === "event" && Date.parse(i.event_end ?? i.event_start ?? "") >= now;

/** True when a non-event item falls in the list's time window (same rules as queryItems). */
const inWindow = (i: Item, t: number, w: TimeWindow) =>
  w.from || w.to
    ? !(w.from && sortAt(i) < wibDay(w.from)) && !(w.to && sortAt(i) >= wibDay(w.to) + DAY)
    : sortAt(i) >= t - w.days * DAY;

export function stats(items: Item[], sources: Stats["sources"], now: Date, w: TimeWindow = { days: 14, from: "", to: "" }): Stats {
  const t = now.getTime();
  const cats = new Map<string, { category: Item["category"]; total: number; unread: number }>();
  const folded = memberIds(members(items));
  for (const i of items) {
    if (folded.has(i.id)) continue;
    if (i.category === "event" ? !upcoming(i, t) : !inWindow(i, t, w)) continue;
    const c = cats.get(i.category) ?? { category: i.category, total: 0, unread: 0 };
    c.total++;
    if (!i.read_at) c.unread++;
    cats.set(i.category, c);
  }
  const critical_24h = items.filter((i) => (i.in_kev || (i.cvss ?? 0) >= 9) && within(i, t, 1)).length;
  return { categories: [...cats.values()], critical_24h, sources };
}

export function highlights(items: Item[], now: Date): Highlights {
  const t = now.getTime();
  const byPriority = (a: Item, b: Item) => b.priority - a.priority || sortAt(b) - sortAt(a);
  return {
    critical: items.filter((i) => i.category === "cve" && i.is_critical && within(i, t, 3)).sort(byPriority).slice(0, 6),
    events: items
      .filter((i) => i.category === "event" && Date.parse(i.event_start ?? "") >= t)
      .sort((a, b) => Date.parse(a.event_start ?? "") - Date.parse(b.event_start ?? ""))
      .slice(0, 6),
    watch: items.filter((i) => i.watch_hits.length && i.category !== "event" && within(i, t, 3)).sort(byPriority).slice(0, 6),
    bounty: items
      .filter((i) => i.category === "bounty" && i.extra?.kind === "new" && within(i, t, 7))
      .sort((a, b) => sortAt(b) - sortAt(a))
      .slice(0, 5),
  };
}

const HIDDEN_TAGS = new Set(["critical", "kev", "exploit-available"]);

export function topTags(items: Item[], now: Date): { tag: string; n: number }[] {
  const t = now.getTime();
  const counts = new Map<string, number>();
  for (const i of items) {
    if (!within(i, t, 14)) continue;
    for (const tag of i.tags) if (!tag.startsWith("cwe-") && !HIDDEN_TAGS.has(tag)) counts.set(tag, (counts.get(tag) ?? 0) + 1);
  }
  return [...counts].map(([tag, n]) => ({ tag, n })).sort((a, b) => b.n - a.n || a.tag.localeCompare(b.tag)).slice(0, 30);
}

export function facets(items: Item[], now: Date): Facets {
  const t = now.getTime();
  const counts = new Map<string, Facets["sources"][number]>();
  for (const i of items) {
    if (!within(i, t, 90) && !upcoming(i, t)) continue;
    const key = `${i.source}\u0000${i.category}`;
    const c = counts.get(key) ?? { source: i.source, category: i.category, n: 0 };
    c.n++;
    counts.set(key, c);
  }
  return { sources: [...counts.values()].sort((a, b) => b.n - a.n) };
}
