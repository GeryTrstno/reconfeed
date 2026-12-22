// The API's queries, reimplemented over an in-memory snapshot for the public read-only demo
// (GitHub Pages has no Worker or D1). Pure functions, so they are unit-tested against the same
// expectations as the SQL in worker/query.ts and worker/index.ts.
import type { Facets, Filters, Highlights, Item, Stats, WatchTerm } from "./types";
import { termPattern, watchText } from "./watchMatch";
import type { TimeWindow } from "./filters";

export type RawItem = Omit<Item, "read_at" | "bookmarked_at" | "watch_hits" | "priority" | "is_critical" | "is_followed">;

export interface Snapshot {
  generated_at: string;
  items: RawItem[];
  watchlist: WatchTerm[];
  sources: Stats["sources"];
}

export interface LocalState {
  read: Map<string, string>;
  bookmarks: Map<string, string>;
  /** Ids of the followed bug bounty programs. */
  follows: Set<string>;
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

/** Feed items of a bug bounty program: `bounty:<program>` or `bounty:<program>:<scope hash>`. */
export const isOfProgram = (itemId: string, program: string) => itemId === `bounty:${program}` || itemId.startsWith(`bounty:${program}:`);

/** Priority and flags, exactly as the v_items view computes them. */
export function decorate(raw: RawItem, terms: WatchTerm[], state: LocalState): Item {
  const text = watchText(raw.title, raw.summary, raw.tags);
  const hits = terms.filter((t) => termPattern(t.term).test(text));
  const cvss = raw.cvss ?? -1;
  const epss = raw.epss ?? -1;
  const ssvc: { e?: string; a?: string; i?: string } = raw.extra?.ssvc ?? {};
  const followed = raw.category === "bounty" && [...state.follows].some((p) => isOfProgram(raw.id, p));
  const priority =
    (raw.category === "cve" ? 10 : raw.category === "news" ? 5 : 0) +
    (cvss >= 9 ? 40 : cvss >= 7 ? 15 : 0) +
    (raw.in_kev ? 50 : 0) +
    (raw.has_exploit ? 20 : 0) +
    (epss >= 0.5 ? 20 : epss >= 0.1 ? 5 : 0) +
    (ssvc.e === "active" ? (raw.in_kev ? 0 : 40) : ssvc.e === "poc" ? 10 : 0) +
    (ssvc.a === "yes" && ssvc.i === "total" ? 10 : 0) +
    Math.max(0, ...hits.map((h) => h.weight)) +
    (followed ? 40 : 0);
  return {
    ...raw,
    read_at: state.read.get(raw.id) ?? null,
    bookmarked_at: state.bookmarks.get(raw.id) ?? null,
    watch_hits: hits.map((h) => h.term),
    priority,
    is_critical: raw.in_kev || cvss >= 9 || ssvc.e === "active",
    is_followed: followed,
  };
}

/** WIB (UTC+7) day boundaries, like the API's from/to. */
const wibDay = (d: string) => Date.parse(`${d}T00:00:00+07:00`);

/** The list's time window: a custom range, or the last N days. */
const inWindow = (ms: number, now: number, w: TimeWindow) =>
  w.from || w.to ? !(w.from && ms < wibDay(w.from)) && !(w.to && ms >= wibDay(w.to) + DAY) : ms >= now - w.days * DAY;

const latestEvent = (i: Item, now: number, w: TimeWindow): number | null => {
  const at = (i.events ?? []).map((e) => Date.parse(e.at)).filter((ms) => inWindow(ms, now, w));
  return at.length ? Math.max(...at) : null;
};

/** Where the list puts an item: a CVE at its latest escalation in the window, everything else at its publication. Null
 *  when it falls outside. A custom range means "published in", unless escalations are what is asked for. */
function listedAt(i: Item, now: number, w: TimeWindow, escalated = false): number | null {
  const event = escalated || !(w.from || w.to) ? latestEvent(i, now, w) : null;
  if (event != null || escalated) return event;
  return inWindow(sortAt(i), now, w) ? sortAt(i) : null;
}

const upcoming = (i: Item, now: number) => i.category === "event" && Date.parse(i.event_end ?? i.event_start ?? "") >= now;

/** Every condition of the filters except the time window. */
function matcher(f: Filters, now: number, folded: Set<string>): (i: Item) => boolean {
  const tokens = f.q.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const sev = new Set(f.severity);
  const tags = new Set(f.tags.map((x) => x.toLowerCase()));
  const sources = new Set(f.sources);
  // One card per story, like the API: not in bookmarks/events, a search or a source filter.
  const oneCard = f.tab !== "bookmarks" && f.tab !== "event" && !tokens.length && !sources.size;
  return (i) => {
    if (oneCard && folded.has(i.id)) return false;
    if (f.tab === "bookmarks") {
      if (!i.bookmarked_at) return false;
    } else if (f.tab === "all") {
      if (!tokens.length && !MIXED_FEED.includes(i.category)) return false;
    } else if (i.category !== f.tab) return false;
    if (f.tab === "event" && !upcoming(i, now)) return false;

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
    if (f.watch && !i.watch_hits.length && !i.is_followed) return false;
    if (f.unread && i.read_at) return false;
    return true;
  };
}

export function queryItems(items: Item[], f: Filters, now: Date, offset = 0): { items: Item[]; next_offset: number | null } {
  const t = now.getTime();
  const clusters = members(items);
  const match = matcher(f, t, memberIds(clusters));
  const at = (i: Item): number | null => {
    if (f.tab === "event") return Date.parse(i.event_start ?? "");
    if (f.tab === "bookmarks") return f.escalated && !i.events?.length ? null : Date.parse(i.bookmarked_at ?? "");
    return listedAt(i, t, f, f.escalated);
  };
  const out = items.flatMap((i) => {
    const sort_at = match(i) ? at(i) : null;
    return sort_at == null ? [] : [{ i, sort_at }];
  });
  const byPriority = f.sort === "priority" && f.tab !== "event" && f.tab !== "bookmarks";
  out.sort((a, b) =>
    f.tab === "event" ? a.sort_at - b.sort_at : (byPriority ? b.i.priority - a.i.priority : 0) || b.sort_at - a.sort_at,
  );
  const page = out.slice(offset, offset + PAGE_SIZE).map(({ i, sort_at }) => {
    const item = { ...i, sort_at: new Date(sort_at).toISOString() };
    const m = clusters.get(i.id);
    if (!m) return item;
    const related = [...m]
      .sort((a, b) => sortAt(a) - sortAt(b))
      .slice(0, 10)
      .map((r) => ({ id: r.id, source: r.source, title: r.title, url: r.url, published_at: r.published_at ?? r.fetched_at }));
    return { ...item, related };
  });
  return { items: page, next_offset: offset + PAGE_SIZE < out.length ? offset + PAGE_SIZE : null };
}

/** How many items matching a saved filter arrived or escalated after `since`. */
export function countArrivals(items: Item[], f: Filters, since: string, now: Date): number {
  const t = now.getTime();
  const match = matcher(f, t, memberIds(members(items)));
  const n = items.filter((i) => match(i) && ((!f.escalated && i.fetched_at > since) || (i.events ?? []).some((e) => e.at > since))
    && (!(f.from || f.to) || inWindow(sortAt(i), t, f))).length;
  return Math.min(n, 100);
}

export function stats(items: Item[], sources: Stats["sources"], now: Date, w: TimeWindow = { days: 14, from: "", to: "" }): Stats {
  const t = now.getTime();
  const cats = new Map<string, { category: Item["category"]; total: number; unread: number }>();
  const folded = memberIds(members(items));
  for (const i of items) {
    if (folded.has(i.id)) continue;
    if (i.category === "event" ? !upcoming(i, t) : listedAt(i, t, w) == null) continue;
    const c = cats.get(i.category) ?? { category: i.category, total: 0, unread: 0 };
    c.total++;
    if (!i.read_at) c.unread++;
    cats.set(i.category, c);
  }
  const day: TimeWindow = { days: 1, from: "", to: "" };
  const critical_24h = items.filter((i) => i.category === "cve" && i.is_critical && listedAt(i, t, day) != null).length;
  const escalated = items.filter((i) => latestEvent(i, t, w) != null).length;
  return { categories: [...cats.values()], critical_24h, escalated, sources };
}

export function highlights(items: Item[], now: Date): Highlights {
  const t = now.getTime();
  const within = (i: Item, days: number) => sortAt(i) >= t - days * DAY;
  const top = (list: Item[], days: number, escalated = false) => {
    const w: TimeWindow = { days, from: "", to: "" };
    return list
      .flatMap((i) => {
        const at = listedAt(i, t, w, escalated);
        return at == null ? [] : [{ i, at }];
      })
      .sort((a, b) => b.i.priority - a.i.priority || b.at - a.at)
      .slice(0, 6)
      .map(({ i }) => i);
  };
  const folded = memberIds(members(items));
  const cves = items.filter((i) => i.category === "cve");
  return {
    critical: top(cves.filter((i) => i.is_critical), 3),
    escalated: top(cves, 7, true),
    watch: top(items.filter((i) => (i.watch_hits.length || i.is_followed) && !folded.has(i.id)), 3),
    events: items
      .filter((i) => i.category === "event" && Date.parse(i.event_start ?? "") >= t)
      .sort((a, b) => Date.parse(a.event_start ?? "") - Date.parse(b.event_start ?? ""))
      .slice(0, 6),
    bounty: items
      .filter((i) => i.category === "bounty" && (i.is_followed || i.extra?.kind === "new") && within(i, 7))
      .sort((a, b) => Number(b.is_followed) - Number(a.is_followed) || sortAt(b) - sortAt(a))
      .slice(0, 5),
  };
}

const HIDDEN_TAGS = new Set(["critical", "kev", "exploit-available"]);

export function topTags(items: Item[], now: Date): { tag: string; n: number }[] {
  const t = now.getTime();
  const counts = new Map<string, number>();
  for (const i of items) {
    if (sortAt(i) < t - 14 * DAY) continue;
    for (const tag of i.tags) if (!tag.startsWith("cwe-") && !HIDDEN_TAGS.has(tag)) counts.set(tag, (counts.get(tag) ?? 0) + 1);
  }
  return [...counts].map(([tag, n]) => ({ tag, n })).sort((a, b) => b.n - a.n || a.tag.localeCompare(b.tag)).slice(0, 30);
}

export function facets(items: Item[], now: Date): Facets {
  const t = now.getTime();
  const counts = new Map<string, Facets["sources"][number]>();
  for (const i of items) {
    if (sortAt(i) < t - 90 * DAY && !upcoming(i, t)) continue;
    const key = `${i.source}\u0000${i.category}`;
    const c = counts.get(key) ?? { source: i.source, category: i.category, n: 0 };
    c.n++;
    counts.set(key, c);
  }
  return { sources: [...counts.values()].sort((a, b) => b.n - a.n) };
}
