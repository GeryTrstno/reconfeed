// Pure SQL builders, unit-tested without D1.
export const ISO_NOW = "strftime('%Y-%m-%dT%H:%M:%SZ','now')";
export const CATEGORIES = ["cve", "news", "event", "biz", "bounty", "job"] as const;

/** What the "Semua" tab mixes: security intel. Business, bug bounty, jobs and events have their own tabs
 *  (they are high-volume or not dated by publication, and would drown out CVEs and security news). */
export const MIXED_FEED = ["cve", "news"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Cross-outlet story clusters (fetcher/reconfeed/cluster.py): an item whose cluster is led by another
 *  item is folded into that item's card. `alias` is the items table alias in the outer query. */
export const NOT_CLUSTER_MEMBER = (alias = "") =>
  `NOT EXISTS (SELECT 1 FROM item_cluster ic WHERE ic.item_id = ${alias ? `${alias}.` : ""}id AND ic.cluster_id <> ic.item_id)`;

/** When an item belongs in the feed: its publication, or the fetch when the source gives no date. The expression
 *  indexes in db/schema.sql are on exactly this text. */
export const PUBLISHED = "coalesce(published_at, fetched_at)";
const TS = "'%Y-%m-%dT%H:%M:%SZ'";

/** Numbered parameters (?1, ?2, …), so the two halves of the list query can share one set of bindings: D1 allows
 *  100 per statement. */
export class Params {
  readonly values: unknown[] = [];
  add(value: unknown): string {
    this.values.push(value);
    return `?${this.values.length}`;
  }
  list(values: unknown[]): string {
    return values.map((v) => this.add(v)).join(", ");
  }
}

export interface ItemQuery {
  category?: string;
  /** Without a category: every category instead of the mixed feed. */
  anyCategory?: boolean;
  q?: string;
  /** Any of these tags (OR). */
  tags?: string[];
  /** Any of these sources (OR). */
  sources?: string[];
  severity?: string[];
  cvss_min?: number;
  cvss_max?: number;
  /** 0..1 */
  epss_min?: number;
  kev?: boolean;
  exploit?: boolean;
  /** YYYY-MM-DD, interpreted in WIB (UTC+7) like the rest of the UI. */
  from?: string;
  to?: string;
  unread?: boolean;
  bookmarked?: boolean;
  critical?: boolean;
  watch?: boolean;
  /** Only CVEs that changed after they were first stored (entered KEV, got an exploit, …). */
  escalated?: boolean;
  sort?: "priority" | "recent";
  days?: number;
  limit?: number;
  offset?: number;
}

const flag = (v: string | undefined) => v === "1" || v === "true";
const list = (v: string | undefined) => (v ? v.slice(0, 1000).split(",") : undefined);
const num = (v: string | undefined) => (v != null && v !== "" && Number.isFinite(Number(v)) ? Number(v) : undefined);

/** Request parameters of /items (written by itemsParams in src/filters.ts) as a query. */
export function parseItemQuery(p: Record<string, string | undefined>): ItemQuery {
  return {
    category: p.category,
    q: p.q?.slice(0, 200),
    tags: list(p.tag),
    sources: list(p.source),
    severity: list(p.severity),
    cvss_min: num(p.cvss_min),
    cvss_max: num(p.cvss_max),
    epss_min: num(p.epss_min),
    kev: flag(p.kev),
    exploit: flag(p.exploit),
    from: p.from,
    to: p.to,
    unread: flag(p.unread),
    bookmarked: flag(p.bookmarked),
    critical: flag(p.critical),
    watch: flag(p.watch),
    escalated: flag(p.escalated),
    sort: p.sort === "priority" ? "priority" : "recent",
    days: Number(p.days) || 14,
    limit: Number(p.limit) || 30,
    offset: Number(p.offset) || 0,
  };
}

/** Turn free text into a safe FTS5 query: every token quoted, prefix-matched, AND-ed. */
export function ftsQuery(input: string): string | null {
  const tokens = input
    .normalize("NFKC")
    .split(/\s+/)
    .map((t) => t.replace(/["*^():{}[\]]/g, "").trim())
    .filter((t) => t.length > 0)
    .slice(0, 8);
  return tokens.length ? tokens.map((t) => `"${t}"*`).join(" AND ") : null;
}

function clamp(v: number | undefined, lo: number, hi: number): number | null {
  if (v == null || !Number.isFinite(v)) return null;
  return Math.min(Math.max(v, lo), hi);
}

/** Trim, dedupe and cap list filters so a crafted URL cannot blow up the bound-parameter count. */
function clean(list: string[] | undefined, map: (s: string) => string = (s) => s): string[] {
  return [...new Set((list ?? []).map((s) => map(s.trim().slice(0, 60))).filter(Boolean))].slice(0, 20);
}

export interface TimeBounds {
  lo: string | null;
  hi: string | null;
  /** A from/to range picked by the user, instead of "the last N days". */
  custom: boolean;
}

/** Time window shared by the item list and the sidebar counts, so both always agree. A custom from/to range
 *  (whole days in WIB) replaces the "last N days" window. */
export function timeBounds(q: Pick<ItemQuery, "from" | "to" | "days">, p: Params): TimeBounds {
  const from = q.from && DATE_RE.test(q.from) ? q.from : null;
  const to = q.to && DATE_RE.test(q.to) ? q.to : null;
  if (from || to) {
    return {
      custom: true,
      lo: from && `strftime(${TS}, ${p.add(from)}, '-7 hours')`,
      hi: to && `strftime(${TS}, ${p.add(to)}, '+1 day', '-7 hours')`,
    };
  }
  const days = Math.min(Math.max(Math.trunc(q.days ?? 14), 1), 365);
  return { custom: false, lo: `strftime(${TS},'now',${p.add(`-${days} days`)})`, hi: null };
}

const within = (column: string, b: TimeBounds) =>
  [b.lo && `${column} >= ${b.lo}`, b.hi && `${column} < ${b.hi}`].filter(Boolean).join(" AND ");

/** Per-category totals for the sidebar/tab badges, over the same window as the list.
 *  Events are counted like their tab lists them: upcoming or still running, regardless of the window. */
export function buildStatsQuery(q: Pick<ItemQuery, "from" | "to" | "days">): { sql: string; params: unknown[] } {
  const p = new Params();
  const b = timeBounds(q, p);
  const dated = CATEGORIES.filter((c) => c !== "event");
  // Driven by the list of categories, so every one is a range of idx_items_cat_sort. Written as a plain OR this
  // would read the whole table, which grows by some 800 items a day.
  return {
    sql: `SELECT category, count(*) AS total, sum(CASE WHEN s.read_at IS NULL THEN 1 ELSE 0 END) AS unread
      FROM (
        SELECT i.id, i.category FROM json_each('${JSON.stringify(dated)}') c
          CROSS JOIN items i ON i.category = c.value AND ${within(PUBLISHED, b)}${
            // An escalated CVE is listed again although it was published before the window (see buildItemsQuery).
            b.custom ? "" : `
        UNION SELECT i.id, i.category FROM item_event e CROSS JOIN items i ON i.id = e.item_id WHERE ${within("e.at", b)}`
          }
        UNION ALL SELECT id, category FROM items WHERE category = 'event' AND coalesce(event_end, event_start) >= ${ISO_NOW}
      ) x LEFT JOIN item_state s ON s.item_id = x.id
      WHERE ${NOT_CLUSTER_MEMBER("x")}
      GROUP BY category`,
    params: p.values,
  };
}

/** How many CVEs escalated in the list's window, for the "Eskalasi" toggle. */
export function buildEscalatedCount(q: Pick<ItemQuery, "from" | "to" | "days">): { sql: string; params: unknown[] } {
  const p = new Params();
  return { sql: `SELECT count(DISTINCT item_id) AS n FROM item_event WHERE ${within("at", timeBounds(q, p))}`, params: p.values };
}

/** Search text reduced to a source id without dashes: "Tech in Asia" -> "techinasia". */
export const sourceKey = (q: string) => q.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 60);

const COLUMNS = `id, category, source, title, url, summary, lang, published_at, fetched_at, tags, severity, cvss, epss,
       in_kev, has_exploit, event_start, event_end, extra, read_at, bookmarked_at, watch_hits, priority, is_critical,
       is_followed, events`;

const isKnown = (c: string | undefined) => (CATEGORIES as readonly string[]).includes(c ?? "");
/** A search from "Semua" looks through every category (business, jobs, …), not just the mixed feed. */
const isMixed = (q: ItemQuery) => !isKnown(q.category) && !q.anyCategory && !q.bookmarked && !q.q?.trim();

/** Every condition except the time window, on the columns of v_items. */
function conditions(q: ItemQuery, p: Params): string[] {
  const where: string[] = [];
  if (isKnown(q.category)) where.push(`category = ${p.add(q.category)}`);
  else if (isMixed(q)) where.push(`category IN (${MIXED_FEED.map((c) => `'${c}'`).join(", ")})`);
  if (q.q) {
    const fts = ftsQuery(q.q);
    if (fts) {
      // Also match the source by name ("techinasia", "tech in asia", "bleeping computer"), which is not
      // in the indexed text.
      where.push(
        `(id IN (SELECT i.id FROM items_fts f JOIN items i ON i.rowid = f.rowid WHERE items_fts MATCH ${p.add(fts)})
          OR replace(source, '-', '') = ${p.add(sourceKey(q.q))})`,
      );
    }
  }
  const tags = clean(q.tags, (t) => t.toLowerCase());
  if (tags.length) where.push(`EXISTS (SELECT 1 FROM json_each(tags) WHERE value IN (${p.list(tags)}))`);
  const sources = clean(q.sources);
  if (sources.length) where.push(`source IN (${p.list(sources)})`);
  const sev = clean(q.severity, (s) => s.toLowerCase()).filter((s) => (SEVERITIES as readonly string[]).includes(s));
  // GHSA says "moderate" where NVD says "medium".
  if (sev.length) where.push(`(CASE severity WHEN 'moderate' THEN 'medium' ELSE severity END) IN (${p.list(sev)})`);
  const cvssMin = clamp(q.cvss_min, 0, 10);
  const cvssMax = clamp(q.cvss_max, 0, 10);
  if (cvssMin != null && cvssMin > 0) where.push(`cvss >= ${p.add(cvssMin)}`);
  if (cvssMax != null && cvssMax < 10) where.push(`cvss <= ${p.add(cvssMax)}`);
  const epssMin = clamp(q.epss_min, 0, 1);
  if (epssMin != null && epssMin > 0) where.push(`epss >= ${p.add(epssMin)}`);
  if (q.kev) where.push("in_kev = 1");
  if (q.exploit) where.push("has_exploit = 1");
  if (q.unread) where.push("read_at IS NULL");
  if (q.bookmarked) where.push("bookmarked_at IS NOT NULL");
  if (q.critical) where.push("is_critical = 1");
  if (q.watch) where.push("is_watched = 1");
  // One card per story. Not when the user narrows to a source or searches (they asked for that exact item),
  // nor in bookmarks.
  if (!q.bookmarked && !q.q && !sources.length && q.category !== "event") where.push(NOT_CLUSTER_MEMBER());
  return where;
}

/** SELECTs of (id, sort_at[, priority]) whose union is the list. A CVE that escalated inside the window (item_event)
 *  is listed at the time of its latest event, everything else at its publication date. */
function listArms(q: ItemQuery, p: Params): string[] {
  const where = conditions(q, p);
  const arm = (sortAt: string, from: string, conds: string[]) =>
    `SELECT id, ${sortAt} AS sort_at${byPriority(q) ? ", priority" : ""} FROM ${from}${conds.length ? ` WHERE ${conds.join(" AND ")}` : ""}`;

  if (q.category === "event") return [arm("event_start", "v_items", [...where, `coalesce(event_end, event_start) >= ${ISO_NOW}`])];
  if (q.bookmarked) {
    const only = q.escalated ? ["id IN (SELECT item_id FROM item_event)"] : [];
    const marked = "(SELECT item_id FROM item_state WHERE bookmarked_at IS NOT NULL) b CROSS JOIN v_items ON id = b.item_id";
    return [arm("bookmarked_at", marked, [...where, ...only])];
  }
  const b = timeBounds(q, p);
  const inWindow = within("at", b);
  // Only CVEs have events. A custom date range means "published in", unless escalations are what is asked for.
  const events = q.escalated || (!b.custom && (!q.category || q.category === "cve"));
  const arms: string[] = [];
  if (!q.escalated) {
    const conds = [...where, within(PUBLISHED, b)];
    if (events) conds.push(`id NOT IN (SELECT item_id FROM item_event WHERE ${inWindow})`);
    // One arm per category of the mixed feed: each can then be read in index order, and only as far as needed.
    const cats = isMixed(q) && !byPriority(q) ? MIXED_FEED.map((c) => [`category = '${c}'`]) : [[]];
    for (const cat of cats) arms.push(arm(PUBLISHED, "v_items", [...cat, ...conds]));
  }
  if (events) {
    const latest = `(SELECT item_id, max(at) AS latest FROM item_event WHERE ${inWindow} GROUP BY item_id) e`;
    arms.push(arm("latest", `${latest} CROSS JOIN v_items ON id = e.item_id`, where));
  }
  return arms;
}

const byPriority = (q: ItemQuery) => q.sort === "priority" && q.category !== "event" && !q.bookmarked;

/** One page of the item list. The arms are read newest-first and merged, so a page costs a few hundred rows instead
 *  of the whole window; watchlist hits, events and the like are only looked up for the page itself. */
export function buildItemsQuery(q: ItemQuery): { sql: string; params: unknown[] } {
  const p = new Params();
  const arms = listArms(q, p);
  const order = q.category === "event" ? "sort_at ASC" : byPriority(q) ? "priority DESC, sort_at DESC" : "sort_at DESC";
  const limit = Math.min(Math.max(Math.trunc(q.limit ?? 30), 1), 100);
  const offset = Math.max(Math.trunc(q.offset ?? 0), 0);
  const sql = `WITH page AS (
      ${arms.join("\n      UNION ALL\n      ")}
      ORDER BY ${order} LIMIT ${p.add(limit + 1)} OFFSET ${p.add(offset)}
    )
    SELECT ${COLUMNS.replace(/(\w+)/g, "v.$1")}, page.sort_at FROM page CROSS JOIN v_items v ON v.id = page.id
    ORDER BY ${order.replace(/(priority|sort_at)/g, "page.$1")}`;
  return { sql, params: p.values }; // the last two are limit + 1 (to know whether there is a next page) and offset
}

/** How many items the list would show. */
export function buildCountQuery(q: ItemQuery): { sql: string; params: unknown[] } {
  const p = new Params();
  return { sql: `SELECT count(*) AS n FROM (${listArms(q, p).join(" UNION ALL ")})`, params: p.values };
}

/** Items matching a saved filter that arrived or escalated after `since`, whatever its day window says. `exclude`
 *  lists ids that were already shown elsewhere. */
export function buildArrivals(
  q: ItemQuery, since: string, limit: number, o: { count?: boolean; columns?: string; exclude?: string[] } = {},
): { sql: string; params: unknown[] } {
  const p = new Params();
  const at = p.add(since);
  const where = conditions(q, p);
  if (q.category === "event") where.push(`coalesce(event_end, event_start) >= ${ISO_NOW}`);
  if (q.from || q.to) where.push(within(PUBLISHED, timeBounds(q, p)) || "1");
  if (o.exclude?.length) where.push(`id NOT IN (SELECT value FROM json_each(${p.add(JSON.stringify(o.exclude))}))`);
  const fetched = q.escalated ? "" : `SELECT id AS item_id FROM items WHERE fetched_at > ${at} UNION ALL `;
  const from = `FROM (SELECT DISTINCT item_id FROM (${fetched}SELECT item_id FROM item_event WHERE at > ${at})) n
      CROSS JOIN v_items ON id = n.item_id${where.length ? ` WHERE ${where.join(" AND ")}` : ""}`;
  const n = p.add(limit);
  return {
    sql: o.count
      ? `SELECT count(*) AS n FROM (SELECT 1 ${from} LIMIT ${n})`
      : `SELECT ${o.columns ?? COLUMNS} ${from} ORDER BY priority DESC, ${PUBLISHED} DESC LIMIT ${n}`,
    params: p.values,
  };
}
