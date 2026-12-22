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

export interface ItemQuery {
  category?: string;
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
  sort?: "priority" | "recent";
  days?: number;
  limit?: number;
  offset?: number;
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

/** Publication-date window shared by the item list and the sidebar counts, so both always agree.
 *  A custom from/to range (whole days in WIB) replaces the "last N days" window. */
export function timeWindow(q: Pick<ItemQuery, "from" | "to" | "days">): { sql: string; params: unknown[] } {
  const where: string[] = [];
  const params: unknown[] = [];
  const from = q.from && DATE_RE.test(q.from) ? q.from : null;
  const to = q.to && DATE_RE.test(q.to) ? q.to : null;
  if (from || to) {
    if (from) {
      where.push("coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ', ?, '-7 hours')");
      params.push(from);
    }
    if (to) {
      where.push("coalesce(published_at, fetched_at) < strftime('%Y-%m-%dT%H:%M:%SZ', ?, '+1 day', '-7 hours')");
      params.push(to);
    }
  } else {
    const days = Math.min(Math.max(Math.trunc(q.days ?? 14), 1), 365);
    where.push("coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now', ?)");
    params.push(`-${days} days`);
  }
  return { sql: where.join(" AND "), params };
}

/** Per-category totals for the sidebar/tab badges, over the same window as the list.
 *  Events are counted like their tab lists them: upcoming or still running, regardless of the window. */
export function buildStatsQuery(q: Pick<ItemQuery, "from" | "to" | "days">): { sql: string; params: unknown[] } {
  const w = timeWindow(q);
  return {
    sql: `SELECT category, count(*) AS total,
        sum(CASE WHEN s.read_at IS NULL THEN 1 ELSE 0 END) AS unread
      FROM items i LEFT JOIN item_state s ON s.item_id = i.id
      WHERE ((category <> 'event' AND ${w.sql})
         OR (category = 'event' AND coalesce(event_end, event_start) >= ${ISO_NOW}))
        AND ${NOT_CLUSTER_MEMBER("i")}
      GROUP BY category`,
    params: w.params,
  };
}

/** Search text reduced to a source id without dashes: "Tech in Asia" -> "techinasia". */
export const sourceKey = (q: string) => q.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 60);

const marks = (xs: unknown[]) => xs.map(() => "?").join(", ");

export function buildItemsQuery(q: ItemQuery): { sql: string; params: unknown[] } {
  const where: string[] = [];
  const params: unknown[] = [];
  const isEvents = q.category === "event";

  if (q.category && (CATEGORIES as readonly string[]).includes(q.category)) {
    where.push("category = ?");
    params.push(q.category);
  } else if (!q.bookmarked && !q.q?.trim()) {
    // A search from "Semua" looks through every category (business, jobs, …), not just the mixed feed.
    where.push(`category IN (${MIXED_FEED.map((c) => `'${c}'`).join(", ")})`);
  }
  if (isEvents) {
    where.push(`coalesce(event_end, event_start) >= ${ISO_NOW}`);
  } else if (!q.bookmarked) {
    const w = timeWindow(q);
    where.push(w.sql);
    params.push(...w.params);
  }
  if (q.q) {
    const fts = ftsQuery(q.q);
    if (fts) {
      // Also match the source by name ("techinasia", "tech in asia", "bleeping computer"), which is not
      // in the indexed text.
      where.push(
        "(id IN (SELECT i.id FROM items_fts f JOIN items i ON i.rowid = f.rowid WHERE items_fts MATCH ?) OR replace(source, '-', '') = ?)",
      );
      params.push(fts, sourceKey(q.q));
    }
  }
  const tags = clean(q.tags, (t) => t.toLowerCase());
  if (tags.length) {
    where.push(`EXISTS (SELECT 1 FROM json_each(tags) WHERE value IN (${marks(tags)}))`);
    params.push(...tags);
  }
  const sources = clean(q.sources);
  if (sources.length) {
    where.push(`source IN (${marks(sources)})`);
    params.push(...sources);
  }
  const sev = clean(q.severity, (s) => s.toLowerCase()).filter((s) => (SEVERITIES as readonly string[]).includes(s));
  if (sev.length) {
    // GHSA says "moderate" where NVD says "medium".
    where.push(`(CASE severity WHEN 'moderate' THEN 'medium' ELSE severity END) IN (${marks(sev)})`);
    params.push(...sev);
  }
  const cvssMin = clamp(q.cvss_min, 0, 10);
  const cvssMax = clamp(q.cvss_max, 0, 10);
  if (cvssMin != null && cvssMin > 0) {
    where.push("cvss >= ?");
    params.push(cvssMin);
  }
  if (cvssMax != null && cvssMax < 10) {
    where.push("cvss <= ?");
    params.push(cvssMax);
  }
  const epssMin = clamp(q.epss_min, 0, 1);
  if (epssMin != null && epssMin > 0) {
    where.push("epss >= ?");
    params.push(epssMin);
  }
  if (q.kev) where.push("in_kev = 1");
  if (q.exploit) where.push("has_exploit = 1");
  if (q.unread) where.push("read_at IS NULL");
  if (q.bookmarked) where.push("bookmarked_at IS NOT NULL");
  if (q.critical) where.push("is_critical = 1");
  if (q.watch) where.push("is_watched = 1");
  // One card per story. Not when the user narrows to a source or searches (they asked for that exact item),
  // nor in bookmarks.
  if (!q.bookmarked && !q.q && !sources.length && q.category !== "event") where.push(NOT_CLUSTER_MEMBER());

  const order = isEvents
    ? "event_start ASC"
    : q.bookmarked
      ? "bookmarked_at DESC"
      : q.sort === "priority"
        ? "priority DESC, coalesce(published_at, fetched_at) DESC"
        : "coalesce(published_at, fetched_at) DESC";
  const limit = Math.min(Math.max(Math.trunc(q.limit ?? 30), 1), 100);
  const offset = Math.max(Math.trunc(q.offset ?? 0), 0);

  const sql =
    `SELECT id, category, source, title, url, summary, lang, published_at, fetched_at, tags, severity, cvss, epss,
       in_kev, has_exploit, event_start, event_end, extra, read_at, bookmarked_at, watch_hits, priority, is_critical
     FROM v_items` +
    (where.length ? ` WHERE ${where.join(" AND ")}` : "") +
    ` ORDER BY ${order} LIMIT ? OFFSET ?`;
  params.push(limit + 1, offset); // +1 to know whether there is a next page
  return { sql, params };
}
