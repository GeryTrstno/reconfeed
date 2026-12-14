// Pure SQL builders, unit-tested without D1.
export const ISO_NOW = "strftime('%Y-%m-%dT%H:%M:%SZ','now')";
export const CATEGORIES = ["cve", "news", "event", "biz", "bounty", "job"] as const;

/** What the "Semua" tab mixes: security intel. Business, bug bounty, jobs and events have their own tabs
 *  (they are high-volume or not dated by publication, and would drown out CVEs and security news). */
export const MIXED_FEED = ["cve", "news"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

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

const marks = (xs: unknown[]) => xs.map(() => "?").join(", ");

export function buildItemsQuery(q: ItemQuery): { sql: string; params: unknown[] } {
  const where: string[] = [];
  const params: unknown[] = [];
  const isEvents = q.category === "event";

  if (q.category && (CATEGORIES as readonly string[]).includes(q.category)) {
    where.push("category = ?");
    params.push(q.category);
  } else if (!q.bookmarked) {
    where.push(`category IN (${MIXED_FEED.map((c) => `'${c}'`).join(", ")})`);
  }
  if (isEvents) {
    where.push(`coalesce(event_end, event_start) >= ${ISO_NOW}`);
  } else if (q.from || q.to) {
    // Custom date range replaces the "last N days" window. Dates are whole days in WIB.
    if (q.from && DATE_RE.test(q.from)) {
      where.push("coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ', ?, '-7 hours')");
      params.push(q.from);
    }
    if (q.to && DATE_RE.test(q.to)) {
      where.push("coalesce(published_at, fetched_at) < strftime('%Y-%m-%dT%H:%M:%SZ', ?, '+1 day', '-7 hours')");
      params.push(q.to);
    }
  } else if (!q.bookmarked) {
    const days = Math.min(Math.max(Math.trunc(q.days ?? 14), 1), 365);
    where.push(`coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now', ?)`);
    params.push(`-${days} days`);
  }
  if (q.q) {
    const fts = ftsQuery(q.q);
    if (fts) {
      where.push("id IN (SELECT i.id FROM items_fts f JOIN items i ON i.rowid = f.rowid WHERE items_fts MATCH ?)");
      params.push(fts);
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
  if (q.watch) where.push("watch_hits <> '[]'");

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
