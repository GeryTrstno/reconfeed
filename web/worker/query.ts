// Pure SQL builders, unit-tested without D1.
export const ISO_NOW = "strftime('%Y-%m-%dT%H:%M:%SZ','now')";
export const CATEGORIES = ["cve", "news", "event", "biz"] as const;

export interface ItemQuery {
  category?: string;
  q?: string;
  tag?: string;
  source?: string;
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

export function buildItemsQuery(q: ItemQuery): { sql: string; params: unknown[] } {
  const where: string[] = [];
  const params: unknown[] = [];
  const isEvents = q.category === "event";

  if (q.category && (CATEGORIES as readonly string[]).includes(q.category)) {
    where.push("category = ?");
    params.push(q.category);
  } else if (!q.bookmarked) {
    // Events are dated by when they start, not when they were published, so they would swamp the
    // mixed feed. They live in their own tab and in the "upcoming CTF" panel instead.
    where.push("category <> 'event'");
  }
  if (isEvents) {
    where.push(`coalesce(event_end, event_start) >= ${ISO_NOW}`);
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
  if (q.tag) {
    where.push("EXISTS (SELECT 1 FROM json_each(tags) WHERE value = ?)");
    params.push(q.tag.toLowerCase());
  }
  if (q.source) {
    where.push("source = ?");
    params.push(q.source);
  }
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
