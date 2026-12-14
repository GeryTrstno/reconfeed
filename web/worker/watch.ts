// Watchlist matching for terms added from the UI (same rule as fetcher/reconfeed/watch.py).
import { termPattern, watchText } from "../src/watchMatch";

export { termPattern };

export function haystack(title: string, summary: string | null, tagsJson: string): string {
  let tags: string[] = [];
  try {
    tags = JSON.parse(tagsJson || "[]");
  } catch {
    /* keep empty */
  }
  return watchText(title, summary, tags);
}

const CHUNK = 500;

/** Match one term against all stored items: SQL pre-filter by substring, then the exact rule in JS. */
export async function indexTerm(db: D1Database, watchId: number, term: string): Promise<number> {
  const { results } = await db
    .prepare(
      `SELECT id, title, summary, tags FROM items
       WHERE instr(lower(title || ' ' || coalesce(summary, '') || ' ' || tags), lower(?)) > 0`,
    )
    .bind(term.trim())
    .all<{ id: string; title: string; summary: string | null; tags: string }>();
  const rx = termPattern(term);
  const ids = results.filter((r) => rx.test(haystack(r.title, r.summary, r.tags))).map((r) => r.id);
  const stmts = [db.prepare("DELETE FROM item_watch WHERE watch_id = ?").bind(watchId)];
  for (let i = 0; i < ids.length; i += CHUNK) {
    stmts.push(
      db
        .prepare("INSERT OR IGNORE INTO item_watch (item_id, watch_id) SELECT value, ? FROM json_each(?)")
        .bind(watchId, JSON.stringify(ids.slice(i, i + CHUNK))),
    );
  }
  await db.batch(stmts);
  return ids.length;
}
