import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
import { accessAuth } from "./auth";
import { sendDigest } from "./digest";
import { cached, invalidate } from "./cache";
import { assessHealth, checkSources, dispatchFetch, loadHealth } from "./ops";
import { indexTerm } from "./watch";
import type { Env } from "./env";
import { buildItemsQuery, buildStatsQuery, CATEGORIES, ISO_NOW, type ItemQuery } from "./query";

const DIGEST_CRON = "0 0 * * *";

const app = new Hono<{ Bindings: Env }>().basePath("/api");

app.use("*", secureHeaders());
app.use("*", accessAuth);
// Defense in depth against cross-site writes (pentest F7): state-changing requests must carry a custom
// header, which a cross-site form or simple request cannot set without a CORS preflight we never allow.
app.use("*", async (c, next) => {
  if (!["GET", "HEAD", "OPTIONS"].includes(c.req.method) && c.req.header("X-ReconFeed") !== "1")
    return c.json({ error: "missing X-ReconFeed header" }, 403);
  return next();
});
app.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "no-store");
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "no-referrer");
  c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  // The API only ever returns JSON — forbid scripting/embedding outright.
  c.header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
});

const flag = (v: string | undefined) => v === "1" || v === "true";
const list = (v: string | undefined) => (v ? v.slice(0, 1000).split(",") : undefined);
const num = (v: string | undefined) => (v != null && v !== "" && Number.isFinite(Number(v)) ? Number(v) : undefined);
const ID_RE = /^(cve|news|ctf|ghsa|edb|bounty|job):[\w.:-]{1,120}$/;

function parseItem(row: Record<string, unknown>): Record<string, unknown> & { id: string } {
  return {
    ...row,
    id: row.id as string,
    tags: JSON.parse((row.tags as string) || "[]"),
    extra: JSON.parse((row.extra as string) || "{}"),
    watch_hits: JSON.parse((row.watch_hits as string) || "[]"),
    in_kev: !!row.in_kev,
    has_exploit: !!row.has_exploit,
    is_critical: !!row.is_critical,
  };
}

// Other outlets' write-ups of the stories on this page (cluster leads only), for the "+N sumber" row.
async function clusterMembers(db: D1Database, ids: string[]) {
  const out = new Map<string, { id: string; source: string; title: string; url: string | null; published_at: string | null }[]>();
  if (!ids.length) return out;
  const { results } = await db
    .prepare(
      `SELECT c.cluster_id AS lead, i.id, i.source, i.title, i.url, coalesce(i.published_at, i.fetched_at) AS published_at
       FROM item_cluster c JOIN items i ON i.id = c.item_id
       WHERE c.cluster_id IN (SELECT value FROM json_each(?)) AND c.item_id <> c.cluster_id
       ORDER BY published_at`,
    )
    .bind(JSON.stringify(ids))
    .all<{ lead: string; id: string; source: string; title: string; url: string | null; published_at: string | null }>()
    .catch(() => ({ results: [] })); // item_cluster missing until the schema is applied
  for (const { lead, ...m } of results) {
    const list = out.get(lead) ?? [];
    if (list.length < 10) list.push(m);
    out.set(lead, list);
  }
  return out;
}

app.get("/items", async (c) => {
  const p = c.req.query();
  const query: ItemQuery = {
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
    sort: p.sort === "priority" ? "priority" : "recent",
    days: p.days ? Number(p.days) || 14 : 14,
    limit: p.limit ? Number(p.limit) || 30 : 30,
    offset: p.offset ? Number(p.offset) || 0 : 0,
  };
  const { sql, params } = buildItemsQuery(query);
  const { results } = await c.env.DB.prepare(sql).bind(...params).all();
  const limit = Number(params[params.length - 2]) - 1;
  const page = results.slice(0, limit).map(parseItem);
  const related = await clusterMembers(c.env.DB, page.map((r) => r.id));
  return c.json({
    items: page.map((r) => {
      const m = related.get(r.id);
      return m ? { ...r, related: m } : r;
    }),
    next_offset: results.length > limit ? (query.offset ?? 0) + limit : null,
  });
});

app.get("/stats", async (c) => {
  const db = c.env.DB;
  const p = c.req.query();
  // Same window as /items, so a badge never promises more than the list shows.
  const win = buildStatsQuery({ days: p.days ? Number(p.days) || 14 : 14, from: p.from, to: p.to });
  const [cats, crit, sources] = await db.batch([
    db.prepare(win.sql).bind(...win.params),
    db.prepare(`SELECT count(*) AS n FROM items WHERE (in_kev = 1 OR cvss >= 9)
      AND coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 days')`),
    db.prepare("SELECT source, last_run, last_success, last_status, last_count FROM fetch_state ORDER BY source"),
  ]);
  // Feeds that need a look (stale/empty/failing), so the sidebar footer doesn't say "all OK" while a feed
  // has silently stopped publishing.
  const { assessedFeeds } = await loadHealth(db);
  const feed_issues = assessedFeeds
    .filter((f) => f.status !== "ok" && f.status !== "unknown")
    .map((f) => ({ feed: f.feed, status: f.status }));
  return c.json({ categories: cats.results, critical_24h: (crit.results[0] as { n: number })?.n ?? 0, sources: sources.results, feed_issues });
});

// Settings > Kesehatan sumber: every source's last run plus per-feed health (silent-zero feeds show up).
app.get("/health", async (c) => {
  const hours = Math.min(Math.max(Number(c.env.STALE_HOURS) || 6, 2), 72);
  const now = Date.now();
  const { sources, feeds, assessedFeeds } = await loadHealth(c.env.DB, now);
  const h = assessHealth(sources, now, hours, feeds);
  return c.json({
    stale_hours: hours,
    stalled: h.stalled,
    failing: h.failing.map((f) => f.source),
    sources,
    feeds: assessedFeeds,
  });
});

// Right-hand panel on wide screens: what deserves attention right now.
app.get("/highlights", cached(300), async (c) => {
  const db = c.env.DB;
  const cols = "id, category, source, title, url, cvss, epss, in_kev, has_exploit, event_start, event_end, extra, watch_hits, priority";
  const [crit, events, watch, bounty] = await db.batch<Record<string, unknown>>([
    db.prepare(`SELECT ${cols} FROM v_items WHERE category = 'cve' AND is_critical = 1
      AND coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-3 days')
      ORDER BY priority DESC, coalesce(published_at, fetched_at) DESC LIMIT 6`),
    db.prepare(`SELECT ${cols} FROM v_items WHERE category = 'event' AND event_start >= ${ISO_NOW}
      ORDER BY event_start ASC LIMIT 6`),
    db.prepare(`SELECT ${cols} FROM v_items WHERE is_watched = 1 AND category <> 'event'
      AND coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-3 days')
      ORDER BY priority DESC LIMIT 6`),
    db.prepare(`SELECT ${cols} FROM v_items WHERE category = 'bounty' AND json_extract(extra, '$.kind') = 'new'
      AND coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-7 days')
      ORDER BY coalesce(published_at, fetched_at) DESC LIMIT 5`),
  ]);
  return c.json({
    critical: crit.results.map(parseItem),
    events: events.results.map(parseItem),
    watch: watch.results.map(parseItem),
    bounty: bounty.results.map(parseItem),
  });
});

app.get("/tags", cached(600), async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT j.value AS tag, count(*) AS n FROM items, json_each(items.tags) j
     WHERE coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-14 days')
       AND j.value NOT LIKE 'cwe-%' AND j.value NOT IN ('critical', 'kev', 'exploit-available')
     GROUP BY j.value ORDER BY n DESC LIMIT 30`,
  ).all();
  return c.json(results);
});

// Options for the filter panel: which sources actually have items, so the list never offers dead ends.
app.get("/facets", cached(600), async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT source, category, count(*) AS n FROM items
     WHERE coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-90 days')
        OR (category = 'event' AND coalesce(event_end, event_start) >= ${ISO_NOW})
     GROUP BY source, category ORDER BY n DESC`,
  ).all();
  return c.json({ sources: results });
});

const setState = (field: "read_at" | "bookmarked_at", on: boolean) => async (c: any) => {
  const id = decodeURIComponent(c.req.param("id"));
  if (!ID_RE.test(id)) return c.json({ error: "bad id" }, 400);
  // Read state follows the story: reading a cluster's card marks the other outlets' copies too, so they
  // don't resurface as unread under a source filter or search.
  const scope =
    field === "read_at"
      ? "WHERE id = ?1 OR id IN (SELECT item_id FROM item_cluster WHERE cluster_id = ?1)"
      : "WHERE id = ?1";
  await c.env.DB.prepare(
    `INSERT INTO item_state (item_id, ${field}) SELECT id, ${on ? ISO_NOW : "NULL"} FROM items ${scope}
     ON CONFLICT(item_id) DO UPDATE SET ${field} = excluded.${field}`,
  ).bind(id).run();
  return c.json({ ok: true });
};
app.put("/items/:id/read", setState("read_at", true));
app.delete("/items/:id/read", setState("read_at", false));
app.put("/items/:id/bookmark", setState("bookmarked_at", true));
app.delete("/items/:id/bookmark", setState("bookmarked_at", false));

app.post("/items/read-all", async (c) => {
  // category: one or more (comma-separated) known categories; absent = everything.
  const cats = (c.req.query("category") ?? "").split(",").filter((x) => (CATEGORIES as readonly string[]).includes(x));
  await c.env.DB.prepare(
    `INSERT INTO item_state (item_id, read_at)
     SELECT id, ${ISO_NOW} FROM items WHERE (?1 IS NULL OR category IN (SELECT value FROM json_each(?1)))
       AND coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 days')
     ON CONFLICT(item_id) DO UPDATE SET read_at = coalesce(item_state.read_at, excluded.read_at)`,
  ).bind(cats.length ? JSON.stringify(cats) : null).run();
  return c.json({ ok: true });
});

app.get("/watchlist", async (c) => {
  const { results } = await c.env.DB.prepare("SELECT id, term, kind, weight FROM watchlist ORDER BY weight DESC, term").all();
  return c.json(results);
});

app.post("/watchlist", async (c) => {
  const body = await c.req.json<{ term?: string; kind?: string; weight?: number }>().catch(() => ({}) as never);
  const term = (body.term ?? "").trim();
  if (term.length < 2 || term.length > 60) return c.json({ error: "term must be 2-60 chars" }, 400);
  const kind = ["vendor", "product", "keyword"].includes(body.kind ?? "") ? body.kind : "keyword";
  const weight = Math.min(Math.max(Math.trunc(Number(body.weight) || 30), 5), 100);
  const row = await c.env.DB.prepare(
    `INSERT INTO watchlist (term, kind, weight) VALUES (?, ?, ?)
     ON CONFLICT(term) DO UPDATE SET kind = excluded.kind, weight = excluded.weight RETURNING id, term`,
  ).bind(term, kind, weight).first<{ id: number; term: string }>();
  // Match the term against stored items right away, so old items are re-ranked instantly.
  const matched = row ? await indexTerm(c.env.DB, row.id, row.term) : 0;
  await invalidate(c.req.url, ["/api/highlights"]);
  return c.json({ ok: true, matched }, 201);
});

app.delete("/watchlist/:id", async (c) => {
  const id = Number(c.req.param("id"));
  if (!Number.isInteger(id)) return c.json({ error: "bad id" }, 400);
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM item_watch WHERE watch_id = ?").bind(id),
    c.env.DB.prepare("DELETE FROM watchlist WHERE id = ?").bind(id),
  ]);
  await invalidate(c.req.url, ["/api/highlights"]);
  return c.json({ ok: true });
});

// Manual digest trigger, limited to once a minute so it cannot be used to spam the chat (pentest F5).
app.post("/digest/test", async (c) => {
  const db = c.env.DB;
  const claimed = await db
    .prepare(
      `INSERT INTO alert_state (key, value, updated_at) VALUES ('digest_test', '', ${ISO_NOW})
       ON CONFLICT(key) DO UPDATE SET updated_at = excluded.updated_at
       WHERE alert_state.updated_at < strftime('%Y-%m-%dT%H:%M:%SZ','now','-60 seconds')`,
    )
    .run();
  if (!claimed.meta.changes) return c.json({ sent: false, reason: "dibatasi 1x per menit, coba lagi sebentar" });
  return c.json(await sendDigest(c.env));
});

app.notFound((c) => c.json({ error: "not found" }, 404));
app.onError((err, c) => {
  console.error(err);
  return c.json({ error: "internal error" }, 500);
});

export default {
  fetch: app.fetch,
  // Cron Triggers (wrangler.jsonc): the daily digest, and every 2 hours the fetch dispatch + source health check.
  async scheduled(event: ScheduledController, env: Env, ctx: ExecutionContext) {
    if (event.cron === DIGEST_CRON) {
      ctx.waitUntil(sendDigest(env).then((r) => console.log("digest", JSON.stringify(r))));
      return;
    }
    ctx.waitUntil(
      Promise.allSettled([dispatchFetch(env), checkSources(env)]).then(([d, h]) =>
        console.log("ops", JSON.stringify({ dispatch: d, health: h })),
      ),
    );
  },
} satisfies ExportedHandler<Env>;

export { app };
