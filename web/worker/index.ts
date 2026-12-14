import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
import { accessAuth } from "./auth";
import { sendDigest } from "./digest";
import { cached, invalidate } from "./cache";
import { checkSources, dispatchFetch } from "./ops";
import { indexTerm } from "./watch";
import type { Env } from "./env";
import { buildItemsQuery, CATEGORIES, ISO_NOW, type ItemQuery } from "./query";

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

function parseItem(row: Record<string, unknown>) {
  return {
    ...row,
    tags: JSON.parse((row.tags as string) || "[]"),
    extra: JSON.parse((row.extra as string) || "{}"),
    watch_hits: JSON.parse((row.watch_hits as string) || "[]"),
    in_kev: !!row.in_kev,
    has_exploit: !!row.has_exploit,
    is_critical: !!row.is_critical,
  };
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
  return c.json({
    items: results.slice(0, limit).map(parseItem),
    next_offset: results.length > limit ? (query.offset ?? 0) + limit : null,
  });
});

app.get("/stats", async (c) => {
  const db = c.env.DB;
  const [cats, crit, sources] = await db.batch([
    db.prepare(`SELECT category, count(*) AS total,
        sum(CASE WHEN s.read_at IS NULL THEN 1 ELSE 0 END) AS unread
      FROM items i LEFT JOIN item_state s ON s.item_id = i.id
      WHERE coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-14 days')
         OR (category = 'event' AND event_end >= ${ISO_NOW})
      GROUP BY category`),
    db.prepare(`SELECT count(*) AS n FROM items WHERE (in_kev = 1 OR cvss >= 9)
      AND coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 days')`),
    db.prepare("SELECT source, last_run, last_success, last_status, last_count FROM fetch_state ORDER BY source"),
  ]);
  return c.json({ categories: cats.results, critical_24h: (crit.results[0] as { n: number })?.n ?? 0, sources: sources.results });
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
  await c.env.DB.prepare(
    `INSERT INTO item_state (item_id, ${field}) SELECT id, ${on ? ISO_NOW : "NULL"} FROM items WHERE id = ?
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
