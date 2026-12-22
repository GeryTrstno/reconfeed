// Saved filters: a name for a URL hash, with the number of new matches and an optional Telegram alert.
import { Hono } from "hono";
import { itemsParams, parseFilters, serializeFilters, TAB_KEYS } from "../src/filters";
import type { Env } from "./env";
import { buildArrivals, ISO_NOW, parseItemQuery, type ItemQuery } from "./query";

const MAX_VIEWS = 30;
const COUNT_LIMIT = 100;

export interface ViewRow {
  id: number;
  name: string;
  query: string;
  alert: number;
  seen_at: string;
  alert_since: string;
}

/** The hash as the app would write it itself, whatever was sent. */
export const cleanHash = (hash: unknown): string =>
  serializeFilters(parseFilters(typeof hash === "string" ? hash.slice(0, 2000) : "", TAB_KEYS));

/** The query behind a hash. Bookmarks are a list of their own, not a filter that new items can match. */
export function viewQuery(hash: string): ItemQuery {
  const f = parseFilters(hash, TAB_KEYS);
  return parseItemQuery(Object.fromEntries(new URLSearchParams(itemsParams({ ...f, tab: f.tab === "bookmarks" ? "all" : f.tab }))));
}

/** The later of two moments, one of them "N days before now". */
export const notBefore = (since: string, now: Date, days: number): string => {
  const floor = new Date(now.getTime() - days * 86400_000).toISOString().replace(/\.\d+Z$/, "Z");
  return since > floor ? since : floor;
};

export const views = new Hono<{ Bindings: Env }>();

views.get("/views", async (c) => {
  const { results } = await c.env.DB.prepare(`SELECT id, name, query, alert, seen_at FROM saved_view ORDER BY id LIMIT ${MAX_VIEWS}`).all<ViewRow>();
  const now = new Date();
  const counts = results.length
    ? await c.env.DB.batch<{ n: number }>(results.map((v) => {
        const { sql, params } = buildArrivals(viewQuery(v.query), notBefore(v.seen_at, now, 7), COUNT_LIMIT, { count: true });
        return c.env.DB.prepare(sql).bind(...params);
      }))
    : [];
  return c.json(results.map((v, i) => ({ id: v.id, name: v.name, query: v.query, alert: !!v.alert, fresh: counts[i].results[0]?.n ?? 0 })));
});

const readName = (v: unknown) => (typeof v === "string" ? v.trim().slice(0, 40) : "");

views.post("/views", async (c) => {
  const body = await c.req.json<{ name?: unknown; query?: unknown; alert?: unknown }>().catch(() => null);
  const name = readName(body?.name);
  const query = cleanHash(body?.query);
  if (!name || !query) return c.json({ error: "name and at least one filter are required" }, 400);
  const row = await c.env.DB.prepare(
    `INSERT INTO saved_view (name, query, alert) SELECT ?1, ?2, ?3 WHERE (SELECT count(*) FROM saved_view) < ${MAX_VIEWS} RETURNING id`,
  ).bind(name, query, body?.alert ? 1 : 0).first<{ id: number }>();
  return row ? c.json({ id: row.id }, 201) : c.json({ error: `at most ${MAX_VIEWS} saved filters` }, 409);
});

views.put("/views/:id{[0-9]+}", async (c) => {
  const body = await c.req.json<{ name?: unknown; alert?: unknown; seen?: unknown }>().catch(() => null);
  const set: string[] = [];
  const params: unknown[] = [Number(c.req.param("id"))];
  if (readName(body?.name)) {
    params.push(readName(body?.name));
    set.push(`name = ?${params.length}`);
  }
  if (typeof body?.alert === "boolean") {
    params.push(body.alert ? 1 : 0);
    set.push(`alert = ?${params.length}`);
    if (body.alert) set.push(`alert_since = ${ISO_NOW}`);
  }
  if (body?.seen === true) set.push(`seen_at = ${ISO_NOW}`);
  if (!set.length) return c.json({ error: "nothing to change" }, 400);
  const r = await c.env.DB.prepare(`UPDATE saved_view SET ${set.join(", ")} WHERE id = ?1`).bind(...params).run();
  return r.meta.changes ? c.json({ ok: true }) : c.json({ error: "not found" }, 404);
});

views.delete("/views/:id{[0-9]+}", async (c) => {
  await c.env.DB.prepare("DELETE FROM saved_view WHERE id = ?").bind(Number(c.req.param("id"))).run();
  return c.json({ ok: true });
});
