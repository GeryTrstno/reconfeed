// Saved stacks of "Cek Stack": one per engagement or client.
import { Hono } from "hono";
import type { Component } from "../src/stackCheck";
import type { ProductKey } from "../src/products";
import type { Env } from "./env";
import { indexRecent, matchRecent, recentCves } from "./kb";
import { ISO_NOW } from "./query";

export const MAX_STACK = 60_000; // characters of pasted text that are kept; the components are kept in any case
const MAX_BODY = 400_000;
const MAX_ENGAGEMENTS = 100;
const MAX_COMPONENTS = 400;

export interface EngagementRow {
  id: number;
  name: string;
  components: string;
  alert: number;
  checked_at: string;
  alert_since: string;
  updated_at: string;
}

const text = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");

/** Only the known fields, within limits: this is stored and later rendered and sent to Telegram. */
export function cleanComponents(value: unknown): Component[] {
  if (!Array.isArray(value)) return [];
  const keys = (v: unknown): ProductKey[] =>
    (Array.isArray(v) ? v : []).filter((k) => Array.isArray(k) && typeof k[0] === "string" && typeof k[1] === "string").slice(0, 12)
      .map((k) => [text(k[0], 80), text(k[1], 80)]);
  return value.slice(0, MAX_COMPONENTS).flatMap((raw): Component[] => {
    const c = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
    const name = text(c.name, 80);
    if (!name) return [];
    return [{
      id: text(c.id, 200), name, version: text(c.version, 80) || null, distro: c.distro === true,
      at: (Array.isArray(c.at) ? c.at : []).filter((a) => typeof a === "string").slice(0, 50).map((a) => text(a, 100)),
      keys: keys(c.keys), related: keys(c.related),
      ...(typeof c.alt === "string" ? { alt: text(c.alt, 40) } : {}), ...(c.manual === true ? { manual: true } : {}),
    }];
  });
}

export const parseComponents = (value: string): Component[] => {
  try {
    return cleanComponents(JSON.parse(value));
  } catch {
    return [];
  }
};

/** New CVEs per engagement since it was last looked at. */
export async function countFresh(db: D1Database, rows: Pick<EngagementRow, "id" | "components" | "checked_at">[]): Promise<Map<number, number>> {
  if (!rows.length) return new Map();
  const since = rows.reduce((min, r) => (r.checked_at < min ? r.checked_at : min), rows[0].checked_at);
  const recent = indexRecent(await recentCves(db, since));
  return new Map(rows.map((r) => [r.id, matchRecent(parseComponents(r.components), recent, r.checked_at).length]));
}

export const engagements = new Hono<{ Bindings: Env }>();

engagements.get("/engagements", async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT id, name, components, alert, checked_at, alert_since, updated_at FROM engagement ORDER BY updated_at DESC LIMIT ${MAX_ENGAGEMENTS}`,
  ).all<EngagementRow>();
  const fresh = await countFresh(c.env.DB, results);
  return c.json(results.map((r) => ({
    id: r.id, name: r.name, alert: !!r.alert, checked_at: r.checked_at, updated_at: r.updated_at,
    components: parseComponents(r.components).length, fresh: fresh.get(r.id) ?? 0,
  })));
});

engagements.get("/engagements/:id{[0-9]+}", async (c) => {
  const row = await c.env.DB.prepare("SELECT * FROM engagement WHERE id = ?").bind(Number(c.req.param("id"))).first<EngagementRow & { stack: string }>();
  if (!row) return c.json({ error: "not found" }, 404);
  return c.json({ ...row, alert: !!row.alert, components: parseComponents(row.components) });
});

interface Body {
  name?: unknown;
  stack?: unknown;
  components?: unknown;
  alert?: unknown;
  /** The user has seen the findings: what counts as new starts now. */
  checked?: unknown;
}

async function readBody(req: { text(): Promise<string> }): Promise<Body | null> {
  const raw = await req.text();
  if (raw.length > MAX_BODY) return null;
  try {
    const body = JSON.parse(raw);
    return body && typeof body === "object" ? body : null;
  } catch {
    return null;
  }
}

engagements.post("/engagements", async (c) => {
  const body = await readBody(c.req);
  const name = text(body?.name, 80).trim();
  const components = cleanComponents(body?.components);
  if (!body || !name || !components.length) return c.json({ error: "name and components are required" }, 400);
  const row = await c.env.DB.prepare(
    `INSERT INTO engagement (name, stack, components, alert)
     SELECT ?1, ?2, ?3, ?4 WHERE (SELECT count(*) FROM engagement) < ${MAX_ENGAGEMENTS} RETURNING id`,
  ).bind(name, text(body.stack, MAX_STACK), JSON.stringify(components), body.alert ? 1 : 0).first<{ id: number }>();
  return row ? c.json({ id: row.id }, 201) : c.json({ error: `at most ${MAX_ENGAGEMENTS} engagements` }, 409);
});

engagements.put("/engagements/:id{[0-9]+}", async (c) => {
  const body = await readBody(c.req);
  if (!body) return c.json({ error: "bad request" }, 400);
  const set: string[] = [];
  const params: unknown[] = [Number(c.req.param("id"))];
  const put = (column: string, value: unknown) => {
    params.push(value);
    set.push(`${column} = ?${params.length}`);
  };
  if (typeof body.name === "string" && body.name.trim()) put("name", text(body.name, 80).trim());
  if (typeof body.alert === "boolean") {
    put("alert", body.alert ? 1 : 0);
    if (body.alert) set.push(`alert_since = ${ISO_NOW}`); // from now on, not the backlog
  }
  if (body.components !== undefined) {
    const components = cleanComponents(body.components);
    if (!components.length) return c.json({ error: "components are required" }, 400);
    put("components", JSON.stringify(components));
    // Without the text it is the app bringing the recognised products up to date, not an edit.
    if (typeof body.stack === "string") {
      put("stack", text(body.stack, MAX_STACK));
      set.push(`updated_at = ${ISO_NOW}`);
    }
  }
  if (body.checked === true) set.push(`checked_at = ${ISO_NOW}`);
  if (!set.length) return c.json({ error: "nothing to change" }, 400);
  const r = await c.env.DB.prepare(`UPDATE engagement SET ${set.join(", ")} WHERE id = ?1`).bind(...params).run();
  return r.meta.changes ? c.json({ ok: true }) : c.json({ error: "not found" }, 404);
});

engagements.delete("/engagements/:id{[0-9]+}", async (c) => {
  await c.env.DB.prepare("DELETE FROM engagement WHERE id = ?").bind(Number(c.req.param("id"))).run();
  return c.json({ ok: true });
});
