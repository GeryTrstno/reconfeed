// Bug bounty programs: the catalogue, one program with its targets, and which ones are followed.
import { Hono } from "hono";
import { invalidate } from "./cache";
import type { Env } from "./env";
import { parseItem } from "./item";

const ID_RE = /^[a-z]{2,20}:[\w.-]{1,100}$/;

export const programs = new Hono<{ Bindings: Env }>();

programs.get("/programs", async (c) => {
  // SQLite builds the list (900 programs) as one string; parsing and printing it again would cost CPU time for nothing.
  const [list, follow] = await c.env.DB.batch<{ rows: string }>([
    c.env.DB.prepare(
      `SELECT json_group_array(json(x.p)) AS rows FROM (
         SELECT json_object('id', id, 'platform', platform, 'name', name, 'url', url, 'bounty', bounty, 'min', min_bounty,
           'max', max_bounty, 'currency', currency, 'assets', json(assets), 'wildcards', wildcards, 'targets', targets_count,
           'first_seen', first_seen, 'changed_at', changed_at) AS p
         FROM bounty_program WHERE active = 1 ORDER BY coalesce(changed_at, first_seen) DESC, name COLLATE NOCASE) x`,
    ),
    c.env.DB.prepare("SELECT json_group_array(program_id) AS rows FROM bounty_follow"),
  ]);
  return c.body(`{"programs":${list.results[0].rows},"followed":${follow.results[0].rows}}`, 200, { "Content-Type": "application/json" });
});

programs.get("/programs/:id", async (c) => {
  const id = c.req.param("id");
  if (!ID_RE.test(id)) return c.json({ error: "bad id" }, 400);
  const [program, activity] = await c.env.DB.batch<Record<string, unknown>>([
    c.env.DB.prepare("SELECT targets FROM bounty_program WHERE id = ?").bind(id),
    // Its feed items: `bounty:<program>` when it was new, `bounty:<program>:<hash>` for each scope change.
    c.env.DB.prepare(
      `SELECT * FROM v_items WHERE id = 'bounty:' || ?1 OR (id > 'bounty:' || ?1 || ':' AND id < 'bounty:' || ?1 || ';')
       ORDER BY published_at DESC LIMIT 10`,
    ).bind(id),
  ]);
  if (!program.results.length) return c.json({ error: "not found" }, 404);
  const targets = program.results[0].targets as string;
  return c.body(`{"targets":${targets},"activity":${JSON.stringify(activity.results.map(parseItem))}}`, 200, { "Content-Type": "application/json" });
});

programs.put("/programs/:id/follow", async (c) => {
  const id = c.req.param("id");
  if (!ID_RE.test(id)) return c.json({ error: "bad id" }, 400);
  await c.env.DB.prepare("INSERT INTO bounty_follow (program_id) SELECT id FROM bounty_program WHERE id = ? ON CONFLICT DO NOTHING").bind(id).run();
  await invalidate(c.req.url, ["/api/highlights"]);
  return c.json({ ok: true });
});

programs.delete("/programs/:id/follow", async (c) => {
  await c.env.DB.prepare("DELETE FROM bounty_follow WHERE program_id = ?").bind(c.req.param("id")).run();
  await invalidate(c.req.url, ["/api/highlights"]);
  return c.json({ ok: true });
});
