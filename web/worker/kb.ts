// Exploit knowledge base: the product list, and the CVEs of the products in a stack. The versions are compared in the
// browser (src/stackCheck.ts): the stack itself never has to leave it, and the Worker stays within its 10 ms of CPU.
import { Hono } from "hono";
import type { Component, KbCve, KbResult } from "../src/stackCheck";
import { checkStack, componentKeys, type Finding } from "../src/stackCheck";
import { normalize, type ProductKey } from "../src/products";
import type { Affected } from "../src/versions";
import { cached } from "./cache";
import type { Env } from "./env";
import { readState } from "./state";

const JSON_TYPE = { "Content-Type": "application/json" };
export const MAX_KEYS = 8; // per request; the browser packs them by size
const MAX_CVES = 400; // per product: the most useful ones; a few operating systems have more

/** Same idea as exploitScore() in src/stackCheck.ts, for choosing what fits under the limit. */
const IMPORTANCE = `(k.kev IS NOT NULL) * 60 + (k.msf <> '[]') * 40 + (k.nuclei IS NOT NULL) * 25 + (k.edb <> '[]') * 8
  + coalesce(k.ssvc LIKE 'active%', 0) * 30 + coalesce(k.epss, 0) * 40 + coalesce(k.cvss, 0) * 3`;

const FIELDS = `'cve', k.cve, 'name', k.name, 'title', k.title, 'published', k.published, 'cvss', k.cvss, 'vector', k.vector,
  'ssvc', k.ssvc, 'epss', k.epss, 'cwes', json(k.cwes), 'kev', k.kev, 'ransomware', k.ransomware, 'msf', json(k.msf),
  'nuclei', k.nuclei, 'edb', json(k.edb), 'changed_at', k.changed_at`;

/** One product: SQLite builds the JSON, so the Worker only passes a string on. */
export const MATCH_SQL = `SELECT (SELECT count(*) FROM kb_product WHERE product = ?1 AND vendor = ?2) AS total,
  (SELECT json_group_array(json(x.cve)) FROM (
     SELECT json_object(${FIELDS}, 'affected', json(coalesce(
         (SELECT a.value FROM json_each(k.products) a
          WHERE json_extract(a.value, '$.p') = ?1 AND json_extract(a.value, '$.v') = ?2 LIMIT 1), '{"r":["*"]}'))) AS cve
     FROM kb_product p CROSS JOIN kb_cve k ON k.cve = p.cve
     WHERE p.product = ?1 AND p.vendor = ?2 ORDER BY ${IMPORTANCE} DESC LIMIT ${MAX_CVES}) x) AS cves`;

export function parseKeys(value: unknown): ProductKey[] | null {
  if (!Array.isArray(value) || !value.length || value.length > MAX_KEYS) return null;
  const ok = value.every((k) => Array.isArray(k) && k.length === 2 && k.every((s) => typeof s === "string" && s.length <= 80));
  return ok ? (value as ProductKey[]) : null;
}

export const kb = new Hono<{ Bindings: Env }>();

/** Every product with its number of CVEs: [[product, vendor, n], ...], written by the fetcher. */
kb.get("/kb/products", cached(3600), async (c) => c.body((await readState(c.env.DB, "kb_products")) ?? "[]", 200, JSON_TYPE));

kb.post("/kb/match", async (c) => {
  const body = await c.req.json<{ keys?: unknown }>().catch(() => null);
  const keys = parseKeys(body?.keys);
  if (!keys) return c.json({ error: `keys must be 1-${MAX_KEYS} [product, vendor] pairs` }, 400);
  const st = c.env.DB.prepare(MATCH_SQL);
  const rows = await c.env.DB.batch<{ total: number; cves: string }>(keys.map(([product, vendor]) => st.bind(product, vendor)));
  const parts = rows.map(({ results: [r] }, i) =>
    `{"product":${JSON.stringify(keys[i][0])},"vendor":${JSON.stringify(keys[i][1])},"total":${r.total},"cves":${r.cves}}`);
  return c.body(`[${parts.join(",")}]`, 200, JSON_TYPE);
});

/** Trends of the last weeks, computed by the fetcher (fetcher/reconfeed/trends.py). */
kb.get("/trends", cached(1800), async (c) => c.body((await readState(c.env.DB, "trends")) ?? "null", 200, JSON_TYPE));

// --- What is new for a saved stack ---------------------------------------------------------------------------------------
export type RecentCve = Omit<KbCve, "affected"> & { products: Affected[] };

/** CVEs that became relevant after `since`: published, added to KEV, or a new exploit. Looks back two weeks at most. */
export async function recentCves(db: D1Database, since: string, limit = 500): Promise<RecentCve[]> {
  // The literal date is the condition of the partial index idx_kb_cve_changed.
  const { results } = await db.prepare(
    `SELECT json_object(${FIELDS}, 'products', json(k.products)) AS row FROM kb_cve k
     WHERE k.changed_at >= '2026-12-01' AND k.changed_at > max(?1, strftime('%Y-%m-%dT%H:%M:%SZ','now','-14 days'))
     ORDER BY ${IMPORTANCE} DESC LIMIT ?2`,
  ).bind(since, limit).all<{ row: string }>();
  return results.map((r) => JSON.parse(r.row) as RecentCve);
}

/** The recent CVEs by product, built once for all stacks: the Worker has 10 ms of CPU per request. */
export interface RecentIndex {
  /** "product|vendor" */
  byKey: Map<string, { cve: RecentCve; affected: Affected }[]>;
  vendors: Map<string, string[]>;
}

export function indexRecent(recent: readonly RecentCve[]): RecentIndex {
  const byKey: RecentIndex["byKey"] = new Map();
  const vendors: RecentIndex["vendors"] = new Map();
  for (const cve of recent) {
    for (const affected of cve.products) {
      const key = `${affected.p}|${affected.v}`;
      const list = byKey.get(key);
      if (list) list.push({ cve, affected });
      else {
        byKey.set(key, [{ cve, affected }]);
        const known = vendors.get(affected.p);
        if (known) known.push(affected.v);
        else vendors.set(affected.p, [affected.v]);
      }
    }
  }
  return { byKey, vendors };
}

/** The recent CVEs that affect these components, most useful first. */
export function matchRecent(saved: readonly Component[], recent: RecentIndex, since: string): Finding[] {
  // Components that had no product on file when the stack was saved get one when a new CVE names it.
  const components = saved.map((c): Component => {
    if (c.manual || c.keys.length || c.related.length) return c;
    const product = normalize(c.name);
    return { ...c, keys: (recent.vendors.get(product) ?? []).map((vendor) => [product, vendor] as const) };
  });
  const results = componentKeys(components).flatMap(([product, vendor]): KbResult[] => {
    const cves = (recent.byKey.get(`${product}|${vendor}`) ?? [])
      .filter((r) => r.cve.changed_at > since)
      .map(({ cve: { products: _all, ...cve }, affected }) => ({ ...cve, affected }));
    return cves.length ? [{ product, vendor, total: cves.length, cves }] : [];
  });
  return checkStack(components, results).findings;
}
