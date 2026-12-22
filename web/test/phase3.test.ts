/// <reference types="node" />
// Phase 3: per-feed health endpoint, and cross-outlet story clusters (API + demo reimplementation).
import type { DatabaseSync } from "node:sqlite";
import { beforeEach, describe, expect, it } from "vitest";
import { decorate, queryItems, stats, type RawItem } from "../src/demoQuery";
import { DEFAULT_FILTERS } from "../src/filters";
import type { Filters, Item } from "../src/types";
import { app } from "../worker/index";
import { d1, schemaDb } from "./d1shim";

const NOW = Date.now();
const iso = (hoursAgo: number) => new Date(NOW - hoursAgo * 3600_000).toISOString().replace(/\.\d+Z$/, "Z");

let db: DatabaseSync;
let env: Record<string, unknown>;
beforeEach(() => {
  db = schemaDb();
  const ins = db.prepare("INSERT INTO items (id, category, source, title, url, published_at, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
  ins.run("news:lead", "news", "bleepingcomputer", "Fortinet warns of FortiOS zero-day", "https://bc.example/a", iso(5), iso(5));
  ins.run("news:m1", "news", "thehackernews", "Fortinet confirms FortiOS zero-day", "https://thn.example/a", iso(3), iso(3));
  ins.run("news:m2", "news", "securityweek", "Fortinet patches FortiOS zero-day", "javascript:alert(1)", iso(2), iso(2));
  ins.run("news:solo", "news", "krebsonsecurity", "Hospital chain breach", "https://krebs.example/a", iso(1), iso(1));
  db.exec(`INSERT INTO item_cluster (item_id, cluster_id) VALUES
    ('news:lead', 'news:lead'), ('news:m1', 'news:lead'), ('news:m2', 'news:lead')`);
  env = { DB: d1(db), AUTH_DISABLED: "true" };
});
const call = (path: string, method = "GET") => app.request(`/api${path}`, { method, headers: { "X-ReconFeed": "1" } }, env);
const items = async (q = "") => ((await (await call(`/items?category=news${q}`)).json()) as { items: (Item & { related?: Item[] })[] }).items;

describe("GET /api/health", () => {
  it("returns sources and assessed feeds, worst first, hiding feeds no longer configured", async () => {
    db.exec(`INSERT INTO fetch_state (source, last_run, last_success, last_status, last_count) VALUES
      ('rss', '${iso(1)}', '${iso(1)}', 'ok', 12)`);
    const row = db.prepare(`INSERT INTO feed_health (source, feed, category, checked_at, entries, newest_at, last_new_at,
      last_count, stale_days, error) VALUES (?, ?, 'news', ?, ?, ?, ?, 0, ?, ?)`);
    row.run("rss", "bleepingcomputer", iso(1), 10, iso(2), iso(2), 3, null);
    row.run("rss", "techinasia", iso(1), 20, iso(24 * 60), null, 3, null);
    row.run("rss", "removed", iso(24 * 9), 0, null, null, 3, null);
    const body = (await (await call("/health")).json()) as { stalled: boolean; sources: unknown[]; feeds: { feed: string; status: string }[] };
    expect(body.stalled).toBe(false);
    expect(body.sources).toHaveLength(1);
    expect(body.feeds.map((f) => [f.feed, f.status])).toEqual([["techinasia", "stale"], ["bleepingcomputer", "ok"]]);
  });
});

describe("story clusters in the API", () => {
  it("shows one card per story with the other outlets attached", async () => {
    const list = await items();
    expect(list.map((i) => i.id)).toEqual(["news:solo", "news:lead"]);
    const lead = list.find((i) => i.id === "news:lead")!;
    expect(lead.related?.map((r) => r.source)).toEqual(["thehackernews", "securityweek"]);
    expect(list.find((i) => i.id === "news:solo")!.related).toBeUndefined();
  });

  it("shows members when filtering by source or searching", async () => {
    expect((await items("&source=securityweek")).map((i) => i.id)).toEqual(["news:m2"]);
    expect((await items("&q=confirms")).map((i) => i.id)).toEqual(["news:m1"]);
  });

  it("counts a story once in the sidebar badges", async () => {
    const s = (await (await call("/stats")).json()) as { categories: { category: string; total: number }[] };
    expect(s.categories.find((c) => c.category === "news")?.total).toBe(2);
  });

  it("marks the whole story read from its card", async () => {
    await call("/items/news%3Alead/read", "PUT");
    const read = db.prepare("SELECT item_id FROM item_state WHERE read_at IS NOT NULL ORDER BY item_id").all() as { item_id: string }[];
    expect(read.map((r) => r.item_id)).toEqual(["news:lead", "news:m1", "news:m2"]);
    await call("/items/news%3Am1/read", "PUT"); // a member alone only marks itself
    expect(db.prepare("SELECT count(*) AS n FROM item_state WHERE read_at IS NOT NULL").get()).toEqual({ n: 3 });
  });

  it("frees members when the lead item is pruned", async () => {
    db.exec("PRAGMA foreign_keys = ON; DELETE FROM items WHERE id = 'news:lead'");
    expect((await items()).map((i) => i.id)).toEqual(["news:solo", "news:m2", "news:m1"]);
  });
});

describe("story clusters in the demo", () => {
  const raw = (id: string, source: string, h: number, lead?: string): RawItem => ({
    id, category: "news", source, title: id, url: `https://x.example/${id}`, summary: null, lang: "en", published_at: iso(h),
    fetched_at: iso(h), tags: [], severity: null, cvss: null, epss: null, in_kev: false, has_exploit: false, event_start: null,
    event_end: null, extra: {}, ...(lead ? { cluster_lead: lead } : {}),
  });
  const state = { read: new Map(), bookmarks: new Map(), follows: new Set<string>() };
  const all = [raw("news:lead", "bc", 5), raw("news:m1", "thn", 3, "news:lead"), raw("news:solo", "krebs", 1), raw("news:orphan", "sw", 2, "news:gone")]
    .map((r) => decorate(r, [], state));
  const f = (over: Partial<Filters> = {}): Filters => ({ ...DEFAULT_FILTERS, tab: "news", ...over });

  it("folds members like the API", () => {
    const page = queryItems(all, f(), new Date(NOW)).items;
    expect(page.map((i) => i.id)).toEqual(["news:solo", "news:orphan", "news:lead"]);
    expect(page.find((i) => i.id === "news:lead")!.related?.map((r) => r.id)).toEqual(["news:m1"]);
    expect(queryItems(all, f({ sources: ["thn"] }), new Date(NOW)).items.map((i) => i.id)).toEqual(["news:m1"]);
    expect(stats(all, [], new Date(NOW)).categories[0].total).toBe(3);
    // search by source name, like the API
    expect(queryItems(all, f({ tab: "all", q: "Krebs" }), new Date(NOW)).items.map((i) => i.id)).toEqual(["news:solo"]);
  });
});

describe("search finds a source by name, across categories (follow-up)", () => {
  beforeEach(() => {
    db.prepare("INSERT INTO items (id, category, source, title, published_at, fetched_at) VALUES (?, 'biz', 'techinasia', ?, ?, ?)")
      .run("news:tia", "Korea's largest exits", iso(4), iso(4));
  });
  const all = async (q: string) =>
    ((await (await call(`/items?q=${encodeURIComponent(q)}`)).json()) as { items: Item[] }).items.map((i) => i.id);

  it("matches 'techinasia' / 'Tech in Asia' by source, from the Semua tab", async () => {
    expect(await all("techinasia")).toEqual(["news:tia"]);
    expect(await all("Tech in Asia")).toEqual(["news:tia"]);
    expect(await all("korea")).toEqual(["news:tia"]); // biz item found from Semua when searching
  });
  it("without a search, Semua stays CVE + news", async () => {
    expect((await items("")).length).toBeGreaterThan(0);
    const res = (await (await call("/items")).json()) as { items: Item[] };
    expect(res.items.map((i) => i.id)).not.toContain("news:tia");
  });
  it("stats lists feeds that need a look for the sidebar footer", async () => {
    db.prepare(`INSERT INTO feed_health (source, feed, category, checked_at, entries, newest_at, last_new_at, last_count, stale_days, error)
      VALUES ('rss', 'techinasia', 'biz', ?, 36, ?, NULL, 0, 3, NULL)`).run(iso(1), iso(24 * 5));
    const s = (await (await call("/stats")).json()) as { feed_issues: unknown[] };
    expect(s.feed_issues).toEqual([{ feed: "techinasia", status: "stale" }]);
  });
});
