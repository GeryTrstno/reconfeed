/// <reference types="node" />
// Sprint 2: watchlist matches are materialized in item_watch, by whole word, and terms added from the
// UI are matched against stored items immediately.
import type { DatabaseSync } from "node:sqlite";
import { beforeEach, describe, expect, it } from "vitest";
import { app } from "../worker/index";
import { haystack, termPattern } from "../worker/watch";
import { d1, schemaDb } from "./d1shim";

describe("termPattern (whole word, same rule as the fetcher)", () => {
  const hit = (term: string, text: string) => termPattern(term).test(text);
  it("matches whole words case-insensitively", () => {
    expect(hit("go", "New Go toolchain release")).toBe(true);
    expect(hit("fortinet", "FORTINET FortiOS bug")).toBe(true);
    expect(hit("node.js", "Node.js 24 security release")).toBe(true);
  });
  it("does not match inside other words", () => {
    expect(hit("go", "Google patches Chrome")).toBe(false);
    expect(hit("go", "Cargo build scripts")).toBe(false);
    expect(hit("php", "phpMyAdmin XSS")).toBe(false);
  });
  it("treats regex characters literally", () => {
    expect(hit("c++", "a c++ parser")).toBe(true);
    expect(hit("a.b", "axb")).toBe(false);
  });
  it("builds the haystack from title, summary and tags", () => {
    expect(haystack("T", null, '["rce","fortinet"]')).toBe("T  rce fortinet");
    expect(haystack("T", "S", "not json")).toBe("T S ");
  });
});

let db: DatabaseSync;
let env: Record<string, unknown>;
const now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
beforeEach(() => {
  db = schemaDb();
  const ins = db.prepare("INSERT INTO items (id, category, source, title, summary, tags, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
  ins.run("cve:CVE-2026-1", "cve", "nvd", "Fortinet FortiOS RCE", null, '["rce"]', now);
  ins.run("news:a", "news", "rss", "Google fixes Chrome zero-day", "Go nowhere", "[]", now);
  ins.run("news:b", "news", "rss", "Gopher conference", null, "[]", now);
  env = { DB: d1(db), AUTH_DISABLED: "true" };
});
const call = (path: string, method = "GET", body?: unknown) =>
  app.request(
    `/api${path}`,
    { method, headers: { "X-ReconFeed": "1", "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined },
    env,
  );
const watched = () => (db.prepare("SELECT item_id FROM item_watch ORDER BY item_id").all() as { item_id: string }[]).map((r) => r.item_id);

describe("watchlist API keeps item_watch in sync", () => {
  it("backfills a new term against stored items by whole word", async () => {
    const res = await call("/watchlist", "POST", { term: "go", weight: 40 });
    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({ ok: true, matched: 1 });
    expect(watched()).toEqual(["news:a"]); // summary "Go nowhere"; not "Google" or "Gopher"
  });

  it("drives the watch filter, priority and watch_hits", async () => {
    await call("/watchlist", "POST", { term: "fortinet", weight: 60 });
    const res = await call("/items?watch=1");
    const { items } = (await res.json()) as { items: { id: string; watch_hits: string[]; priority: number }[] };
    expect(items.map((i) => i.id)).toEqual(["cve:CVE-2026-1"]);
    expect(items[0].watch_hits).toEqual(["fortinet"]);
    const base = db.prepare("SELECT priority FROM v_items WHERE id = 'news:b'").get() as { priority: number };
    expect(items[0].priority).toBeGreaterThan(base.priority);
  });

  it("re-posting a term re-matches it, deleting a term drops its matches", async () => {
    await call("/watchlist", "POST", { term: "chrome" });
    await call("/watchlist", "POST", { term: "chrome", weight: 80 });
    expect(watched()).toEqual(["news:a"]);
    const { id } = db.prepare("SELECT id FROM watchlist WHERE term = 'chrome'").get() as { id: number };
    expect((await call(`/watchlist/${id}`, "DELETE")).status).toBe(200);
    expect(watched()).toEqual([]);
  });

  it("serves aggregate endpoints without an edge cache (tests, local dev)", async () => {
    for (const p of ["/tags", "/facets", "/highlights"]) expect((await call(p)).status).toBe(200);
  });
});
