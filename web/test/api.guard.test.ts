/// <reference types="node" />
// End-to-end checks of the API's write guard (F7) and the digest rate limit (F5), with D1 emulated by
// node:sqlite over the real schema and auth in local-dev mode.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { beforeEach, describe, expect, it } from "vitest";
import { app } from "../worker/index";

function d1(db: DatabaseSync) {
  const stmt = (sql: string, params: unknown[] = []) => ({
    bind: (...p: unknown[]) => stmt(sql, p),
    async run() {
      const r = db.prepare(sql).run(...(params as never[]));
      return { meta: { changes: Number(r.changes) } };
    },
    async all() {
      return { results: db.prepare(sql).all(...(params as never[])) };
    },
    async first() {
      return db.prepare(sql).get(...(params as never[])) ?? null;
    },
  });
  return { prepare: (sql: string) => stmt(sql) };
}

let env: Record<string, unknown>;
beforeEach(() => {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(resolve(process.cwd(), "../db/schema.sql"), "utf8"));
  db.exec("INSERT INTO items (id, category, source, title, fetched_at) VALUES ('cve:CVE-2026-1', 'cve', 'nvd', 't', '2026-12-14T00:00:00Z')");
  env = { DB: d1(db), AUTH_DISABLED: "true" };
});

const call = (path: string, method: string, headers: Record<string, string> = {}) =>
  app.request(`/api${path}`, { method, headers }, env);

describe("write guard (X-ReconFeed header)", () => {
  it("rejects state-changing requests without the header", async () => {
    expect((await call("/items/cve:CVE-2026-1/read", "PUT")).status).toBe(403);
    expect((await call("/watchlist/1", "DELETE")).status).toBe(403);
  });
  it("accepts them with the header, and never blocks reads", async () => {
    expect((await call("/items/cve:CVE-2026-1/read", "PUT", { "X-ReconFeed": "1" })).status).toBe(200);
    expect((await call("/watchlist", "GET")).status).toBe(200);
  });
});

describe("digest test rate limit", () => {
  it("allows one manual digest per minute", async () => {
    const h = { "X-ReconFeed": "1" };
    const first = await (await call("/digest/test", "POST", h)).json();
    const second = (await (await call("/digest/test", "POST", h)).json()) as { reason: string };
    expect(first).toMatchObject({ sent: false, reason: "telegram not configured" });
    expect(second.reason).toMatch(/1x per menit/);
  });
});
