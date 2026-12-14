/// <reference types="node" />
// Minimal D1 emulation over node:sqlite (D1 is SQLite), enough for the Worker's API routes in tests.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function d1(db: DatabaseSync) {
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
  return {
    prepare: (sql: string) => stmt(sql),
    async batch(stmts: ReturnType<typeof stmt>[]) {
      db.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.all());
        db.exec("COMMIT");
        return out;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
  };
}

/** Fresh in-memory database with the real schema (vitest runs from web/). */
export function schemaDb(): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(resolve(process.cwd(), "../db/schema.sql"), "utf8"));
  return db;
}
