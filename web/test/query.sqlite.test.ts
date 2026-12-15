/// <reference types="node" />
// Runs the generated SQL against the real schema in SQLite (D1 is SQLite), so filters are
// checked end to end rather than by string matching.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { beforeAll, describe, expect, it } from "vitest";
import { buildItemsQuery, buildStatsQuery, type ItemQuery } from "../worker/query";

let db: DatabaseSync;
const iso = (daysAgo: number) => new Date(Date.now() - daysAgo * 86400_000).toISOString().replace(/\.\d+Z$/, "Z");

beforeAll(() => {
  db = new DatabaseSync(":memory:");
  // vitest runs from web/ (package.json), like the db:local script
  db.exec(readFileSync(resolve(process.cwd(), "../db/schema.sql"), "utf8"));
  const ins = db.prepare(
    `INSERT INTO items (id, category, source, title, published_at, fetched_at, tags, severity, cvss, epss, in_kev, has_exploit)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const rows: [string, string, string, string, number, string[], string | null, number | null, number | null, number, number][] = [
    ["cve:A", "cve", "nvd", "Fortinet RCE", 1, ["rce"], "critical", 9.8, 0.92, 1, 1],
    ["cve:B", "cve", "nvd", "Laravel XSS", 2, ["xss", "cwe-79"], "medium", 5.4, 0.002, 0, 0],
    ["ghsa:C", "cve", "ghsa", "npm prototype pollution", 3, ["npm"], "moderate", 6.1, 0.03, 0, 0],
    ["cve:D", "cve", "nvd", "Old high", 40, ["rce"], "high", 8.1, 0.2, 0, 1],
    ["news:E", "news", "bleepingcomputer", "Ransomware news", 1, ["ransomware"], null, null, null, 0, 0],
  ];
  for (const [id, cat, src, title, ago, tags, sev, cvss, epss, kev, ex] of rows)
    ins.run(id, cat, src, title, iso(ago), iso(ago), JSON.stringify(tags), sev, cvss, epss, kev, ex);
});

const ids = (q: ItemQuery) => {
  const { sql, params } = buildItemsQuery(q);
  return (db.prepare(sql).all(...(params as any[])) as { id: string }[]).map((r) => r.id).sort();
};

describe("filters against SQLite", () => {
  it("severity, with GHSA moderate counted as medium", () => {
    expect(ids({ severity: ["medium"] })).toEqual(["cve:B", "ghsa:C"]);
    expect(ids({ severity: ["critical", "high"], days: 90 })).toEqual(["cve:A", "cve:D"]);
  });
  it("CVSS range and EPSS minimum", () => {
    expect(ids({ cvss_min: 5, cvss_max: 7 })).toEqual(["cve:B", "ghsa:C"]);
    expect(ids({ epss_min: 0.01 })).toEqual(["cve:A", "ghsa:C"]);
  });
  it("KEV, exploit, sources and tags", () => {
    expect(ids({ kev: true })).toEqual(["cve:A"]);
    expect(ids({ exploit: true, days: 90 })).toEqual(["cve:A", "cve:D"]);
    expect(ids({ sources: ["ghsa", "bleepingcomputer"] })).toEqual(["ghsa:C", "news:E"]);
    expect(ids({ tags: ["xss", "ransomware"] })).toEqual(["cve:B", "news:E"]);
  });
  it("custom date range replaces the day window", () => {
    const d = (ago: number) => iso(ago).slice(0, 10);
    expect(ids({ from: d(45), to: d(30) })).toEqual(["cve:D"]);
    expect(ids({ from: d(2) })).toEqual(expect.arrayContaining(["cve:A", "news:E"]));
  });
  it("combines filters with AND", () => {
    expect(ids({ category: "cve", severity: ["critical"], kev: true, q: "fortinet" })).toEqual(["cve:A"]);
  });
});

describe("sidebar counts", () => {
  const totals = (q: Pick<ItemQuery, "days" | "from" | "to">) => {
    const { sql, params } = buildStatsQuery(q);
    const rows = db.prepare(sql).all(...(params as any[])) as { category: string; total: number }[];
    return Object.fromEntries(rows.map((r) => [r.category, r.total]));
  };
  const listed = (q: ItemQuery) => {
    const { sql, params } = buildItemsQuery({ ...q, limit: 100 });
    return db.prepare(sql).all(...(params as any[])).length;
  };

  beforeAll(() => {
    db.prepare(
      `INSERT INTO items (id, category, source, title, published_at, fetched_at, event_start, event_end)
       VALUES (?, 'event', 'ctftime', ?, ?, ?, ?, ?)`,
    ).run("ctf:X", "Upcoming CTF", iso(30), iso(30), iso(-2), iso(-3)); // announced a month ago, runs in 2 days
  });

  it("match what each tab lists for the same time window", () => {
    for (const w of [{ days: 1 }, { days: 7 }, { days: 90 }, { from: iso(45).slice(0, 10), to: iso(30).slice(0, 10) }]) {
      const t = totals(w);
      for (const category of ["cve", "news", "event"]) expect(t[category] ?? 0).toBe(listed({ ...w, category }));
    }
    expect(totals({ days: 7 }).cve).toBe(3);
    expect(totals({ days: 90 }).cve).toBe(4);
  });
  it("count upcoming events regardless of when they were announced", () => {
    expect(totals({ days: 1 }).event).toBe(1);
  });
});
