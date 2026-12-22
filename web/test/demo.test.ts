/// <reference types="node" />
// The demo build answers API calls from a static snapshot. Check its JS reimplementation against the
// real SQL (schema view + buildItemsQuery) on the same data, so the two cannot drift silently.
import { beforeAll, describe, expect, it } from "vitest";
import { countArrivals, decorate, facets, highlights, queryItems, stats, topTags, type LocalState, type RawItem } from "../src/demoQuery";
import type { ItemEvent } from "../src/events";
import { DEFAULT_FILTERS, itemsParams } from "../src/filters";
import type { Filters, Item, WatchTerm } from "../src/types";
import { indexTerm } from "../worker/watch";
import { buildArrivals, buildEscalatedCount, buildItemsQuery, parseItemQuery } from "../worker/query";
import { d1, schemaDb } from "./d1shim";

const NOW = new Date();
const iso = (hoursAgo: number) => new Date(NOW.getTime() - hoursAgo * 3600_000).toISOString().replace(/\.\d+Z$/, "Z");
const raw = (over: Partial<RawItem> & Pick<RawItem, "id" | "category">): RawItem => ({
  source: "nvd", title: over.id, url: null, summary: null, lang: "en", published_at: iso(2), fetched_at: iso(1),
  tags: [], severity: null, cvss: null, epss: null, in_kev: false, has_exploit: false, event_start: null, event_end: null,
  extra: {}, ...over,
});

const event = (kind: ItemEvent["kind"], hoursAgo: number, detail: string | null = null): ItemEvent => ({ kind, at: iso(hoursAgo), detail });

const RAW: RawItem[] = [
  raw({ id: "cve:A", category: "cve", title: "Fortinet FortiOS RCE", cvss: 9.8, epss: 0.9, in_kev: true, has_exploit: true, severity: "critical", tags: ["rce"] }),
  raw({ id: "cve:B", category: "cve", title: "Laravel XSS", cvss: 5.4, epss: 0.002, severity: "medium", tags: ["xss", "cwe-79"], published_at: iso(30) }),
  raw({ id: "ghsa:C", category: "cve", source: "ghsa", title: "Prototype pollution", cvss: 7.5, epss: 0.2, severity: "moderate", tags: ["npm"], published_at: iso(50) }),
  raw({ id: "cve:D", category: "cve", title: "Old high", cvss: 8.1, published_at: iso(24 * 20), tags: ["rce"] }),
  raw({ id: "news:E", category: "news", source: "bleepingcomputer", title: "Google Chrome zero-day", tags: ["browser"], published_at: iso(5) }),
  raw({ id: "news:F", category: "news", source: "rss", title: "Go 1.30 security fix", published_at: iso(70) }),
  raw({ id: "job:G", category: "job", source: "remoteok", title: "Pentester", published_at: iso(3) }),
  raw({ id: "ctf:H", category: "event", source: "ctftime", title: "Some CTF", published_at: null, event_start: iso(-48), event_end: iso(-72) }),
  raw({ id: "bounty:I", category: "bounty", source: "hackerone", title: "New program", extra: { kind: "new" } }),
  raw({ id: "bounty:h1:acme:1f", category: "bounty", source: "hackerone", title: "Acme changed its scope", extra: { kind: "scope" }, published_at: iso(60) }),
  raw({ id: "bounty:h1:acme2", category: "bounty", source: "hackerone", title: "Other program", extra: { kind: "scope" } }),
  // Escalated after they were stored: long ago published, and one that is in the window anyway.
  raw({ id: "cve:J", category: "cve", title: "Old Fortinet bug", cvss: 7.2, published_at: iso(24 * 200), fetched_at: iso(24 * 40), has_exploit: true, tags: ["metasploit"],
    extra: { ssvc: { e: "poc", a: "yes", i: "total" } }, events: [event("poc", 24 * 9), event("metasploit", 6)] }),
  raw({ id: "cve:K", category: "cve", title: "Exploited", cvss: 8.8, published_at: iso(70), extra: { ssvc: { e: "active", a: "no", i: "total" } }, events: [event("active", 20)] }),
  raw({ id: "cve:L", category: "cve", title: "Long over", published_at: iso(24 * 90), fetched_at: iso(24 * 40), events: [event("epss", 24 * 35, "3.2>41")] }),
];
const TERMS: WatchTerm[] = [
  { id: 1, term: "Fortinet", kind: "vendor", weight: 40 },
  { id: 2, term: "Go", kind: "keyword", weight: 25 },
];
const FOLLOWED = "h1:acme";
const empty = (): LocalState => ({ read: new Map(), bookmarks: new Map(), follows: new Set([FOLLOWED]) });

let items: Item[];
let sql: (q: Parameters<typeof buildItemsQuery>[0]) => string[];
let one: (q: { sql: string; params: unknown[] }) => number;
let view: Map<string, { priority: number; is_critical: number; is_followed: number; watch_hits: string }>;

beforeAll(async () => {
  const db = schemaDb();
  const ins = db.prepare(
    `INSERT INTO items (id, category, source, title, published_at, fetched_at, tags, severity, cvss, epss, in_kev, has_exploit, event_start, event_end, extra)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  for (const r of RAW)
    ins.run(r.id, r.category, r.source, r.title, r.published_at, r.fetched_at, JSON.stringify(r.tags), r.severity, r.cvss, r.epss,
      r.in_kev ? 1 : 0, r.has_exploit ? 1 : 0, r.event_start, r.event_end, JSON.stringify(r.extra));
  const events = db.prepare("INSERT INTO item_event (item_id, kind, at, detail) VALUES (?, ?, ?, ?)");
  for (const r of RAW) for (const e of r.events ?? []) events.run(r.id, e.kind, e.at, e.detail);
  db.prepare("INSERT INTO bounty_follow (program_id) VALUES (?)").run(FOLLOWED);
  db.exec("DELETE FROM watchlist");
  const shim = d1(db) as unknown as D1Database;
  for (const t of TERMS) {
    db.prepare("INSERT INTO watchlist (id, term, kind, weight) VALUES (?, ?, ?, ?)").run(t.id, t.term, t.kind, t.weight);
    await indexTerm(shim, t.id, t.term);
  }
  view = new Map((db.prepare("SELECT id, priority, is_critical, is_followed, watch_hits FROM v_items").all() as any[]).map((r) => [r.id, r]));
  sql = (q) => {
    const { sql: s, params } = buildItemsQuery({ ...q, limit: 100 });
    return (db.prepare(s).all(...(params as never[])) as { id: string }[]).map((r) => r.id);
  };
  one = ({ sql: s, params }) => (db.prepare(s).get(...(params as never[])) as { n: number }).n;
  items = RAW.map((r) => decorate(r, TERMS, empty()));
});

describe("decorate matches the v_items view", () => {
  it("priority, is_critical, is_followed and watch hits", () => {
    for (const i of items) {
      const v = view.get(i.id)!;
      expect([i.id, i.priority, i.is_critical, i.is_followed, i.watch_hits]).toEqual([i.id, v.priority, !!v.is_critical, !!v.is_followed, JSON.parse(v.watch_hits)]);
    }
  });
});

describe("queryItems matches buildItemsQuery", () => {
  const cases: [string, Partial<Filters>, Parameters<typeof buildItemsQuery>[0]][] = [
    ["mixed feed, 7 days", {}, { days: 7 }],
    ["cve, priority", { tab: "cve", sort: "priority", days: 30 }, { category: "cve", sort: "priority", days: 30 }],
    ["severity medium includes moderate", { tab: "cve", severity: ["medium"], days: 30 }, { category: "cve", severity: ["medium"], days: 30 }],
    ["cvss + epss range", { tab: "cve", cvssMin: 7, epssMin: 0.1, days: 30 }, { category: "cve", cvss_min: 7, epss_min: 0.1, days: 30 }],
    ["kev + exploit", { kev: true, exploit: true }, { kev: true, exploit: true, days: 7 }],
    ["tags any", { tags: ["rce", "browser"], days: 30 }, { tags: ["rce", "browser"], days: 30 }],
    ["watch", { watch: true, days: 30 }, { watch: true, days: 30 }],
    ["events upcoming", { tab: "event" }, { category: "event" }],
    ["followed program under Watchlist", { tab: "bounty", watch: true }, { category: "bounty", watch: true, days: 7 }],
    ["escalated", { tab: "cve", escalated: true }, { category: "cve", escalated: true, days: 7 }],
    ["escalated, by priority, 60 days", { escalated: true, sort: "priority", days: 60 }, { escalated: true, sort: "priority", days: 60 }],
    ["custom range means published in it", { tab: "cve", from: iso(24 * 21).slice(0, 10), to: iso(24 * 2).slice(0, 10) },
      { category: "cve", from: iso(24 * 21).slice(0, 10), to: iso(24 * 2).slice(0, 10) }],
    ["escalated in a custom range", { tab: "cve", escalated: true, from: iso(24 * 12).slice(0, 10), to: iso(24 * 5).slice(0, 10) },
      { category: "cve", escalated: true, from: iso(24 * 12).slice(0, 10), to: iso(24 * 5).slice(0, 10) }],
    ["sources", { tab: "news", sources: ["rss"], days: 30 }, { category: "news", sources: ["rss"], days: 30 }],
  ];
  it.each(cases)("%s", (_n, f, q) => {
    const want = sql(q);
    expect(want.length).toBeGreaterThan(0);
    expect(queryItems(items, { ...DEFAULT_FILTERS, ...f }, NOW).items.map((i) => i.id)).toEqual(want);
  });

  it("searches id, title and tags (all words)", () => {
    const ids = (q: string) => queryItems(items, { ...DEFAULT_FILTERS, q, days: 30 }, NOW).items.map((i) => i.id);
    expect(ids("fortios rce")).toEqual(["cve:A"]);
    expect(ids("cve:b")).toEqual(["cve:B"]);
  });

  it("pages by 30", () => {
    const many = Array.from({ length: 45 }, (_, n) => decorate(raw({ id: `cve:${n}`, category: "cve" }), [], empty()));
    const first = queryItems(many, DEFAULT_FILTERS, NOW);
    expect([first.items.length, first.next_offset]).toEqual([30, 30]);
    expect(queryItems(many, DEFAULT_FILTERS, NOW, 30)).toMatchObject({ next_offset: null });
  });

  it("unread and bookmarks use the tab's local marks", () => {
    const st = empty();
    st.read.set("cve:A", iso(0));
    st.bookmarks.set("job:G", iso(0));
    const marked = RAW.map((r) => decorate(r, TERMS, st));
    expect(queryItems(marked, { ...DEFAULT_FILTERS, unread: true }, NOW).items.map((i) => i.id)).not.toContain("cve:A");
    expect(queryItems(marked, { ...DEFAULT_FILTERS, tab: "bookmarks" }, NOW).items.map((i) => i.id)).toEqual(["job:G"]);
  });
});

describe("aggregates", () => {
  it("stats, highlights, tags and facets", () => {
    const s = stats(items, [], NOW);
    expect(s.critical_24h).toBe(2); // cve:A, and cve:K which CISA saw exploited today
    expect(s.categories.find((c) => c.category === "cve")).toMatchObject({ total: 5, unread: 5 }); // cve:D is 20 days old, cve:J escalated
    for (const days of [1, 14, 60]) expect(stats(items, [], NOW, { days, from: "", to: "" }).escalated).toBe(one(buildEscalatedCount({ days })));
    // Counts follow the list's time window, so a badge matches what the tab shows.
    for (const days of [1, 7, 30]) {
      const w = { days, from: "", to: "" };
      for (const tab of ["cve", "news", "job", "event"] as const) {
        const n = stats(items, [], NOW, w).categories.find((c) => c.category === tab)?.total ?? 0;
        expect(n).toBe(queryItems(items, { ...DEFAULT_FILTERS, tab, days }, NOW).items.length);
      }
    }
    const h = highlights(items, NOW);
    expect(h.critical.map((i) => i.id)).toEqual(["cve:A", "cve:K"]);
    expect(h.escalated!.map((i) => i.id)).toEqual(sql({ category: "cve", escalated: true, days: 7, sort: "priority" }));
    expect(h.events.map((i) => i.id)).toEqual(["ctf:H"]);
    expect(h.watch.map((i) => i.id)).toEqual(sql({ anyCategory: true, watch: true, days: 3, sort: "priority" }));
    expect(h.watch.map((i) => i.id)).toContain("cve:J");
    expect(h.bounty!.map((i) => i.id)).toEqual(["bounty:h1:acme:1f", "bounty:I"]); // the followed program first
    expect(topTags(items, NOW).map((t) => t.tag)).toEqual(["browser", "npm", "rce", "xss"]); // no cwe-*
    expect(facets(items, NOW).sources.find((x) => x.source === "nvd")).toMatchObject({ category: "cve", n: 4 }); // of the last 90 days
  });
});

describe("saved filters", () => {
  it("count what arrived or escalated since they were opened, like the API", () => {
    const filters: Partial<Filters>[] = [{ kev: true }, { tab: "cve" }, { tab: "cve", escalated: true }, { tab: "bounty", watch: true }, { tab: "event" }, { q: "fortinet" }];
    for (const f of filters)
      for (const hours of [3, 24 * 5, 24 * 60]) {
        const full = { ...DEFAULT_FILTERS, ...f };
        const q = parseItemQuery(Object.fromEntries(new URLSearchParams(itemsParams(full))));
        expect([f, hours, countArrivals(items, full, iso(hours), NOW)]).toEqual([f, hours, one(buildArrivals(q, iso(hours), 100, { count: true }))]);
      }
  });
});
