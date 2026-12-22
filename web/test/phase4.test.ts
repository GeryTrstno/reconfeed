/// <reference types="node" />
// Phase 4 in the Worker: escalated CVEs in the feed, the knowledge base API, engagements, saved filters, followed
// programs and the Telegram alerts. D1 is emulated by node:sqlite over the real schema.
import type { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { eventDetail, headlineEvent, type ItemEvent } from "../src/events";
import type { Component, KbResult } from "../src/stackCheck";
import type { Item } from "../src/types";
import { collectAlerts, formatAlert, runAlerts } from "../worker/alerts";
import { cleanComponents } from "../worker/engagements";
import type { Env } from "../worker/env";
import { app } from "../worker/index";
import { DEFAULT_SETTINGS, parseSettings } from "../worker/state";
import { compose, isNight } from "../worker/telegram";
import { cleanHash, viewQuery } from "../worker/views";
import { d1, schemaDb } from "./d1shim";

const NOW = Date.now();
const iso = (hoursAgo: number) => new Date(NOW - hoursAgo * 3600_000).toISOString().replace(/\.\d+Z$/, "Z");

let db: DatabaseSync;
let env: Env;
beforeEach(() => {
  db = schemaDb();
  env = { DB: d1(db), AUTH_DISABLED: "true" } as unknown as Env;
});
afterEach(() => vi.unstubAllGlobals());

const call = (path: string, method = "GET", body?: unknown) =>
  app.request(`/api${path}`, { method, headers: { "X-ReconFeed": "1", "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) }, env);
const get = async <T>(path: string) => (await (await call(path)).json()) as T;
const list = async (q = "") => (await get<{ items: Item[] }>(`/items${q}`)).items;

interface Seed { cvss?: number; kev?: number; exploit?: number; hours?: number; fetched?: number; category?: string; title?: string; extra?: object; tags?: string[] }
const item = (id: string, s: Seed = {}) =>
  db.prepare(`INSERT INTO items (id, category, source, title, url, published_at, fetched_at, tags, cvss, in_kev, has_exploit, extra)
    VALUES (?, ?, 'nvd', ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, s.category ?? "cve", s.title ?? id, `https://example.com/${encodeURIComponent(id)}`, iso(s.hours ?? 1), iso(s.fetched ?? s.hours ?? 1),
      JSON.stringify(s.tags ?? []), s.cvss ?? null, s.kev ?? 0, s.exploit ?? 0, JSON.stringify(s.extra ?? {}));
const event = (id: string, kind: string, hours: number, detail: string | null = null) =>
  db.prepare("INSERT INTO item_event (item_id, kind, at, detail) VALUES (?, ?, ?, ?)").run(id, kind, iso(hours), detail);

describe("escalated CVEs in the feed", () => {
  beforeEach(() => {
    item("cve:NEW", { hours: 5, cvss: 7 });
    item("cve:OLD", { hours: 24 * 200, cvss: 9.8 });
    item("cve:QUIET", { hours: 24 * 200 });
    item("news:A", { hours: 2, category: "news" });
  });

  it("puts an old CVE back at the time of its latest event, once", async () => {
    expect((await list()).map((i) => i.id)).toEqual(["news:A", "cve:NEW"]);
    event("cve:OLD", "nuclei", 30);
    event("cve:OLD", "kev", 3, "2027-01-05");
    const items = await list();
    expect(items.map((i) => i.id)).toEqual(["news:A", "cve:OLD", "cve:NEW"]);
    expect(items[1]).toMatchObject({ sort_at: iso(3), events: expect.arrayContaining([{ kind: "kev", at: iso(3), detail: "2027-01-05" }]) });
    // Published recently and escalated: still one card.
    event("cve:NEW", "poc", 1);
    expect((await list()).map((i) => i.id)).toEqual(["cve:NEW", "news:A", "cve:OLD"]);
  });

  it("filters on escalations and counts them for the badge", async () => {
    event("cve:OLD", "kev", 3);
    event("cve:QUIET", "exploit", 24 * 20);
    expect((await list("?escalated=1&days=7")).map((i) => i.id)).toEqual(["cve:OLD"]);
    expect((await list("?escalated=1&days=30")).map((i) => i.id)).toEqual(["cve:OLD", "cve:QUIET"]);
    const stats = await get<{ escalated: number; critical_24h: number; categories: { category: string; total: number }[] }>("/stats?days=7");
    expect(stats.escalated).toBe(1);
    expect(stats.critical_24h).toBe(1); // CVSS 9.8 from last spring, but it changed today
    expect(stats.categories.find((c) => c.category === "cve")?.total).toBe((await list("?category=cve&days=7")).length);
  });

  it("keeps a custom date range to what was published in it", async () => {
    event("cve:OLD", "kev", 3);
    const day = iso(24).slice(0, 10);
    expect((await list(`?category=cve&from=${day}`)).map((i) => i.id)).toEqual(["cve:NEW"]);
    expect((await list(`?escalated=1&from=${day}`)).map((i) => i.id)).toEqual(["cve:OLD"]);
  });

  it("lists it in the highlights and lets read-all cover it", async () => {
    event("cve:OLD", "kev", 3);
    expect((await get<{ escalated: Item[] }>("/highlights")).escalated.map((i) => i.id)).toEqual(["cve:OLD"]);
    expect((await call("/items/read-all?category=cve", "POST")).status).toBe(200);
    expect((await list("?unread=1&category=cve&days=7")).map((i) => i.id)).toEqual([]);
    // A new event makes it unread again (trigger item_event_unread).
    event("cve:OLD", "metasploit", 0);
    expect((await list("?unread=1&category=cve&days=7")).map((i) => i.id)).toEqual(["cve:OLD"]);
  });
});

describe("event labels", () => {
  const e = (kind: string, hours: number, detail: string | null = null) => ({ kind, at: iso(hours), detail }) as ItemEvent;
  it("headlines the most telling event of the latest run", () => {
    expect(headlineEvent([])).toBeNull();
    expect(headlineEvent([e("nuclei", 1), e("kev", 1.1)])?.kind).toBe("kev");
    expect(headlineEvent([e("kev", 200), e("nuclei", 1)])?.kind).toBe("nuclei");
  });
  it("explains the detail", () => {
    expect(eventDetail(e("epss", 1, "3.2>41.0"))).toBe("3.2% jadi 41%");
    expect(eventDetail(e("kev", 1, "2027-01-05"))).toContain("2027");
    expect(eventDetail(e("exploit", 1))).toBeNull();
  });
});

const kbRow = (cve: string, products: object[], o: { changed?: string; kev?: string; nuclei?: string; cvss?: number } = {}) => {
  db.prepare(`INSERT INTO kb_cve (cve, title, published, cvss, products, kev, nuclei, changed_at) VALUES (?, ?, '2026-12-01', ?, ?, ?, ?, ?)`)
    .run(cve, `Title of ${cve}`, o.cvss ?? 7.5, JSON.stringify(products), o.kev ?? null, o.nuclei ?? null, o.changed ?? "2024-01-01T00:00:00Z");
  const ins = db.prepare("INSERT INTO kb_product (product, vendor, cve) VALUES (?, ?, ?)");
  for (const p of products as { p: string; v: string }[]) ins.run(p.p, p.v, cve);
};
const FORTIOS = (r: string[]) => ({ v: "fortinet", p: "fortios", r });
const component = (over: Partial<Component> = {}): Component => ({
  id: "fortios|7.2.3", name: "FortiOS", version: "7.2.3", distro: false, at: [], keys: [["fortios", "fortinet"]], related: [], ...over,
});

describe("knowledge base API", () => {
  beforeEach(() => {
    kbRow("CVE-2024-0001", [FORTIOS([">=7.2.0,<7.2.7"]), { v: "fortinet", p: "fortiproxy", r: ["<7.4.3"] }]);
    kbRow("CVE-2024-0002", [FORTIOS(["<7.0.1"])], { kev: "2024-02-01", nuclei: "http/x.yaml" });
  });

  it("returns the CVEs of each product with only that product's versions, most useful first", async () => {
    const res = await call("/kb/match", "POST", { keys: [["fortios", "fortinet"], ["nothing", "here"]] });
    expect(res.status).toBe(200);
    const [fortios, none] = (await res.json()) as KbResult[];
    expect(fortios).toMatchObject({ product: "fortios", vendor: "fortinet", total: 2 });
    expect(fortios.cves.map((c) => c.cve)).toEqual(["CVE-2024-0002", "CVE-2024-0001"]);
    expect(fortios.cves[1].affected).toEqual(FORTIOS([">=7.2.0,<7.2.7"]));
    expect(fortios.cves[0]).toMatchObject({ kev: "2024-02-01", nuclei: "http/x.yaml", msf: [], edb: [], ransomware: 0 });
    expect(none).toEqual({ product: "nothing", vendor: "here", total: 0, cves: [] });
  });

  it("rejects malformed and oversized requests", async () => {
    for (const keys of [undefined, [], "x", [["a"]], [["a", 1]], [["a".repeat(81), "b"]], Array(9).fill(["a", "b"])])
      expect((await call("/kb/match", "POST", { keys })).status).toBe(400);
  });

  it("quotes product names into JSON safely", async () => {
    const res = await call("/kb/match", "POST", { keys: [['x"y\\', "' OR 1=1 --"]] });
    expect(await res.json()).toEqual([{ product: 'x"y\\', vendor: "' OR 1=1 --", total: 0, cves: [] }]);
  });

  it("does not keep an empty answer in the edge cache", async () => {
    const kept = new Map<string, string>();
    vi.stubGlobal("caches", { default: {
      match: async (k: Request) => (kept.has(k.url) ? new Response(kept.get(k.url)) : undefined),
      put: async (k: Request, r: Response) => void kept.set(k.url, await r.text()),
    } });
    expect(await get("/kb/products")).toEqual([]);
    db.prepare("INSERT INTO alert_state (key, value, updated_at) VALUES ('kb_products', ?, ?)").run('[["nginx","f5",3]]', iso(0));
    expect(await get("/kb/products")).toEqual([["nginx", "f5", 3]]);
    db.exec("DELETE FROM alert_state");
    expect(await get("/kb/products")).toEqual([["nginx", "f5", 3]]); // from the cache now
  });

  it("passes on what the fetcher computed, or an empty value before the first run", async () => {
    expect(await get("/kb/products")).toEqual([]);
    expect(await get("/trends")).toBeNull();
    db.prepare("INSERT INTO alert_state (key, value, updated_at) VALUES ('kb_products', ?, 'x')").run('[["fortios","fortinet",2]]');
    expect(await get("/kb/products")).toEqual([["fortios", "fortinet", 2]]);
  });
});

describe("engagements", () => {
  const create = async (over: object = {}) =>
    ((await (await call("/engagements", "POST", { name: "Klien A", stack: "FortiOS 7.2.3", components: [component()], ...over })).json()) as { id: number }).id;

  it("stores a stack and returns it", async () => {
    const id = await create();
    expect(await get(`/engagements/${id}`)).toMatchObject({ name: "Klien A", stack: "FortiOS 7.2.3", alert: false, components: [component()] });
    expect(await get("/engagements")).toEqual([expect.objectContaining({ id, name: "Klien A", components: 1, fresh: 0 })]);
    await call(`/engagements/${id}`, "PUT", { name: "Klien B", alert: true });
    expect(await get(`/engagements/${id}`)).toMatchObject({ name: "Klien B", alert: true, stack: "FortiOS 7.2.3" });
    await call(`/engagements/${id}`, "DELETE");
    expect((await call(`/engagements/${id}`)).status).toBe(404);
  });

  it("counts CVEs that became relevant since it was last opened, for the versions in the stack", async () => {
    const id = await create();
    db.prepare("UPDATE engagement SET checked_at = ?").run(iso(48));
    kbRow("CVE-2026-1001", [FORTIOS([">=7.2.0,<7.2.13"])], { changed: iso(5) });
    kbRow("CVE-2026-1002", [FORTIOS(["<7.0.18"])], { changed: iso(5) }); // other branch
    kbRow("CVE-2026-1003", [FORTIOS([">=7.2.0,<7.2.13"])], { changed: iso(72) }); // already seen
    kbRow("CVE-2026-1004", [{ v: "apache", p: "tomcat", r: ["<99"] }], { changed: iso(5) }); // other product
    expect((await get<{ fresh: number }[]>("/engagements"))[0].fresh).toBe(1);
    await call(`/engagements/${id}`, "PUT", { checked: true });
    expect((await get<{ fresh: number }[]>("/engagements"))[0].fresh).toBe(0);
  });

  it("takes newly recognised products without treating it as an edit", async () => {
    const id = await create();
    db.prepare("UPDATE engagement SET updated_at = ?").run(iso(48));
    const components = [component({ related: [["fortiproxy", "fortinet"]] })];
    await call(`/engagements/${id}`, "PUT", { checked: true, components });
    expect(await get(`/engagements/${id}`)).toMatchObject({ stack: "FortiOS 7.2.3", updated_at: iso(48), components });
    await call(`/engagements/${id}`, "PUT", { components: [component()], stack: "" });
    expect((await get<{ stack: string; updated_at: string }>(`/engagements/${id}`))).toMatchObject({ stack: "", updated_at: expect.not.stringMatching(iso(48)) });
  });

  it("notices the first CVE of a product that was not on file when the stack was saved", async () => {
    await call("/engagements", "POST", { name: "Klien C", components: [component({ id: "newapp|1.0", name: "NewApp", version: "1.0", keys: [] })] });
    db.prepare("UPDATE engagement SET checked_at = ?").run(iso(48));
    kbRow("CVE-2026-2001", [{ v: "acme", p: "newapp", r: ["<2.0"] }], { changed: iso(5) });
    kbRow("CVE-2026-2002", [{ v: "acme", p: "newapp pro", r: ["<2.0"] }], { changed: iso(5) });
    expect((await get<{ fresh: number }[]>("/engagements"))[0].fresh).toBe(1);
  });

  it("rejects unusable input and cleans what it stores", async () => {
    expect((await call("/engagements", "POST", { name: "", components: [component()] })).status).toBe(400);
    expect((await call("/engagements", "POST", { name: "x", components: [] })).status).toBe(400);
    expect((await call("/engagements", "POST", { name: "x", components: [component()], stack: "a".repeat(400_001) })).status).toBe(400);
    expect((await call("/engagements/1", "PUT", {})).status).toBe(400);
    expect((await call("/engagements/999", "PUT", { name: "x" })).status).toBe(404);
    const dirty = cleanComponents([{ name: "a".repeat(200), version: 7, keys: [["x", "y", "z"], "no", [1, 2]], at: ["ok", 5], evil: "<script>" }, null, "x", { name: "" }]);
    expect(dirty).toEqual([{ id: "", name: "a".repeat(80), version: null, distro: false, at: ["ok"], keys: [["x", "y"]], related: [] }]);
  });
});

describe("saved filters", () => {
  it("keeps the canonical form of a hash and turns it into a query", () => {
    expect(cleanHash("#tab=cve&kev=1&severity=critical,bogus&evil=1&days=7")).toBe("tab=cve&severity=critical&kev=1");
    expect(viewQuery("tab=cve&kev=1&tags=rce")).toMatchObject({ category: "cve", kev: true, tags: ["rce"] });
    expect(viewQuery("tab=bookmarks&kev=1")).toMatchObject({ category: undefined, bookmarked: false, kev: true });
  });

  it("counts what arrived since it was opened, whatever the publication date", async () => {
    const { id } = (await (await call("/views", "POST", { name: "Fortinet KEV", query: "#tab=cve&q=fortinet&kev=1" })).json()) as { id: number };
    db.prepare("UPDATE saved_view SET seen_at = ?").run(iso(10));
    item("cve:1", { title: "Fortinet bug", kev: 1, hours: 24 * 40, fetched: 2 }); // published long ago, arrived today
    item("cve:2", { title: "Fortinet bug", kev: 0, hours: 2 });
    item("cve:3", { title: "Fortinet old", kev: 1, hours: 24 * 60, fetched: 24 * 50 });
    expect(await get("/views")).toEqual([{ id, name: "Fortinet KEV", query: "tab=cve&q=fortinet&kev=1", alert: false, fresh: 1 }]);
    event("cve:3", "metasploit", 1); // escalated since
    expect((await get<{ fresh: number }[]>("/views"))[0].fresh).toBe(2);
    await call(`/views/${id}`, "PUT", { seen: true });
    expect((await get<{ fresh: number }[]>("/views"))[0].fresh).toBe(0);
  });

  it("needs a name and a filter", async () => {
    expect((await call("/views", "POST", { name: "Semua", query: "" })).status).toBe(400);
    expect((await call("/views", "POST", { name: " ", query: "kev=1" })).status).toBe(400);
    expect((await call("/views/1", "PUT", { alert: "yes" })).status).toBe(400);
  });
});

describe("bug bounty programs", () => {
  beforeEach(() => {
    const ins = db.prepare(`INSERT INTO bounty_program (id, platform, name, url, bounty, assets, wildcards, targets_count, targets, first_seen, active, hash)
      VALUES (?, 'hackerone', ?, 'https://h1.example', 1, '["web"]', 1, 1, '[["*.acme.example","web"]]', ?, ?, 'h')`);
    ins.run("hackerone:acme", "Acme", iso(100), 1);
    ins.run("hackerone:acme-eu", "Acme EU", iso(100), 1);
    ins.run("hackerone:gone", "Gone", iso(100), 0);
    for (const id of ["bounty:hackerone:acme:h1", "bounty:hackerone:acme-eu:h2"]) item(id, { category: "bounty", extra: { kind: "scope" } });
  });

  it("lists active programs, follows one, and marks only its items", async () => {
    await call("/programs/hackerone%3Aacme/follow", "PUT");
    const body = await get<{ programs: { id: string; assets: string[] }[]; followed: string[] }>("/programs");
    expect(body.programs.map((p) => p.id)).toEqual(["hackerone:acme", "hackerone:acme-eu"]);
    expect(body.programs[0].assets).toEqual(["web"]);
    expect(body.followed).toEqual(["hackerone:acme"]);
    const items = await list("?category=bounty");
    expect(items.filter((i) => i.is_followed).map((i) => i.id)).toEqual(["bounty:hackerone:acme:h1"]);
    await call("/programs/hackerone%3Aacme/follow", "DELETE");
    expect((await get<{ followed: string[] }>("/programs")).followed).toEqual([]);
  });

  it("returns the targets and recent changes of one program", async () => {
    const d = await get<{ targets: unknown; activity: Item[] }>("/programs/hackerone%3Aacme");
    expect(d.targets).toEqual([["*.acme.example", "web"]]);
    expect(d.activity.map((i) => i.id)).toEqual(["bounty:hackerone:acme:h1"]);
    expect((await call("/programs/hackerone%3Anope")).status).toBe(404);
    expect((await call("/programs/..%2Fetc")).status).toBe(400);
  });
});

describe("settings", () => {
  it("falls back to the defaults and only stores known values", async () => {
    expect(await get("/settings")).toEqual({ alerts: DEFAULT_SETTINGS, telegram: false });
    expect(parseSettings({ escalation: "everything", programs: "yes" })).toEqual(DEFAULT_SETTINGS);
    const res = await call("/settings", "PUT", { alerts: { escalation: "off", programs: false, evil: 1 } });
    expect(await res.json()).toEqual({ alerts: { escalation: "off", programs: false }, telegram: false });
    expect(await get("/settings")).toMatchObject({ alerts: { escalation: "off", programs: false } });
  });
});

describe("Telegram alerts", () => {
  let messages: { text: string; disable_notification?: boolean }[];
  let ok: boolean;
  beforeEach(() => {
    messages = [];
    ok = true;
    env = { ...env, TELEGRAM_BOT_TOKEN: "t", TELEGRAM_CHAT_ID: "1", APP_URL: "https://reconfeed.example" } as Env;
    vi.stubGlobal("fetch", async (_url: string, init: { body: string }) => {
      if (ok) messages.push(JSON.parse(init.body));
      return new Response("{}", { status: ok ? 200 : 500 });
    });
  });
  const at = (hoursAgo: number) => new Date(NOW - hoursAgo * 3600_000);

  it("sends one message with every section, and says nothing twice", async () => {
    item("cve:KEV", { hours: 24 * 90, title: "Fortinet <FortiOS> bug", cvss: 9.8 });
    event("cve:KEV", "kev", 1);
    item("cve:NUCLEI", { hours: 24 * 90 }); // escalated, but neither KEV nor on the watchlist
    event("cve:NUCLEI", "nuclei", 1);
    kbRow("CVE-2026-1001", [FORTIOS([">=7.2.0,<7.2.13"])], { changed: iso(1), nuclei: "x.yaml" });
    await call("/engagements", "POST", { name: "Klien A", components: [component()], alert: true });
    db.prepare("UPDATE engagement SET alert_since = ?").run(iso(100));
    await call("/views", "POST", { name: "Kritis", query: "tab=cve&critical=1", alert: true });
    db.prepare("UPDATE saved_view SET alert_since = ?").run(iso(100));
    item("cve:CRIT", { cvss: 9.9, hours: 1, title: "Fresh critical" });

    expect(await runAlerts(env, at(0))).toEqual({ sent: true });
    expect(messages).toHaveLength(1);
    const { text } = messages[0];
    expect(text).toContain("Fortinet &lt;FortiOS&gt; bug");
    expect(text).toContain("Masuk CISA KEV");
    expect(text).not.toContain("cve:NUCLEI");
    expect(text).toContain("Klien A: 1 CVE baru");
    expect(text).toContain("CVE-2026-1001 FortiOS 7.2.3");
    expect(text).toContain("perbaikan 7.2.13");
    expect(text).toContain("Kritis: 1 item baru"); // the KEV one is already in the first section
    expect(text).toContain("Fresh critical");
    expect(text).toContain('<a href="https://reconfeed.example">');

    // The next run looks back past the last one, but repeats nothing.
    expect(await runAlerts(env, at(-0.2))).toEqual({ sent: false, reason: "nothing new" });
    // A row that was already dated when the last run looked, but became visible later.
    item("cve:LATE", { cvss: 9.1, hours: 0.2, title: "Written late" });
    expect(await runAlerts(env, at(-0.3))).toEqual({ sent: true });
    expect(messages[1].text).toContain("Written late");
    expect(messages[1].text).not.toContain("Fresh critical");
  });

  it("keeps its place when Telegram fails, and does nothing without a bot", async () => {
    item("cve:KEV", { hours: 24 * 90 });
    event("cve:KEV", "kev", 1);
    ok = false;
    expect(await runAlerts(env, at(0))).toEqual({ sent: false, reason: "telegram 500" });
    const fake = globalThis.fetch;
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("no network")));
    expect(await runAlerts(env, at(0))).toEqual({ sent: false, reason: "Telegram tidak bisa dihubungi" });
    vi.stubGlobal("fetch", fake);
    ok = true;
    expect(await runAlerts(env, at(-0.1))).toEqual({ sent: true });
    expect(await runAlerts({ ...env, TELEGRAM_BOT_TOKEN: undefined }, at(-1))).toEqual({ sent: false, reason: "telegram not configured" });
  });

  it("follows the settings", async () => {
    item("cve:KEV", { hours: 24 * 90, title: "Citrix bug" });
    event("cve:KEV", "kev", 1);
    db.exec("INSERT INTO bounty_follow (program_id) VALUES ('hackerone:acme')");
    item("bounty:hackerone:acme:h1", { category: "bounty", title: "Acme menambah scope" });
    const run = (s: Parameters<typeof parseSettings>[0]) => collectAlerts(env.DB, parseSettings(s), iso(5), at(0));
    expect(await run({})).toMatchObject({ escalations: [{ id: "cve:KEV" }], programs: [{ id: "bounty:hackerone:acme:h1" }] });
    expect(await run({ escalation: "watch", programs: false })).toMatchObject({ escalations: [], programs: [] });
    db.exec("INSERT INTO watchlist (id, term) VALUES (1, 'citrix'); INSERT INTO item_watch VALUES ('cve:KEV', 1)");
    expect((await run({ escalation: "watch" })).escalations).toHaveLength(1);
    expect((await run({ escalation: "off" })).escalations).toHaveLength(0);
    expect(formatAlert(await run({ escalation: "off", programs: false }), env)).toBeNull();
  });

  it("offers a sample once a minute", async () => {
    expect(await (await call("/alerts/test", "POST")).json()).toEqual({ sent: false, reason: "tidak ada yang cocok dalam 24 jam terakhir" });
    expect(await (await call("/alerts/test", "POST")).json()).toMatchObject({ sent: false, reason: expect.stringContaining("1x per menit") });
  });

  it("drops whole lines, never half a tag, when a message gets too long", () => {
    const lines = Array.from({ length: 60 }, (_, i) => `• <a href="https://example.com/${"x".repeat(80)}">${i}</a>`);
    const text = compose("<b>H</b>", [{ title: "A", lines, more: 5 }, { title: "B", lines: ["• last"] }], "footer");
    expect(text.length).toBeLessThanOrEqual(4096);
    expect(text.match(/<a /g)).toHaveLength(text.match(/<\/a>/g)!.length);
    expect(text).toMatch(/\+\d+ lagi/);
    expect(text.endsWith("footer")).toBe(true);
  });

  it("is silent at night in Jakarta", () => {
    expect(isNight(new Date("2026-12-22T18:00:00Z"))).toBe(true); // 01:00 WIB
    expect(isNight(new Date("2026-12-22T03:00:00Z"))).toBe(false); // 10:00 WIB
  });
});
