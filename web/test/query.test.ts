import { describe, expect, it } from "vitest";
import { formatDigest } from "../worker/digest";
import { buildItemsQuery, ftsQuery } from "../worker/query";

describe("ftsQuery", () => {
  it("quotes tokens and strips FTS operators", () => {
    expect(ftsQuery('fortinet "rce"')).toBe('"fortinet"* AND "rce"*');
    expect(ftsQuery('") OR * NEAR(')).toBe('"OR"* AND "NEAR"*');
    expect(ftsQuery("   ")).toBeNull();
  });
});

describe("buildItemsQuery", () => {
  it("always binds user input as parameters", () => {
    const { sql, params } = buildItemsQuery({ category: "cve", q: "x'; DROP TABLE items;--", tag: "RCE", critical: true });
    expect(sql).not.toContain("DROP");
    expect(sql).toContain("is_critical = 1");
    expect(params).toContain("rce");
  });
  it("ignores unknown categories and clamps limits", () => {
    const { sql, params } = buildItemsQuery({ category: "secret", limit: 10_000, days: 99_999 });
    expect(sql).not.toContain("category = ?");
    expect(params).toContain("-365 days");
    expect(params.at(-2)).toBe(101);
  });
  it("sorts events by start date and skips the recency window", () => {
    const { sql } = buildItemsQuery({ category: "event" });
    expect(sql).toContain("ORDER BY event_start ASC");
    expect(sql).not.toContain("published_at, fetched_at) >=");
  });
});

describe("formatDigest", () => {
  it("escapes HTML from item titles", () => {
    const row = { id: "cve:1", category: "cve", title: "<script>x</script>", url: "https://a/?a=1&b=2", cvss: 9.8, in_kev: 1, has_exploit: 0, watch_hits: "[]", event_start: null, priority: 100 };
    const text = formatDigest([row], [], [], []);
    expect(text).toContain("&lt;script&gt;");
    expect(text).toContain("a=1&amp;b=2");
    expect(text).toContain("CVSS 9.8 · KEV");
  });
});

describe("mixed feed", () => {
  it("leaves events out of the 'all' feed but keeps them in bookmarks and their own tab", () => {
    expect(buildItemsQuery({}).sql).toContain("category <> 'event'");
    expect(buildItemsQuery({ bookmarked: true }).sql).not.toContain("category <> 'event'");
    expect(buildItemsQuery({ category: "event" }).sql).not.toContain("category <> 'event'");
  });
});
