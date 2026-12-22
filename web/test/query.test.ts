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
    const { sql, params } = buildItemsQuery({ category: "cve", q: "x'; DROP TABLE items;--", tags: ["RCE"], critical: true });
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
    expect(sql).toContain("event_start AS sort_at");
    expect(sql).toContain("ORDER BY sort_at ASC");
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
  it("mixes only CVEs and news in the 'all' feed but keeps everything in bookmarks and own tabs", () => {
    expect(buildItemsQuery({}).sql).toContain("category IN ('cve', 'news')");
    expect(buildItemsQuery({ bookmarked: true }).sql).not.toContain("category IN (");
    for (const category of ["event", "biz", "bounty", "job"]) {
      const { sql, params } = buildItemsQuery({ category });
      expect(sql).toContain("category = ?");
      expect(params[0]).toBe(category);
    }
  });
});

describe("advanced filters", () => {
  it("binds lists, ranges and flags as parameters", () => {
    const { sql, params } = buildItemsQuery({
      category: "cve",
      severity: ["CRITICAL", "high", "bogus"],
      cvss_min: 7,
      cvss_max: 9.5,
      epss_min: 0.1,
      kev: true,
      exploit: true,
      sources: ["nvd", "ghsa"],
      tags: ["rce", "RCE", "sqli"],
    });
    expect(sql).toMatch(/ELSE severity END\) IN \(\?\d+, \?\d+\)/); // severity: bogus dropped
    expect(sql).toContain("cvss >= ?");
    expect(sql).toContain("cvss <= ?");
    expect(sql).toContain("epss >= ?");
    expect(sql).toContain("in_kev = 1");
    expect(sql).toContain("has_exploit = 1");
    expect(sql).toMatch(/source IN \(\?\d+, \?\d+\)/);
    expect(sql).toMatch(/WHERE value IN \(\?\d+, \?\d+\)/); // tags deduped case-insensitively
    expect(params).toEqual(expect.arrayContaining(["critical", "high", 7, 9.5, 0.1, "nvd", "ghsa", "rce", "sqli"]));
    expect(params).not.toContain("bogus");
  });
  it("treats the full CVSS range and zero EPSS as no filter", () => {
    const { sql } = buildItemsQuery({ cvss_min: 0, cvss_max: 10, epss_min: 0 });
    expect(sql).not.toContain("cvss >=");
    expect(sql).not.toContain("cvss <=");
    expect(sql).not.toContain("epss >=");
  });
  it("clamps out-of-range numbers", () => {
    const { params } = buildItemsQuery({ cvss_min: 42, epss_min: 7 });
    expect(params).toContain(10);
    expect(params).toContain(1);
  });
  it("maps GHSA 'moderate' onto medium", () => {
    expect(buildItemsQuery({ severity: ["medium"] }).sql).toContain("WHEN 'moderate' THEN 'medium'");
  });
  it("uses a custom date range instead of the day window and rejects bad dates", () => {
    const { sql, params } = buildItemsQuery({ from: "2026-12-01", to: "2026-12-10", days: 3 });
    expect(params).toEqual(expect.arrayContaining(["2026-12-01", "2026-12-10"]));
    expect(params).not.toContain("-3 days");
    expect(sql).toContain("'+1 day', '-7 hours'");
    const bad = buildItemsQuery({ from: "2026-12-01'; --" });
    expect(bad.params).not.toContain("2026-12-01'; --");
  });
  it("caps list sizes", () => {
    const many = Array.from({ length: 100 }, (_, i) => `s${i}`);
    const { params } = buildItemsQuery({ sources: many });
    expect(params.filter((p) => typeof p === "string" && p.startsWith("s"))).toHaveLength(20);
  });
});
