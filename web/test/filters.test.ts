import { describe, expect, it } from "vitest";
import { activeFilters, clearedFilters, DEFAULT_FILTERS, itemsParams, parseFilters, serializeFilters } from "../src/filters";

const TABS = ["all", "cve", "news", "event", "biz", "bounty", "job", "bookmarks"];

describe("URL hash round-trip", () => {
  it("keeps a clean URL for defaults", () => {
    expect(serializeFilters(DEFAULT_FILTERS)).toBe("");
  });
  it("round-trips every filter", () => {
    const f = { ...DEFAULT_FILTERS, tab: "cve" as const, tags: ["rce", "sqli"], sources: ["nvd"], severity: ["critical" as const], cvssMin: 7, epssMin: 0.1, kev: true, from: "2026-12-01", to: "2026-12-10" };
    expect(parseFilters(`#${serializeFilters(f)}`, TABS)).toEqual(f);
  });
  it("accepts the old single tag= link and drops junk", () => {
    const f = parseFilters("#tag=RCE&severity=critical,nope&cvssMin=99&from=yesterday&tab=hax", TABS);
    expect(f.tags).toEqual(["rce"]);
    expect(f.severity).toEqual(["critical"]);
    expect(f.cvssMin).toBe(10);
    expect(f.from).toBe("");
    expect(f.tab).toBe("all");
  });
});

describe("itemsParams", () => {
  it("sends only narrowing filters and swaps days for a custom range", () => {
    const p = new URLSearchParams(itemsParams({ ...DEFAULT_FILTERS, severity: ["high", "critical"], cvssMax: 8, from: "2026-12-01" }));
    expect(p.get("severity")).toBe("high,critical");
    expect(p.get("cvss_max")).toBe("8");
    expect(p.has("cvss_min")).toBe(false);
    expect(p.get("from")).toBe("2026-12-01");
    expect(p.has("days")).toBe(false);
  });
});

describe("activeFilters", () => {
  it("lists each narrowing filter with a clear patch", () => {
    const f = { ...DEFAULT_FILTERS, severity: ["high" as const, "low" as const], cvssMin: 7, epssMin: 0.5, tags: ["rce"] };
    const chips = activeFilters(f);
    expect(chips.map((c) => c.label)).toEqual(["High", "Low", "CVSS ≥ 7", "EPSS ≥ 50%", "#rce"]);
    expect(chips[0].clear).toEqual({ severity: ["low"] });
  });
  it("clearedFilters keeps tab, search and sort", () => {
    const f = { ...DEFAULT_FILTERS, tab: "cve" as const, q: "fortinet", sort: "priority" as const, kev: true, tags: ["rce"] };
    expect(clearedFilters(f)).toEqual({ ...DEFAULT_FILTERS, tab: "cve", q: "fortinet", sort: "priority" });
  });
});
