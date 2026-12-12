import { describe, expect, it } from "vitest";
import { safeHref } from "../src/format";
import { formatDigest } from "../worker/digest";

describe("safeHref", () => {
  it("allows http(s) and rejects dangerous schemes", () => {
    expect(safeHref("https://example.com/a")).toBe("https://example.com/a");
    expect(safeHref("http://example.com")).toBe("http://example.com");
    expect(safeHref("javascript:alert(1)")).toBeUndefined();
    expect(safeHref("data:text/html,<script>1</script>")).toBeUndefined();
    expect(safeHref("not a url")).toBeUndefined();
    expect(safeHref(null)).toBeUndefined();
    expect(safeHref(undefined)).toBeUndefined();
  });
});

const row = (over: Record<string, unknown>) => ({
  id: "news:1", category: "news", title: "t", url: null, cvss: null, in_kev: 0, has_exploit: 0,
  watch_hits: "[]", event_start: null, priority: 1, ...over,
});

describe("formatDigest url safety", () => {
  it("drops the link for a javascript: URL but keeps the title", () => {
    const text = formatDigest([], [], [row({ title: "Hi", url: "javascript:alert(1)" })], []);
    expect(text).not.toContain("javascript:");
    expect(text).not.toContain("<a href");
    expect(text).toContain("Hi");
  });
  it("keeps http(s) links", () => {
    const text = formatDigest([], [], [row({ title: "Hi", url: "https://x/" })], []);
    expect(text).toContain('<a href="https://x/">');
  });
  it("escapes double quotes in content", () => {
    const text = formatDigest([], [], [row({ title: 'a "b" c', url: "https://x/" })], []);
    expect(text).toContain("&quot;");
  });
});
