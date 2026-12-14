import { describe, expect, it } from "vitest";
import { keyAction, moveCursor } from "../src/keys";
import { cveOf, cveRefs, cweUrl, metasploitUrl, nucleiUrl, relatedCves } from "../src/links";
import { isNewSince } from "../src/visit";

describe("links", () => {
  it("finds the CVE of an item", () => {
    expect(cveOf({ id: "cve:CVE-2026-1111", extra: {} })).toBe("CVE-2026-1111");
    expect(cveOf({ id: "news:abc", extra: { cves: ["cve-2026-2222", "CVE-2026-3333"] } })).toBe("CVE-2026-2222");
    expect(cveOf({ id: "ghsa:GHSA-x", extra: {} })).toBeNull();
    expect(relatedCves({ extra: { cves: ["CVE-2026-1", "javascript:alert(1)", "CVE-2026-12345"], cve: "CVE-2026-12345" } })).toEqual([
      "CVE-2026-12345",
    ]);
  });
  it("builds reference links only from validated ids", () => {
    expect(cveRefs("CVE-2026-1111").map((r) => r.href)).toContain("https://www.exploit-db.com/search?cve=2026-1111");
    expect(cveRefs("CVE-2026-1111\"><script>")).toEqual([]);
    expect(cweUrl("CWE-79")).toBe("https://cwe.mitre.org/data/definitions/79.html");
    expect(cweUrl("CWE-79/../x")).toBeNull();
  });
  it("rejects module/template paths that could change the host or scheme", () => {
    expect(metasploitUrl("exploit/linux/http/fortios_rce")).toBe("https://www.rapid7.com/db/modules/exploit/linux/http/fortios_rce/");
    expect(metasploitUrl("//evil.com")).toBe("https://www.rapid7.com/db/modules///evil.com/"); // stays on rapid7.com
    expect(metasploitUrl("a b")).toBeNull();
    expect(metasploitUrl("javascript:alert(1)")).toBeNull();
    expect(nucleiUrl("http/cves/2026/CVE-2026-3333.yaml", null)).toBe(
      "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-3333.yaml",
    );
    expect(nucleiUrl(undefined, "CVE-2026-3333")).toContain("github.com/search");
    expect(nucleiUrl(undefined, null)).toBeNull();
  });
});

describe("keyboard", () => {
  it("maps keys to actions but ignores typing and modifiers", () => {
    expect(keyAction({ key: "j" })).toBe("next");
    expect(keyAction({ key: "Enter" })).toBe("detail");
    expect(keyAction({ key: "j", ctrlKey: true })).toBeNull();
    expect(keyAction({ key: "j", target: { tagName: "INPUT" } })).toBeNull();
    expect(keyAction({ key: "x" })).toBeNull();
  });
  it("moves the cursor within bounds", () => {
    expect(moveCursor(-1, "next", 3)).toBe(0);
    expect(moveCursor(2, "next", 3)).toBe(2);
    expect(moveCursor(0, "prev", 3)).toBe(0);
    expect(moveCursor(-1, "prev", 3)).toBe(0);
    expect(moveCursor(1, "next", 0)).toBe(-1);
  });
});

describe("new since last visit", () => {
  it("compares the fetch time with the previous visit", () => {
    const since = Date.parse("2026-12-14T00:00:00Z");
    expect(isNewSince("2026-12-14T01:00:00Z", since)).toBe(true);
    expect(isNewSince("2026-12-13T23:00:00Z", since)).toBe(false);
    expect(isNewSince("2026-12-14T01:00:00Z", null)).toBe(false);
    expect(isNewSince(null, since)).toBe(false);
  });
});
