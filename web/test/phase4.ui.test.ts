// Phase 4 in the browser: routes, the Cek Stack report and its commands, saved stacks, the program catalogue.
import { describe, expect, it } from "vitest";
import { cweName } from "../src/cwe";
import { cveStub, msfCommand, nucleiCommand, searchsploitCommand } from "../src/links";
import { buildIndex, productLabel, type ProductRow } from "../src/products";
import { DEFAULT_PROGRAM_FILTERS, filterPrograms, isMobileTarget, isWildcard, reward, rootDomains } from "../src/programs";
import { reportFileName, targetsOf, toCsv, toMarkdown } from "../src/report";
import { parseRoute, routeHash } from "../src/route";
import { fileMark, parseStack } from "../src/stack";
import { buildComponents, checkStack, kbGap, limitUnknown, packKeys, restoreComponents, verdictText, type KbCve, type KbResult } from "../src/stackCheck";
import type { Program } from "../src/types";

const ROWS: ProductRow[] = [["http server", "apache", 89], ["fortios", "fortinet", 79], ["wordpress", "wordpress", 45], ["framework", "laravel", 7], ["ignition", "facade", 1]];
const index = buildIndex(ROWS);
const cve = (over: Partial<KbCve> = {}): KbCve => ({
  cve: "CVE-2021-41773", name: "Apache Path Traversal", title: "A flaw was found", published: "2021-10-05", cvss: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  ssvc: "active/yes/total", epss: 0.94, cwes: ["CWE-22"], kev: "2021-11-03", ransomware: 1, msf: [{ path: "exploit/multi/http/apache_normalize_path_rce", type: "exploit" }],
  nuclei: "http/cves/2021/CVE-2021-41773.yaml", edb: [{ id: 50383, type: "webapps", ok: 1 }], changed_at: "2021-11-03T00:00:00Z", affected: { r: ["=2.4.49"], fix: ["2.4.50"] }, ...over,
});
const result = (product: string, vendor: string, cves: KbCve[]): KbResult => ({ product, vendor, total: cves.length, cves });
const check = (text: string, results: KbResult[]) => {
  const components = buildComponents(parseStack(text), index);
  return { components, ...checkStack(components, results) };
};

describe("routes", () => {
  it("round-trips a page and what is open on it", () => {
    for (const r of [{ page: "stack", id: "3" }, { page: "programs", id: "hackerone:acme" }, { page: "trends", id: "" }] as const) expect(parseRoute(routeHash(r))).toEqual(r);
  });
  it("treats everything else as the feed", () => {
    for (const hash of ["", "#tab=cve&kev=1", "#page=admin", "#page=feed&id=9"]) expect(parseRoute(hash)).toEqual({ page: "feed", id: "" });
  });
});

describe("Cek Stack", () => {
  it("reads each file of an upload in its own format", () => {
    const text = `${fileMark("nmap.txt")}\n80/tcp open  http  Apache httpd 2.4.49\n${fileMark("composer.json")}\n{"require":{"laravel/framework":"10.2.0"}}`;
    expect(parseStack(text).map((i) => i.version)).toEqual(["2.4.49", "10.2.0"]);
  });

  it("packs products into requests by size", () => {
    const keys = [["http server", "apache"], ["fortios", "fortinet"], ["wordpress", "wordpress"], ["framework", "laravel"]] as const;
    expect(packKeys(keys, index, 8, 500)).toHaveLength(1);
    expect(packKeys(keys, index, 2, 500).map((p) => p.length)).toEqual([2, 2]);
    expect(packKeys(keys, index, 8, 100).flat()).toHaveLength(4); // one product larger than the limit still goes
    expect(packKeys(keys, index, 8, 50).every((p) => p.length === 1 || p.length === 2)).toBe(true);
  });

  it("restores a stack without its text, and looks up again what was unknown", () => {
    const [known] = buildComponents(parseStack("FortiOS 7.2.3"), index);
    const saved = [known, { id: "wordpress|6.1", name: "WordPress", version: "6.1", distro: false, at: ["a:80"], keys: [], related: [] },
      { id: "x|1", name: "WordPress", version: "1", distro: false, at: [], keys: [], related: [], manual: true }];
    const rows = restoreComponents(saved, index);
    expect(rows.map((r) => r.state)).toEqual(["ok", "ok", "clean"]);
    expect(rows[1]).toMatchObject({ id: "wordpress|6.1", version: "6.1", at: ["a:80"], keys: [["wordpress", "wordpress"]] });
  });

  it("shows only the best few CVEs of a product without a version", () => {
    const many = Array.from({ length: 20 }, (_, n) => cve({ cve: `CVE-2024-${1000 + n}`, affected: { r: ["<6.0"] } }));
    const { findings, components } = check("WordPress\nApache 2.4.49", [result("wordpress", "wordpress", many), result("http server", "apache", [cve()])]);
    const { shown, hidden } = limitUnknown(findings, 15);
    expect(shown.filter((f) => f.verdict === "unknown")).toHaveLength(15);
    expect(shown.some((f) => f.verdict === "yes")).toBe(true);
    expect(hidden.get(components.find((c) => c.name === "WordPress")!)).toBe(5);
    expect(limitUnknown(findings, Infinity).hidden.size).toBe(0);
  });

  it("puts the verdict in words", () => {
    const hit = (text: string, results: KbResult[]) => verdictText(check(text, results).findings[0].hits[0]);
    const apache = [result("http server", "apache", [cve()])];
    expect(hit("Apache httpd 2.4.49", apache)).toEqual({ label: "Versi terdampak", tone: "red" });
    expect(hit("80/tcp open http Apache httpd 2.4.49 ((Ubuntu))", apache)).toEqual({ label: "Cek patch distro", tone: "amber" });
    expect(hit("Apache httpd 2.4", apache)).toEqual({ label: "Cek versi lengkap", tone: "amber" });
    expect(hit("Apache httpd", apache)).toEqual({ label: "Versi belum diketahui", tone: "slate" });
    expect(hit("Laravel 8.0", [result("ignition", "facade", [cve({ affected: { r: ["<2.5.2"] } })])]).label).toMatch(/^Cek manual: .*Ignition bawaan Laravel$/);
  });
});

describe("an unfinished knowledge base", () => {
  it("is pointed out, because nothing found means little then", () => {
    expect(kbGap("ok", 16_000)).toBeNull();
    expect(kbGap(undefined, 16_000)).toBeNull(); // status not loaded yet
    expect(kbGap("partial: 23456 CVEs waiting for the next runs", 9_000)).toContain("23.456 CVE masih dicicil masuk");
    expect(kbGap("partial: NVD mirror: 503", 9_000)).toContain("belum lengkap");
    expect(kbGap("ok", 0)).toContain("masih kosong");
  });
});

describe("report", () => {
  const input = (text: string, results: KbResult[]) => {
    const { components, findings, ruledOut } = check(text, results);
    return { name: "Klien A", components, findings, ruledOut, scope: "semua", now: new Date("2026-12-22T18:00:00Z") };
  };
  it("writes the findings, how sure they are and how to exploit them", () => {
    const text = toMarkdown(input("Nmap scan report for web.local (10.0.0.5)\n80/tcp open http Apache httpd 2.4.49\n443/tcp open http WordPress",
      [result("http server", "apache", [cve(), cve({ cve: "CVE-2020-0001", affected: { r: ["<2.4.10"] } })]), result("wordpress", "wordpress", [cve({ cve: "CVE-2022-21661" })])]));
    expect(text).toContain("# Cek Stack: Klien A");
    expect(text).toContain("### 1. CVE-2021-41773: Apache Path Traversal");
    for (const part of ["10.0.0.5:80", "versi terdampak", "Metasploit `exploit/multi/http/apache_normalize_path_rce`", "[EDB-50383]", "CISA KEV sejak 2021-11-03", "CWE-22 Path traversal", "2.4.50"])
      expect(text).toContain(part);
    expect(text).toContain("## Perlu dicek manual");
    expect(text).toContain("[CVE-2022-21661]");
    expect(text).not.toContain("CVE-2020-0001");
    expect(toMarkdown({ ...input("Apache httpd 2.4.49", []), gap: "Basis data belum lengkap." })).toContain("## Catatan\n\n- Basis data belum lengkap.\n");
  });
  it("keeps names from scans and feeds from becoming markup", () => {
    const text = toMarkdown(input("Apache httpd 2.4.49", [result("http server", "apache", [cve({ name: "<img src=x> | [a](javascript:1)\n# x" })])]));
    expect(text).toContain("\\<img src=x\\> \\| \\[a\\](javascript:1) # x");
    expect(text).not.toMatch(/^# x/m);
  });
  it("writes a CSV that a spreadsheet does not run as formulas", () => {
    const csv = toCsv(input("Apache httpd 2.4.49", [result("http server", "apache", [cve({ name: '=HYPERLINK("http://evil")' })])]).findings);
    expect(csv.startsWith("\uFEFFcve,judul,komponen")).toBe(true);
    const [, row] = csv.trim().split("\r\n");
    expect(row).toContain(`"'=HYPERLINK(""http://evil"")"`);
    expect(row).toContain("https://nvd.nist.gov/vuln/detail/CVE-2021-41773");
  });
  it("names the file after the engagement and the day in Jakarta", () => {
    expect(reportFileName("Klien A / Des", new Date("2026-12-22T18:00:00Z"))).toBe("cek-stack-klien-a-des-2026-12-23");
    expect(reportFileName("///", new Date("2026-12-22T01:00:00Z"))).toBe("cek-stack-2026-12-22");
  });
  it("only offers plain hosts as targets: their names come from the scanned side", () => {
    const { components, findings } = check("Apache httpd 2.4.49", [result("http server", "apache", [cve()])]);
    components[0].at = ["10.0.0.5:80", "web.local:443", "[fe80::1]:80", "$(id).evil:80", "a b", "-oX:1", "x;rm -rf"];
    expect(targetsOf(findings)).toEqual(["10.0.0.5:80", "web.local:443", "[fe80::1]:80"]);
  });
});

describe("commands to copy", () => {
  it("are built from valid ids and paths only", () => {
    expect(nucleiCommand(["CVE-2021-41773", "CVE-2021-1;id"])).toBe("nuclei -l targets.txt -id CVE-2021-41773");
    expect(nucleiCommand(["x"])).toBeNull();
    expect(msfCommand("exploit/multi/http/x")).toBe("use exploit/multi/http/x");
    for (const bad of ["exploit/x;id", "../../etc", "evil/x", 5]) expect(msfCommand(bad)).toBeNull();
    expect(searchsploitCommand(50383)).toBe("searchsploit -m 50383");
    expect(searchsploitCommand("1;id")).toBeNull();
  });
  it("opens the detail panel for a CVE number, not for anything else", () => {
    expect(cveStub("CVE-2021-41773", { cvss: 7.5 })).toMatchObject({ id: "cve:CVE-2021-41773", source: "kb", cvss: 7.5 });
    expect(cveStub("javascript:alert(1)")).toBeNull();
  });
});

describe("names", () => {
  it("writes products and bug classes the way people do", () => {
    expect(productLabel(["http server", "apache"])).toBe("Apache HTTP Server");
    expect(productLabel(["fortios", "fortinet"])).toBe("Fortinet FortiOS");
    expect(productLabel(["ios", "cisco"])).toBe("Cisco IOS");
    expect(productLabel(["redhat", ""])).toBe("Red Hat");
    expect(productLabel(["big ip", "f5"])).toBe("F5 BIG-IP");
    expect([cweName("CWE-79"), cweName("cwe-1333"), cweName("CWE-999999"), cweName("x")]).toEqual(["XSS", "ReDoS", null, null]);
  });
});

describe("bug bounty programs", () => {
  const program = (id: string, over: Partial<Program> = {}): Program => ({
    id, platform: id.split(":")[0], name: id.split(":")[1], url: null, bounty: 1, min: null, max: null, currency: null, assets: ["web"], wildcards: 0, targets: 1, first_seen: "2026-12-01T00:00:00Z",
    changed_at: null, ...over,
  });
  const list = [
    program("hackerone:zeta", { max: 1000, currency: "USD", changed_at: "2026-12-20T00:00:00Z", wildcards: 2 }), program("intigriti:Alpha", { max: 950, currency: "EUR", assets: ["mobile"], targets: 9 }),
    program("bugcrowd:beta", { bounty: 0, changed_at: "2026-12-21T00:00:00Z" }),
  ];
  const ids = (f: Partial<typeof DEFAULT_PROGRAM_FILTERS>, followed: string[] = []) => filterPrograms(list, { ...DEFAULT_PROGRAM_FILTERS, ...f }, new Set(followed)).map((p) => p.name);
  it("filters and sorts", () => {
    expect(ids({})).toEqual(["beta", "zeta", "Alpha"]);
    expect(ids({ sort: "reward" })).toEqual(["Alpha", "zeta", "beta"]); // 950 EUR is more than 1000 USD
    expect(ids({ sort: "name" })).toEqual(["Alpha", "beta", "zeta"]);
    expect(ids({ sort: "targets" })[0]).toBe("Alpha");
    expect(ids({ paid: true, wildcard: true })).toEqual(["zeta"]);
    expect(ids({ mobile: true })).toEqual(["Alpha"]);
    expect(ids({ q: "INTI alp" })).toEqual(["Alpha"]);
    expect(ids({ followed: true }, ["bugcrowd:beta"])).toEqual(["beta"]);
    expect(ids({ platforms: ["bugcrowd", "hackerone"] })).toEqual(["beta", "zeta"]);
  });
  it("tells paid programs from the others", () => {
    expect(reward(list[2])).not.toBe(reward(list[0]));
  });
  it("turns wildcards into domains for a subdomain finder", () => {
    const targets = [["*.example.com", "web"], ["https://*.api.example.com/*", "web"], ["*.Example.com", "web"], ["www.example.com", "web"], ["com.example.app", "mobile"], ["*.$(id)", "web"]] as [string, string][];
    expect(targets.filter(isWildcard)).toHaveLength(4);
    expect(rootDomains(targets.filter(isWildcard))).toEqual(["example.com", "api.example.com"]);
    expect(targets.filter(isMobileTarget).map(([t]) => t)).toEqual(["com.example.app"]);
  });
});
