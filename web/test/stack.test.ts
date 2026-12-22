import { describe, expect, it } from "vitest";
import { buildIndex, resolveProduct, searchProducts, type ProductRow } from "../src/products";
import { parseCpe, parseStack } from "../src/stack";
import { buildComponents, checkStack, componentKeys, isUnauthRemote, type KbCve, type KbResult } from "../src/stackCheck";
import { cleanVersion, compareVersions, matchVersion, rangeLabel } from "../src/versions";

/** Product names as they are in the real knowledge base, with their CVE counts of December 2026. */
const ROWS: ProductRow[] = [
  ["windows server 2016", "microsoft", 979], ["windows server 2019", "microsoft", 937], ["windows server 2012", "microsoft", 887],
  ["windows server 2008", "microsoft", 570], ["windows 10 21h2", "microsoft", 596], ["windows 10", "microsoft", 230],
  ["iphone os", "apple", 568], ["ios", "cisco", 64], ["ios xe", "cisco", 73], ["exchange server", "microsoft", 74],
  ["exchange server subscription edition", "microsoft", 30], ["sql server 2019", "microsoft", 116], ["visual studio 2022", "microsoft", 40],
  ["http server", "apache", 89], ["tomcat", "apache", 117], ["struts", "apache", 48], ["log4j", "apache", 3], ["axis2", "apache", 2],
  ["netscaler application delivery controller", "citrix", 53], ["netscaler gateway", "citrix", 53], ["adc", "citrix netscaler", 8],
  ["fortios", "fortinet", 79], ["pan os", "paloaltonetworks", 45], ["adaptive security appliance software", "cisco", 52],
  ["openssh", "openbsd", 23], ["openssl", "openssl", 30], ["php", "php", 95], ["mysql", "oracle", 26], ["mariadb", "mariadb", 4],
  ["nginx", "f5", 7], ["wordpress", "wordpress", 45], ["framework", "laravel", 7], ["ignition", "facade", 1], ["typo3", "typo3", 28],
  ["jenkins", "jenkins", 31], ["drupal", "drupal", 28], ["website builder", "elementor", 8], ["contact form", "supsystic", 2],
  ["jquery", "jquery", 5], ["jdk", "oracle", 56], ["r7000 firmware", "netgear", 3], ["archer ax21 firmware", "tp link", 2],
  ["usg flex 200 firmware", "zyxel", 10], ["usg flex 500 firmware", "zyxel", 9], ["samba", "samba", 30], ["bamboo", "atlassian", 5],
  ["elasticsearch", "elastic", 12], ["webmin", "webmin", 35], ["lodash", "lodash", 2], ["n8n", "n8n", 84], ["vsftpd", "vsftpd", 1],
  ["nexus repository manager", "sonatype", 16], ["nx os", "cisco", 16], ["zope", "zope", 1],
];
const index = buildIndex(ROWS);
/** name@version for every item the parser found. */
const parsed = (text: string) => parseStack(text).map((i) => `${i.name}@${i.version ?? ""}`);
/** product|vendor=version after resolving one line. */
const resolved = (line: string) => {
  const [item] = parseStack(line);
  const r = resolveProduct(item.name, item.version, index, item.cpe);
  return r && `${r.keys.map((k) => k.join("|")).join(";")}${r.related.map((k) => `~${k.join("|")}`).join("")}=${r.version ?? ""}`;
};

describe("compareVersions", () => {
  it("orders releases, letters and pre-releases", () => {
    const sorted = ["7.4-rc1", "7.4", "7.4a", "7.4.1", "7.4.10", "7.10"];
    expect([...sorted].reverse().sort(compareVersions)).toEqual(sorted);
    expect(compareVersions("7.4", "7.4.0")).toBe(0);
    expect(compareVersions("9.0.0-M1", "9.0.0")).toBe(-1);
    expect(compareVersions("10.2.9-h1", "10.2.9h1")).toBe(0);
    expect(compareVersions("9.16(4)14", "9.16.4.14")).toBe(0);
  });
});

describe("matchVersion", () => {
  const m = (v: string | null, r: string[], fix?: string[], o = {}) => matchVersion(v, { r, fix }, o);
  it("decides inside and outside a range", () => {
    expect(m("2.4.49", ["=2.4.49"])).toEqual({ verdict: "yes", range: "=2.4.49", fix: null });
    expect(m("7.2.3", [">=7.0.0,<7.0.10", ">=7.2.0,<7.2.7"])).toEqual({ verdict: "yes", range: ">=7.2.0,<7.2.7", fix: "7.2.7" });
    expect(m("7.2.7", [">=7.0.0,<7.0.10", ">=7.2.0,<7.2.7"]).verdict).toBe("no");
  });
  it("says maybe when the version is too short to tell", () => {
    expect(m("7.4", ["<7.4.30"]).verdict).toBe("maybe");
    expect(m("7.4", [">=7.4.0,<7.5.0"]).verdict).toBe("yes");
    expect(m("7", [">=7.4,<8.2"]).verdict).toBe("maybe");
    expect(m("8.2", ["=8.2p1"]).verdict).toBe("maybe");
    expect(m("r2", ["=r2 sp1"]).verdict).toBe("maybe");
  });
  it("never decides without something to compare", () => {
    expect(m(null, ["<2.0"]).verdict).toBe("unknown");
    expect(m("1.0", ["*"]).verdict).toBe("unknown");
    expect(m("1.0", ["~all builds before May 2024"])).toMatchObject({ verdict: "unknown", range: "all builds before May 2024" });
    expect(m("3.0", ["<2.0", "~…"]).verdict).toBe("unknown"); // the list was cut
    expect(m("r2", ["<6.2.9200.25031"]).verdict).toBe("unknown"); // another notation
  });
  it("only names a fix on the same branch", () => {
    expect(m("7.2.3", [">=7.2.0,<=7.2.12"], ["7.4.11", "7.2.13"]).fix).toBe("7.2.13");
    expect(m("7.2.3", [">=7.2.0,<=7.2.12"], ["7.4.11"]).fix).toBeNull();
  });
  it("reads branch wildcards", () => {
    expect(m("7.4.12", ["<=7.4.*"]).verdict).toBe("yes");
    expect(m("7.5.0", ["<=7.4.*"]).verdict).toBe("no");
  });
  it("treats Oracle's last affected update as an upper bound", () => {
    expect(m("1.8.0 update 292", ["=1.8.0 update451"], [], { lastOnly: true }).verdict).toBe("maybe");
    expect(m("1.8.0 update 500", ["=1.8.0 update451"], [], { lastOnly: true }).verdict).toBe("no");
    expect(m("11.0.11", ["=17.0.15"], [], { lastOnly: true }).verdict).toBe("no");
  });
  it("uses whichever notation of the version the range is written in", () => {
    const o = { alt: "15.2.1118.7" };
    expect(m("2019 cumulative update 12", ["=2019 cumulative update 12"], [], o).verdict).toBe("yes");
    expect(m("2019 cumulative update 12", [">=15.02.0.0,<15.02.1258.12"], [], o).verdict).toBe("yes");
    expect(m("2019 cumulative update 12", ["<15.02.1118.7"], [], o).verdict).toBe("no");
  });
  it("labels ranges in words", () => {
    expect(rangeLabel(">=7.0.0,<7.0.6")).toBe("7.0.0 sampai sebelum 7.0.6");
    expect(rangeLabel("<=2.0")).toBe("sampai 2.0");
    expect(rangeLabel("=1.2")).toBe("1.2");
  });
});

describe("cleanVersion", () => {
  it.each([
    ["8.2p1 Ubuntu 4ubuntu0.5", "8.2p1", true],
    ["7.4.3-4ubuntu2.18", "7.4.3", true],
    ["2.4.6-97.el7", "2.4.6", true],
    ["9.2p1-2+deb12u2", "9.2p1", true],
    ["7.0 U3c", "7.0 update 3c", false],
    ["2016 CU23", "2016 cumulative update 23", false],
    ["1.8.0_292", "1.8.0 update 292", false],
    ["8u202", "1.8.0 update 202", false],
    ["v0.46.6", "0.46.6", false],
    ["3.X - 4.X", null, false],
    ["9.6.0 or later", null, false],
  ])("%s", (raw, version, distro) => expect(cleanVersion(raw)).toEqual({ version, distro }));
});

describe("parseStack", () => {
  it("reads a hand-written list", () => {
    expect(parsed("Web server: Nginx 1.18, PHP 7.4 + MySQL 5.7 dan Redis\n- WordPress 6.4.2\n2. Contact Form 7 5.3\nlog4j2")).toEqual([
      "Nginx@1.18", "PHP@7.4", "MySQL@5.7", "Redis@", "WordPress@6.4.2", "Contact Form 7@5.3", "log4j2@"]);
    expect(parsed("nginx:1.18-alpine\nDjango==3.2.4\nexpress@4.17.1\nExchange 2016 CU23\nNetScaler NS13.1: Build 49.13.nc")).toEqual([
      "nginx@1.18", "Django@3.2.4", "express@4.17.1", "Exchange@2016 cumulative update 23", "NetScaler@13.1-49.13"]);
  });
  it("reads nmap -sV output and skips closed ports", () => {
    const items = parseStack(`Nmap scan report for web01.lab (10.10.10.5)
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 2.3.4
22/tcp   open  ssh         OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)
80/tcp   open  http        Apache httpd 2.4.49 ((Unix) PHP/7.4.3)
|_http-generator: WordPress 6.2
135/tcp  open  msrpc       Microsoft Windows RPC
445/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
1433/tcp open  ms-sql-s    Microsoft SQL Server 2019 15.00.2000.00; RTM
3306/tcp open  mysql       MySQL 5.5.5-10.3.32-MariaDB-1:10.3.32+maria~focal
8443/tcp filtered https-alt
|   Product_Version: 10.0.17763
Nmap scan report for 10.10.10.6
53/tcp   open  domain      Microsoft DNS 6.1.7601 (1DB15D39) (Windows Server 2008 R2 SP1)`);
    expect(items.map((i) => `${i.name}@${i.version ?? ""} ${i.at.join()}`)).toEqual([
      "vsftpd@2.3.4 10.10.10.5:21", "OpenSSH@8.2p1 10.10.10.5:22", "Apache httpd@2.4.49 10.10.10.5:80", "PHP@7.4.3 10.10.10.5:80",
      "WordPress@6.2 10.10.10.5:80", "Samba smbd@ 10.10.10.5:445", "Microsoft SQL Server 2019@15.0.2000 10.10.10.5:1433",
      "MariaDB@10.3.32 10.10.10.5:3306", "Windows Server 2019 10.0.17763@ 10.10.10.5", "Windows Server 2008 R2 SP1@ 10.10.10.6:53"]);
    expect(items[1].distro).toBe(true);
  });
  it("reads nmap XML and grepable output", () => {
    const xml = `<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.9" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49" extrainfo="(Unix)"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service><script id="http-server-header" output="Apache/2.4.49 (Unix) PHP/7.4.3"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/><service name="https" product="nginx" version="1.0"/></port></ports></host></nmaprun>`;
    expect(parsed(xml)).toEqual(["Apache httpd@2.4.49", "Apache@2.4.49", "PHP@7.4.3"]);
    expect(parsed("Host: 10.0.0.1 (gw)\tPorts: 22/open/tcp//ssh//OpenSSH 7.4 (protocol 2.0)/, 80/open/tcp//http//Apache httpd 2.4.6 ((CentOS) PHP|5.4.16)/, 443/closed/tcp//https///"))
      .toEqual(["OpenSSH@7.4", "Apache httpd@2.4.6", "PHP@5.4.16"]);
  });
  it("reads HTTP headers, httpx, WhatWeb, WPScan and package.json", () => {
    expect(parsed("Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k\nX-Jenkins: 2.289\nX-Generator: Drupal 9 (https://www.drupal.org)"))
      .toEqual(["Apache@2.4.49", "OpenSSL@1.1.1k", "Jenkins@2.289", "Drupal@9"]);
    expect(parsed("https://a.example [200] [Login] [nginx/1.18.0] [PHP:7.4.3,WordPress:6.2.1]")).toEqual(["nginx@1.18.0", "PHP@7.4.3", "WordPress@6.2.1"]);
    expect(parsed('{"url":"https://c.example","tech":["Apache Tomcat:9.0.30"],"webserver":"nginx/1.20.1"}')).toEqual(["Apache Tomcat@9.0.30", "nginx@1.20.1"]);
    expect(parsed("http://d.example [200 OK] Apache[2.4.49], Country[RESERVED][ZZ], PHP[7.4.3], Title[Hello]")).toEqual(["Apache@2.4.49", "PHP@7.4.3"]);
    expect(parsed("[+] URL: http://e.example/ [10.0.0.1]\n[+] WordPress version 5.8.1 identified (Insecure).\n[+] contact-form-7\n | Version: 5.4.2 (100% confidence)"))
      .toEqual(["WordPress@5.8.1", "contact form 7@5.4.2"]);
    expect(parsed('{"dependencies":{"lodash":"^4.17.15"}}')).toEqual(["lodash@4.17.15"]);
  });
  it("reads CPE names", () => {
    expect(parseCpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")).toEqual({ key: ["http server", "apache"], version: "2.4.49" });
    expect(parseCpe("cpe:/a:igor_sysoev:nginx:1.18.0")).toEqual({ key: ["nginx", "igor sysoev"], version: "1.18.0" });
    expect(parseCpe("not a cpe")).toBeNull();
  });
  it("copes with junk and very long input", () => {
    expect(parseStack("")).toEqual([]);
    expect(parseStack("?!\n---\n12345\n\u0000")).toEqual([]);
    const t0 = performance.now();
    parseStack(`${"a ".repeat(50_000)}\n${"<port ".repeat(20_000)}\n${"nginx 1.18.0, ".repeat(5_000)}`);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});

describe("resolveProduct", () => {
  it.each([
    ["Apache httpd 2.4.49", "http server|apache=2.4.49"],
    ["Apache Tomcat/Coyote JSP engine", "tomcat|apache="],
    ["Citrix NetScaler httpd", "netscaler application delivery controller|citrix;netscaler gateway|citrix;adc|citrix netscaler="],
    ["Zope httpd", "zope|zope="],
    ["Atlassian Bamboo 9.2.1", "bamboo|atlassian=9.2.1"],
    ["Laravel 8.4.2", "framework|laravel~ignition|facade=8.4.2"],
    ["TYPO3", "typo3|typo3="],
    ["Apache Axis2", "axis2|apache="],
    ["Visual Studio 2022 17.4.3", "visual studio 2022|microsoft=17.4.3"],
    ["Netgear R7000", "r7000 firmware|netgear="],
    ["TP-Link Archer AX21", "archer ax21 firmware|tp link="],
    ["Zyxel USG FLEX 5.30", "usg flex 200 firmware|zyxel;usg flex 500 firmware|zyxel=5.30"],
    ["Fortinet FortiGate-VM64 http config", "fortios|fortinet="],
    ["Windows Server 2012 R2", "windows server 2012|microsoft=r2"],
    ["Windows Server 2019 10.0.17763.5000", "windows server 2019|microsoft=10.0.17763.5000"],
    ["Windows 10 21H2", "windows 10 21h2|microsoft="],
    ["Exchange 2019 15.2.1118.7", "exchange server|microsoft=2019 cumulative update 12"],
    ["iOS 17.1", "iphone os|apple=17.1"],
    ["Cisco IOS 15.2", "ios|cisco=15.2"],
    ["Nexus 3.68", "nexus repository manager|sonatype=3.68"],
    ["n8n 1.0", "n8n|n8n=1.0"],
    ["Elementor 3.11.6", "website builder|elementor=3.11.6"],
    ["jQuery UI 1.12", "=1.12"], // known, and not the same as jQuery
  ])("%s", (line, expected) => expect(resolved(line)).toBe(expected));
  it("does not guess", () => {
    expect(resolved("Contact Form 7 5.3")).toBeNull(); // not "contact form" by someone else
    expect(resolved("Aplikasi internal buatan sendiri")).toBeNull();
    expect(resolved("Server")).toBeNull();
  });
  it("offers products with a similar name", () => {
    expect(searchProducts("form", index).map((r) => r[0])).toEqual(["contact form"]);
    expect(searchProducts("usg flex", index)).toHaveLength(2);
  });
});

const cve = (id: string, r: string[], over: Partial<KbCve> = {}): KbCve => ({
  cve: id, name: null, title: id, published: "2024-01-01", cvss: 7.5, vector: null, ssvc: null, epss: null, cwes: [], kev: null,
  ransomware: 0, msf: [], nuclei: null, edb: [], changed_at: "2024-01-01T00:00:00Z", affected: { r }, ...over,
});
const result = (product: string, vendor: string, cves: KbCve[], total = cves.length): KbResult => ({ product, vendor, total, cves });

describe("checkStack", () => {
  it("merges the same component from two scanners and drops fingerprints that are not products", () => {
    const c = buildComponents([
      ...parseStack("Nmap scan report for 10.0.0.9\n80/tcp open http Apache httpd 2.4.49\n|_http-server-header: Apache/2.4.49 (Unix)\n443/tcp open http Apache httpd 2.4.49"),
      ...parseStack("https://a.example [200] [Login] [HSTS,Google Font API]"),
    ], index);
    expect(c).toHaveLength(1);
    expect(c[0]).toMatchObject({ name: "Apache httpd", version: "2.4.49", at: ["10.0.0.9:80", "10.0.0.9:443"], state: "ok" });
  });
  it("keeps a manual correction when the text is parsed again", () => {
    const items = parseStack("Contact Form 7 5.3\nnginx 1.18");
    const [first] = buildComponents(items, index);
    expect(first).toMatchObject({ state: "unknown", keys: [] });
    const fixed = { ...first, keys: [["contact form", "supsystic"]] as [string, string][], manual: true };
    const again = buildComponents(parseStack("nginx 1.18\nContact Form 7 5.3"), index, [fixed]);
    expect(again[1]).toMatchObject({ state: "ok", keys: [["contact form", "supsystic"]], manual: true });
  });
  it("ranks what can be exploited now above a high score, and leaves out what is not affected", () => {
    const components = buildComponents(parseStack("Apache 2.4.49"), index);
    expect(componentKeys(components)).toEqual([["http server", "apache"]]);
    const out = checkStack(components, [result("http server", "apache", [
      cve("CVE-A", ["<2.4.60"], { cvss: 9.8 }),
      cve("CVE-B", ["=2.4.49"], { kev: "2021-11-03", msf: [{ path: "exploit/x", type: "exploit" }], nuclei: "x.yaml", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N" }),
      cve("CVE-C", ["<2.4.10"]),
    ], 500)]);
    expect(out.findings.map((f) => f.cve.cve)).toEqual(["CVE-B", "CVE-A"]);
    expect(out.ruledOut).toBe(1);
    expect(out.truncated).toEqual([{ product: ["http server", "apache"], total: 500, compared: 3 }]);
  });
  it("does not claim more than the version proves", () => {
    const one = (line: string, r: KbResult) => checkStack(buildComponents(parseStack(line), index), [r]).findings[0]?.verdict;
    expect(one("Exchange 2016 CU23", result("exchange server", "microsoft", [cve("X", ["=2016 cumulative update 23"])]))).toBe("maybe");
    expect(one("Exchange 2016 CU23", result("exchange server", "microsoft", [cve("X", ["<15.01.2507.061"])]))).toBe("maybe");
    expect(one("Java 1.8.0_292", result("jdk", "oracle", [cve("X", ["=1.8.0 update451"])]))).toBe("maybe");
    // Ignition ships with Laravel under its own version numbers: worth a look when there is an exploit, else silent.
    expect(one("Laravel 8.4.2", result("ignition", "facade", [cve("X", ["<2.5.2"], { nuclei: "x.yaml" })]))).toBe("unknown");
    expect(one("Laravel 8.4.2", result("ignition", "facade", [cve("X", ["<2.5.2"])]))).toBeUndefined();
  });
  it("ranks a distribution package below a plain match", () => {
    const run = (line: string) => checkStack(buildComponents(parseStack(line), index), [result("openssh", "openbsd", [cve("X", ["<9.6"])])]).findings[0];
    expect(run("OpenSSH 8.2p1").score).toBeGreaterThan(run("OpenSSH 8.2p1 Ubuntu 4ubuntu0.5").score);
  });
  it("reads CVSS vectors of every version", () => {
    expect(isUnauthRemote("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(true);
    expect(isUnauthRemote("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H")).toBe(true);
    expect(isUnauthRemote("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBe(true);
    expect(isUnauthRemote("CVSS:3.1/AV:N/AC:L/PR:L/UI:N")).toBe(false);
    expect(isUnauthRemote(null)).toBe(false);
  });
});
