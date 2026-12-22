// Reads whatever a tester has at hand (a plain list, nmap -oN/-oG/-oX, Server headers, httpx or WhatWeb output, CPE
// names, package.json) and returns the products and versions in it. Pure functions; nothing leaves the browser.
import { isAlias, normalize, type ProductKey } from "./products";
import { cleanVersion } from "./versions";

export interface StackItem {
  /** Product as written or as the scanner reported it. */
  name: string;
  /** Comparable version, null when there is none. */
  version: string | null;
  /** Package from a Linux distribution: security fixes are backported without changing the version. */
  distro: boolean;
  /** Where it was seen: "10.0.0.5:443". */
  at: string[];
  /** Product and vendor from the scanner's CPE. */
  cpe?: ProductKey;
  /** Fingerprint without a version: left out silently when the knowledge base does not know it. */
  soft?: boolean;
}

const MAX_ITEMS = 400;

// --- Small helpers -----------------------------------------------------------------------------------------------------
const unescapeXml = (s: string) =>
  s.replace(/&(?:lt|gt|quot|apos|amp|#(\d+)|#x([0-9a-f]+));/gi, (m, dec?: string, hex?: string) => {
    if (dec || hex) {
      const code = dec ? Number(dec) : parseInt(hex!, 16);
      return code < 0x110000 ? String.fromCodePoint(code) : "";
    }
    return ({ "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'", "&amp;": "&" } as Record<string, string>)[m.toLowerCase()] ?? m;
  });

/** cpe:/a:apache:http_server:2.4.49 and cpe:2.3:a:apache:http_server:2.4.49:*:… */
export function parseCpe(cpe: string): { key: ProductKey; version: string | null } | null {
  const m = /^cpe:(?:2\.3:|\/)([aoh]):([^:\s]+):([^:\s]+)(?::([^:\s]+))?(?::([^:\s]+))?/i.exec(cpe.trim());
  if (!m) return null;
  const text = (s: string) => normalize(decodeURIComponent(s.replace(/%(?![0-9a-f]{2})/gi, "%25")).replace(/\\(.)/g, "$1"));
  const none = (s: string | undefined) => !s || s === "*" || s === "-";
  const update = none(m[5]) ? "" : ` ${m[5].replace(/_/g, " ")}`;
  const version = none(m[4]) ? null : cleanVersion(m[4].replace(/\\(.)/g, "$1") + update).version;
  return { key: [text(m[3]), text(m[2])], version };
}

/** "Microsoft SQL Server 2019 15.00.2000.00; RTM" -> year in the name, build as the version. Scanners report
 *  15.00.2000.00 for what is really 15.0.2000.5, so a zero revision is dropped. */
function sqlServer(text: string): [name: string, version: string | null] | null {
  const m = /^((?:microsoft |ms )?sql server)(?:\s+(20\d\d))?(?:.*?\b(\d{2}\.\d{1,2}\.\d{3,5}(?:\.\d+)?))?/i.exec(text.trim());
  if (!m || (!m[2] && !m[3])) return null;
  const build = m[3]?.split(".").map(Number).join(".").replace(/\.0$/, "") ?? null;
  return [m[2] ? `${m[1]} ${m[2]}` : m[1], build];
}

/** CPEs that describe the platform rather than a product to check. */
const TOO_BROAD = new Set(["linux kernel|linux", "windows|microsoft", "unix|", "linux|"]);

class Collector {
  private readonly items = new Map<string, StackItem>();

  add(name: string, rawVersion: string | null | undefined, at?: string | null, more: { cpe?: ProductKey; soft?: boolean; distro?: boolean } = {}) {
    const label = name.replace(/\s+/g, " ").replace(/^["'`(]+|["'`,;:]+$/g, "").trim().slice(0, 80);
    if (!/[a-z]/i.test(label) || label.length < 2 || this.items.size >= MAX_ITEMS) return;
    const { version, distro } = cleanVersion(rawVersion);
    const id = `${normalize(label)}|${version ?? ""}`;
    const item = this.items.get(id);
    if (item) {
      if (at && !item.at.includes(at) && item.at.length < 50) item.at.push(at);
      item.cpe ??= more.cpe;
      item.distro ||= distro || !!more.distro;
      if (!more.soft) delete item.soft;
      return;
    }
    this.items.set(id, {
      name: label, version, distro: distro || !!more.distro, at: at ? [at] : [],
      ...(more.cpe ? { cpe: more.cpe } : {}), ...(more.soft ? { soft: true } : {}),
    });
  }

  list(): StackItem[] {
    // "nginx" next to "nginx 1.18.0" on the same place adds nothing.
    const all = [...this.items.values()];
    return all.filter((x) => x.version || !all.some((y) => y !== x && y.version && normalize(y.name) === normalize(x.name)
      && x.at.every((a) => y.at.includes(a))));
  }
}

// --- HTTP headers --------------------------------------------------------------------------------------------------------
const HEADER = /^\s*(?:[<|_\s-]*)(server|x-powered-by|x-generator|x-aspnet-version|x-aspnetmvc-version|x-jenkins|x-drupal-cache|x-runtime|x-varnish|x-confluence-request-time|x-gitlab-meta|via|microsoftsharepointteamservices|http-server-header|http-generator)\s*:\s*(.*)$/i;

/** `Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3` -> three products. */
function serverTokens(value: string, at: string | null, out: Collector) {
  const distro = /\((?:ubuntu|debian|centos|red hat|fedora|amazon|rocky|alma)/i.test(value);
  const plain = value.replace(/\([^)]*\)/g, " ");
  const tokens = [...plain.matchAll(/([A-Za-z][\w.+-]*(?: [A-Za-z][\w.+-]*)?)\/v?(\d[\w.+~-]*)/g)];
  for (const [, name, version] of tokens) out.add(name.replace(/^(?:with|and) /i, ""), version, at, { distro });
  if (!tokens.length) {
    const m = /^\s*([A-Za-z][\w .+-]*?)(?:\s+v?(\d[\w.+-]*))?\s*$/.exec(plain);
    if (m) out.add(m[1], m[2], at, { soft: !m[2], distro });
  }
}

function header(name: string, value: string, at: string | null, out: Collector) {
  const v = value.trim();
  switch (name.toLowerCase()) {
    case "x-jenkins":
      return out.add("Jenkins", v, at);
    case "x-aspnet-version":
      return out.add("ASP.NET", v, at, { soft: true });
    case "x-aspnetmvc-version":
      return out.add("ASP.NET MVC", v, at, { soft: true });
    case "x-drupal-cache":
      return out.add("Drupal", null, at);
    case "x-confluence-request-time":
      return out.add("Confluence", null, at);
    case "x-gitlab-meta":
      return out.add("GitLab", null, at);
    case "microsoftsharepointteamservices":
      return out.add("SharePoint Server", v, at);
    case "x-varnish":
    case "x-runtime":
    case "via":
      return;
    default:
      for (const part of v.split(/,(?![^(]*\))/)) serverTokens(part, at, out);
  }
}

// --- nmap ----------------------------------------------------------------------------------------------------------------
/** Windows build numbers as NTLM and SMB report them. The same build is a server and a desktop release; the server
 *  name is used because their CVE lists hardly differ. */
const WINDOWS_BUILD: Record<string, string> = {
  "6.1.7601": "Windows Server 2008 R2 SP1", "6.2.9200": "Windows Server 2012", "6.3.9600": "Windows Server 2012 R2",
  "10.0.14393": "Windows Server 2016", "10.0.17763": "Windows Server 2019", "10.0.20348": "Windows Server 2022",
  "10.0.26100": "Windows Server 2025", "10.0.19045": "Windows 10 22H2", "10.0.22631": "Windows 11 23H2",
};

function windowsBuild(version: string, at: string | null, out: Collector) {
  const build = version.split(".").slice(0, 3).join(".");
  const name = WINDOWS_BUILD[build];
  if (name) out.add(build.startsWith("10.") ? `${name} ${version}` : name, null, at);
}

/** What nmap prints for a service: product, version and CPE. Skips services that only name a protocol. */
function service(product: string, version: string, extra: string, cpes: string[], at: string, out: Collector) {
  const known = cpes.map(parseCpe).filter((c) => c && !TOO_BROAD.has(c.key.join("|")) && !TOO_BROAD.has(`${c.key[0]}|`));
  const name = product.trim();
  const distro = cleanVersion(`${version} ${extra}`).distro;
  if (/coyote/i.test(name)) version = "";
  const sql = sqlServer(`${name} ${version}`);
  if (sql) return out.add(...sql, at);
  // MariaDB announces itself as MySQL: "5.5.5-10.3.32-MariaDB-1:10.3.32+maria~focal".
  const maria = /(?:^|-)(\d+\.\d+\.\d+)-mariadb/i.exec(version);
  if (maria) return out.add("MariaDB", maria[1], at, { distro });
  // "Microsoft DNS 6.1.7601 (1DB15D39) (Windows Server 2008 R2 SP1)"
  const windows = /\bWindows Server 20\d\d(?: R2)?(?: SP\d)?/i.exec(`${name} ${extra}`)?.[0];
  if (windows && !/ - \d{4}/.test(name)) out.add(windows, null, at);
  if (/^microsoft (?:dns|ftpd|esmtp|windows)\b/i.test(name)) return;
  if (name && !/^(?:unknown|tcpwrapped)$/i.test(name)) {
    const cpe = known.find((c) => c && normalize(name).includes(c.key[0].split(" ")[0])) ?? known[0];
    const ver = version && cleanVersion(version).version ? `${version} ${extra}` : cpe?.version ?? version;
    // Services of Windows itself say nothing about a product.
    if (!/^microsoft (?:terminal services|httpapi)/i.test(name)) out.add(name, ver, at, { cpe: cpe?.key, distro });
  } else for (const c of known) if (c) out.add(c.key[0], c.version, at, { cpe: c.key, distro });
  // "Apache httpd 2.4.49 ((Unix) PHP/7.4.3 OpenSSL/1.1.1k)"
  for (const [, n, v] of extra.matchAll(/([A-Za-z][\w.+-]*)\/v?(\d[\w.+~-]*)/g)) out.add(n, v, at, { distro });
}

const attr = (tag: string, name: string) => {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(tag);
  return m ? unescapeXml(m[1]) : "";
};

function nmapXml(text: string, out: Collector) {
  for (const [, host] of text.matchAll(/<host[\s>]([\s\S]*?)<\/host>/g)) {
    const address = [...host.matchAll(/<address\b[^>]*>/g)].map(([t]) => t).find((t) => !/addrtype="mac"/.test(t));
    const ip = attr(address ?? "", "addr") || attr(/<hostname\b[^>]*>/.exec(host)?.[0] ?? "", "name");
    for (const [, open, body] of host.matchAll(/<port\b([^>]*)>([\s\S]*?)<\/port>/g)) {
      if (!/<state\b[^>]*state="open"/.test(body)) continue;
      const at = `${ip}:${attr(open, "portid")}`;
      const svc = /<service\b[^>]*>/.exec(body)?.[0];
      if (svc) {
        const cpes = [...body.matchAll(/<cpe>([^<]+)<\/cpe>/g)].map((m) => unescapeXml(m[1]));
        service(attr(svc, "product"), attr(svc, "version"), attr(svc, "extrainfo"), cpes, at, out);
      }
      for (const [tag] of body.matchAll(/<script\b[^>]*id="(?:http-server-header|http-generator)"[^>]*>/g))
        header(attr(tag, "id"), attr(tag, "output"), at, out);
    }
    for (const [tag] of host.matchAll(/<osmatch\b[^>]*>/g)) {
      const name = attr(tag, "name");
      if (Number(attr(tag, "accuracy")) >= 95 && /windows server|windows (?:xp|7|8|10|11|vista)\b|esxi|fortios|junos|pan-os/i.test(name) && !/ or |,/.test(name)) {
        out.add(name.replace(/^Microsoft /, ""), null, ip);
        break;
      }
    }
  }
}

const PORT_LINE = /^(\d{1,5})\/(?:tcp|udp|sctp)\s+open(?:\|filtered)?\s+(\S+)(?:\s+(.*))?$/;

/** "Apache httpd 2.4.49 ((Unix))" -> product, version, extra. */
function splitBanner(text: string): [product: string, version: string, extra: string] {
  const extra = /\((.*)\)\s*$/.exec(text)?.[1] ?? "";
  const plain = text.replace(/\s*\(.*$/, "").trim();
  const m = /^(.*?)\s+v?(\d[\w.+~:-]*(?:\s+(?:[A-Z][a-z]+ [\w.+~-]+|or later|- .*))?)$/.exec(plain);
  if (/windows (?:server )?(?:\d|xp|vista|nt)/i.test(plain) || !m) return [plain, "", extra];
  return [m[1], m[2], extra];
}

function nmapText(lines: string[], out: Collector) {
  let host = "";
  let at = "";
  for (const line of lines) {
    const report = /^Nmap scan report for (.+)$/.exec(line);
    if (report) {
      host = /\(([^)]+)\)\s*$/.exec(report[1])?.[1] ?? report[1].trim();
      continue;
    }
    const grep = /^Host: (\S+).*?\sPorts: (.*?)(?:\t|$)/.exec(line);
    if (grep) {
      for (const p of grep[2].split(/,\s+(?=\d+\/)/)) {
        const [port, state, , , , , banner = ""] = p.split("/");
        if (state === "open" && banner) service(...splitBanner(banner.replace(/\|/g, "/")), [], `${grep[1]}:${port}`, out);
      }
      continue;
    }
    const port = PORT_LINE.exec(line.trim());
    if (port) {
      at = host ? `${host}:${port[1]}` : `port ${port[1]}`;
      if (port[3]) service(...splitBanner(port[3].replace(/^syn-ack(?: ttl \d+)?\s+/, "")), [], at, out);
      continue;
    }
    const os = /^\|\s+OS: (Windows (?:Server )?[\w.]+(?: R2)?)/.exec(line) ?? /^OS details: (?:Microsoft )?(Windows Server \d{4}(?: R2)?(?: SP\d)?)(?: build \d+)?$/.exec(line);
    if (os) out.add(os[1], null, host || null);
    const build = /^\|_?\s+Product_Version: (\d+\.\d+\.\d+)/.exec(line);
    if (build) windowsBuild(build[1], host || null, out);
    const h = HEADER.exec(line);
    if (h) header(h[1], h[2], at || host || null, out);
  }
}

/** WPScan: WordPress itself, then every plugin and theme with its version on a later line. */
function wpscan(lines: string[], out: Collector) {
  let site: string | null = null;
  let part: string | null = null;
  const flush = (version: string | null = null) => {
    if (part) out.add(part.replace(/[-_]/g, " "), version, site, { soft: !version });
    part = null;
  };
  for (const line of lines) {
    const url = /^\[\+\] URL: (\S+)/.exec(line);
    if (url) site = place(url[1]);
    const core = /^\[\+\] WordPress version (\d[\w.]*) identified/.exec(line);
    if (core) out.add("WordPress", core[1], site);
    const name = /^\[\+\] (?:WordPress theme in use: )?([a-z0-9][\w-]+)$/.exec(line.trim());
    if (name) {
      flush();
      part = name[1];
    }
    const version = /^\s*\|\s*Version: (\d[\w.]*)/.exec(line);
    if (version) flush(version[1]);
  }
  flush();
}

// --- Web fingerprinting -----------------------------------------------------------------------------------------------------
const place = (url: string): string => {
  const m = /^(?:(https?):\/\/)?([^/\s:]+)(?::(\d+))?/i.exec(url);
  return m ? `${m[2]}:${m[3] ?? (m[1]?.toLowerCase() === "http" ? 80 : 443)}` : url;
};

/** httpx `[PHP:7.4.3,WordPress:6.2]`, `[nginx/1.18.0]`; WhatWeb `Apache[2.4.49], PHP[7.4.3]`. */
function fingerprintLine(line: string, out: Collector): boolean {
  const url = /^(https?:\/\/\S+)\s+\[/.exec(line);
  if (!url) return false;
  const at = place(url[1]);
  const rest = line.slice(url[1].length);
  const whatweb = [...rest.matchAll(/(?:^|[\s,])([A-Za-z][\w.+ -]{1,40}?)\[([^\]]*)\]/g)];
  if (whatweb.length > 1) {
    for (const [, name, value] of whatweb) {
      if (/^(?:country|ip|title|email|cookies|httponly|uncommonheaders|script|meta-|html5|redirectlocation|strict-|x-(?!powered))/i.test(name.trim())) continue;
      if (/^httpserver$/i.test(name.trim())) continue; // repeated in full in the next bracket
      if (/^x-powered-by$/i.test(name.trim())) serverTokens(value, at, out);
      else out.add(name, /^v?\d/.test(value) ? value.split(",")[0] : null, at, { soft: !/^v?\d/.test(value) });
    }
    for (const [, value] of rest.matchAll(/HTTPServer(?:\[[^\]]*\])*\[([^\]]+)\]/g)) serverTokens(value, at, out);
    return true;
  }
  for (const [, group] of rest.matchAll(/\[([^\]]*)\]/g)) {
    if (/^\d{3}$|^\d+$/.test(group)) continue;
    const parts = group.split(",").map((s) => s.trim());
    const versioned = parts.filter((p) => /^[A-Za-z][\w.+ -]*[:/]v?\d/.test(p));
    if (!versioned.length && parts.length < 2) continue; // a page title
    for (const p of parts) {
      const m = /^([A-Za-z][\w.+ -]*?)(?:[:/]v?(\d[\w.+-]*))?$/.exec(p);
      if (m) out.add(m[1], m[2], at, { soft: !m[2] });
    }
  }
  return true;
}

function json(value: unknown, out: Collector): boolean {
  const rows = Array.isArray(value) ? value : [value];
  let hit = false;
  for (const row of rows.slice(0, 5000)) {
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    // httpx -json
    if (typeof r.url === "string" || typeof r.input === "string") {
      const at = place(String(r.url ?? r.input));
      if (Array.isArray(r.tech)) {
        hit = true;
        for (const t of r.tech) {
          const [name, version] = String(t).split(/:(?=\d)/);
          out.add(name, version, at, { soft: !version });
        }
      }
      if (typeof r.webserver === "string") {
        hit = true;
        serverTokens(r.webserver, at, out);
      }
    }
    // package.json, composer.json
    for (const k of ["dependencies", "devDependencies", "require"]) {
      if (!r[k] || typeof r[k] !== "object") continue;
      hit = true;
      for (const [name, version] of Object.entries(r[k] as Record<string, unknown>))
        if (typeof version === "string" && !/^(?:ext-|lib-)/.test(name))
          out.add(name.replace(/^laravel\/framework$/, "laravel"), version.replace(/^[\^~>=<v\s]+/, "").split(/[\s|,]/)[0], null, { soft: true });
    }
  }
  return hit;
}

// --- Plain text ---------------------------------------------------------------------------------------------------------------
const LABEL = /^(?:web ?server|server|app(?:lication)? ?server|operating system|sistem operasi|os|platform|database|db|dbms|basis data|cms|framework|bahasa(?: pemrograman)?|language|programming language|backend|back end|frontend|front end|runtime|vpn(?: gateway)?|firewall|waf|mail(?: ?server)?|email|cache|proxy|reverse proxy|load ?balancer|library|libraries|app|aplikasi|application|stack|tech(?:nology)?(?: stack)?|teknologi|versi|version|service|layanan|komponen|component|product|produk|hypervisor|virtualisasi|ci\/cd|monitoring|erp|webmail)\s*[:=-]\s+(?=\S)/i;

const VERSION = String.raw`\d[\w.]*(?:\(\d+\)\w*)?(?:[-_+~][\w.]+)*`;
/** Name and version: "nginx 1.18.0", "PHP/7.4", "nginx:1.18-alpine", "Django==3.2.4", "Exchange 2016 CU23". */
const NAMED = new RegExp(
  String.raw`^(.*?[\w+#)])["']?[\s/:@=_-]+["']?(?:versi(?:on)?|ver\.?)?\s*v?(${VERSION})(?:\s*,?\s*((?:u|update|cu|cumulative update|sp|service pack|patch|build|hotfix|r)\s?\d+\w*|r2))?(?:[\s(,"'].*)?$`,
  "i",
);
const TWO_NUMBERS = /^(.*[A-Za-z)][ -]\d{1,4}[a-z]?)\s+v?(\d+\.\d[\w.]*(?:-[\w.]+)*)(?:\s.*)?$/;
/** "PHP8.1", "jQuery3.4.1", "MySQL8" */
const GLUED = /^([A-Za-z][A-Za-z .+#-]{2,}?)(\d+(?:\.\d+)*)$/;

function plain(part: string, out: Collector) {
  let text = part.trim().replace(/^[-*•–>]+\s*|^\d+[.)]\s+/g, "").replace(LABEL, "").trim();
  if (!text || text.startsWith("#") || text.startsWith("//")) return;
  text = text.replace(/\bNS(\d+\.\d+): ?Build (\d+\.\d+)(?:\.nc)?/i, "$1-$2").replace(/^["']|["'],?$/g, "");
  if (/^https?:\/\/\S+$/i.test(text) || /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d+)?$/.test(text)) return;
  if (/windows/i.test(text)) return out.add(text.replace(/\((.*?)\)/g, " $1 "), null);
  const sql = sqlServer(text);
  if (sql) return out.add(...sql);
  // "Contact Form 7 5.3", "Visual Studio 2022 17.4.3": the first number belongs to the name.
  const two = TWO_NUMBERS.exec(text);
  if (two) return out.add(two[1], two[2], null, { distro: cleanVersion(text).distro });
  const m = NAMED.exec(text) ?? (isAlias(text) ? null : GLUED.exec(text));
  if (m) {
    const name = m[1].replace(/["':=<>~^]+\s*$/, "").replace(/\s+(?:versi(?:on)?|ver\.?|v)$/i, "");
    // The rest of the text can tell that it is a distribution package: "OpenSSH 8.2p1 Ubuntu 4ubuntu0.5".
    const vague = /\bor (?:later|newer|above)\b|\bke atas\b/i.test(text);
    return out.add(name, vague ? null : `${m[2]}${m[3] ? ` ${m[3]}` : ""}`, null, { distro: cleanVersion(text).distro });
  }
  if (text.length <= 60 && text.split(/\s+/).length <= 6) out.add(text, null);
}

/** Split "Nginx 1.18, PHP 7.4 + MySQL 5.7 dan Redis" but not "OpenSSH 8.2p1 (Ubuntu, protocol 2)". */
const splitList = (line: string) =>
  line.split(/\s*[;|\t]\s*|\s*,\s*(?![^(]*\))|\s+(?:\+|&|dan|and|\/)\s+(?=[A-Za-z])/i).filter((s) => s.trim());

/** Line between the files of a multi-file upload; each one can be in its own format. */
export const fileMark = (name: string) => `----- file: ${name.replace(/[\r\n]/g, " ")} -----`;
const FILE_MARK = /^----- file: .* -----$/m;

export function parseStack(text: string): StackItem[] {
  const out = new Collector();
  // eslint-disable-next-line no-control-regex -- colour codes of terminal tools
  const clean = text.replace(/\r\n?/g, "\n").replace(/\x1b\[[0-9;]*m/g, "");
  for (const part of clean.split(FILE_MARK)) if (part.trim()) parseOne(part.trim(), out);
  return out.list();
}

function parseOne(input: string, out: Collector) {
  if (/<nmaprun\b|<host[\s>][\s\S]*<ports>/.test(input)) return nmapXml(input, out);
  if (/^[[{]/.test(input)) {
    try {
      if (json(JSON.parse(input), out)) return;
    } catch {
      /* not one JSON document: maybe one per line, or not JSON at all */
    }
  }
  const lines = input.split("\n");
  if (/WordPress Security Scanner|^\[\+\] WordPress version /m.test(input)) return wpscan(lines, out);
  if (lines.some((l) => PORT_LINE.test(l.trim()) || /^Host: \S+.*\sPorts: /.test(l))) return nmapText(lines, out);
  for (const raw of lines.slice(0, 5000)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("{")) {
      try {
        if (json(JSON.parse(line), out)) continue;
      } catch {
        /* fall through */
      }
    }
    const cpes = line.match(/cpe:(?:2\.3:|\/)[aoh]:[^\s,"'<>]+/gi);
    if (cpes) {
      for (const c of cpes) {
        const p = parseCpe(c);
        if (p) out.add(p.key[0], p.version, null, { cpe: p.key });
      }
      continue;
    }
    if (fingerprintLine(line, out)) continue;
    const h = HEADER.exec(line);
    if (h && (h[1].toLowerCase() !== "server" || /\/\d|^\s*(?:nginx|apache|cloudflare|microsoft-iis|litespeed|openresty)\b/i.test(h[2]))) {
      header(h[1], h[2], null, out);
      continue;
    }
    const dep = /^"([@\w./-]+)"\s*:\s*"[\^~>=<v\s]*(\d[\w.+-]*)[^"]*",?$/.exec(line);
    if (dep) {
      out.add(dep[1], dep[2], null, { soft: true });
      continue;
    }
    // `Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3` pasted without the header name
    if ((line.match(/[A-Za-z]\/v?\d/g) ?? []).length > 1 && !/,/.test(line)) {
      serverTokens(line, null, out);
      continue;
    }
    for (const part of splitList(line)) plain(part, out);
  }
}
