// External references for the CVE detail panel. Everything returned here is built from a validated
// CVE/CWE id or a module/template path that is restricted to safe characters, so feed content can
// never inject a scheme or a host.
import type { Item } from "./types";

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const PATH_RE = /^[\w./-]{1,200}$/;

/** The CVE id an item is about: its own id (cve:CVE-…), or the first CVE a PSIRT/exploit item names. */
export function cveOf(item: Pick<Item, "id" | "extra">): string | null {
  const own = item.id.startsWith("cve:") ? item.id.slice(4).toUpperCase() : null;
  if (own && CVE_RE.test(own)) return own;
  return relatedCves(item)[0] ?? null;
}

/** CVE ids listed in `extra` (PSIRT advisories: extra.cves; GHSA/KEV: extra.cve). */
export function relatedCves(item: Pick<Item, "extra">): string[] {
  const raw = [...(Array.isArray(item.extra?.cves) ? item.extra.cves : []), item.extra?.cve];
  return [...new Set(raw.filter((c): c is string => typeof c === "string").map((c) => c.toUpperCase()))].filter((c) =>
    CVE_RE.test(c),
  );
}

export interface Ref {
  label: string;
  href: string;
}

export function cveRefs(cve: string): Ref[] {
  if (!CVE_RE.test(cve)) return [];
  const q = encodeURIComponent(cve);
  return [
    { label: "NVD", href: `https://nvd.nist.gov/vuln/detail/${cve}` },
    { label: "CVE.org", href: `https://www.cve.org/CVERecord?id=${cve}` },
    { label: "Exploit-DB", href: `https://www.exploit-db.com/search?cve=${cve.slice(4)}` },
    { label: "PoC di GitHub", href: `https://github.com/search?q=${q}&type=repositories` },
  ];
}

export function metasploitUrl(path: unknown): string | null {
  return typeof path === "string" && PATH_RE.test(path) ? `https://www.rapid7.com/db/modules/${path}/` : null;
}

export function nucleiUrl(path: unknown, cve: string | null): string | null {
  if (typeof path === "string" && PATH_RE.test(path) && path.endsWith(".yaml"))
    return `https://github.com/projectdiscovery/nuclei-templates/blob/main/${path}`;
  if (cve && CVE_RE.test(cve))
    return `https://github.com/search?q=repo%3Aprojectdiscovery%2Fnuclei-templates+${cve}&type=code`;
  return null;
}

export function cweUrl(cwe: string): string | null {
  const m = /^CWE-(\d{1,5})$/i.exec(cwe);
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null;
}
