// "Cek Stack": the components of a stack against the exploit knowledge base. Everything here is a pure function; the
// browser runs it after fetching the CVEs of the products involved, and the Worker's alert job for new CVEs only.
import { normalize, productLabel, resolveProduct, searchProducts, type ProductIndex, type ProductKey, type ProductRow } from "./products";
import type { StackItem } from "./stack";
import { matchVersion, type Affected, type Verdict } from "./versions";

// --- Components ---------------------------------------------------------------------------------------------------------
export interface Component {
  /** Stable while the text around it changes, so corrections survive an edit. */
  id: string;
  name: string;
  version: string | null;
  /** The version in the vendor's other notation (Exchange builds). */
  alt?: string;
  distro: boolean;
  at: string[];
  keys: ProductKey[];
  /** Ships with the product under its own version numbers (Ignition in Laravel). */
  related: ProductKey[];
  /** Products or version corrected by hand; kept when the text is parsed again. */
  manual?: boolean;
}

/** ok: has CVEs to compare. clean: recognised, nothing with a public exploit on file. unknown: name not recognised. */
export type ComponentState = "ok" | "clean" | "unknown";
export interface ComponentRow extends Component {
  state: ComponentState;
  /** Products with a similar name, for the ones that were not recognised. */
  suggestions: ProductRow[];
}

const keyId = (k: ProductKey) => `${k[0]}|${k[1]}`;

/** What is missing from the knowledge base, going by the status of its last update (update_kb in fetcher/reconfeed/cli.py)
 *  and the number of products on file. Its first load is spread over about two days, and "nothing found" says little until
 *  it is done. */
export function kbGap(status: string | undefined, products: number): string | null {
  if (!products) return "Basis data exploit masih kosong, jadi belum ada yang bisa dicocokkan. Isinya mulai masuk di fetch berikutnya.";
  if (!status?.startsWith("partial")) return null;
  const waiting = Number(/(\d+) CVEs waiting/.exec(status)?.[1]);
  const why = waiting ? `${waiting.toLocaleString("id-ID")} CVE masih dicicil masuk` : "pengisian terakhir gagal sebagian";
  return `Basis data exploit belum lengkap: ${why}. CVE di KEV, Metasploit, dan nuclei masuk lebih dulu, tapi yang tidak muncul di sini belum tentu aman.`;
}

export function buildComponents(items: readonly StackItem[], index: ProductIndex, manual: readonly Component[] = []): ComponentRow[] {
  const picked = new Map(manual.filter((c) => c.manual).map((c) => [c.id, c]));
  const rows = new Map<string, ComponentRow>();
  for (const item of items) {
    const id = `${normalize(item.name)}|${item.version ?? ""}`;
    const own = picked.get(id);
    const r = own ? { keys: own.keys, related: own.related, version: own.version ?? item.version } : resolveProduct(item.name, item.version, index, item.cpe);
    // A browser fingerprint such as "HSTS" or "Google Font API" is not a product to report as unknown.
    if (item.soft && !own && (!r || (!r.keys.length && !r.related.length))) continue;
    const row: ComponentRow = {
      id, name: item.name, version: r ? r.version : item.version, distro: item.distro, at: [...item.at],
      ...(r && "alt" in r && r.alt ? { alt: r.alt } : {}),
      keys: r?.keys ?? [], related: r?.related ?? [],
      state: r ? (r.keys.length || r.related.length ? "ok" : "clean") : "unknown",
      suggestions: r ? [] : searchProducts(item.name, index, 3),
      ...(own ? { manual: true } : {}),
    };
    // "Apache httpd 2.4.49" from the banner and "Apache/2.4.49" from the header are one component.
    const same = row.keys.length ? `${row.keys.map(keyId).sort().join(";")}|${row.version ?? ""}` : id;
    const before = rows.get(same);
    if (before) {
      before.at = [...new Set([...before.at, ...row.at])];
      before.distro ||= row.distro;
    } else rows.set(same, row);
  }
  // A version beats "seen, version unknown" for the same product on the same place.
  const all = [...rows.values()];
  return all.filter((x) => x.version || !x.keys.length || !all.some((y) => y !== x && y.version
    && y.keys.map(keyId).join() === x.keys.map(keyId).join() && x.at.every((a) => y.at.includes(a))));
}

/** Components of a saved stack whose text was too long to keep. What was unknown then may be on file by now. */
export function restoreComponents(saved: readonly Component[], index: ProductIndex): ComponentRow[] {
  return saved.map((c) => {
    if (c.manual || c.keys.length || c.related.length) return { ...c, state: c.keys.length || c.related.length ? "ok" : "clean", suggestions: [] };
    const [again] = buildComponents([{ name: c.name, version: c.version, distro: c.distro, at: c.at }], index);
    return { ...again, id: c.id };
  });
}

export const componentKeys = (components: readonly Component[]): ProductKey[] => {
  const seen = new Map<string, ProductKey>();
  for (const c of components) for (const k of [...c.keys, ...c.related]) seen.set(keyId(k), k);
  return [...seen.values()];
};

// --- CVEs -----------------------------------------------------------------------------------------------------------------
export interface MsfModule {
  path: string;
  type: string;
  rank?: number;
  /** The module can test for the bug without exploiting it. */
  check?: boolean;
  /** "safe", or what it can do to the target: "crash-service-down", … */
  stability?: string;
}

/** One CVE of the knowledge base as /api/kb/match returns it, with the versions of the product that was asked for. */
export interface KbCve {
  cve: string;
  name: string | null;
  title: string;
  published: string | null;
  cvss: number | null;
  vector: string | null;
  /** exploitation/automatable/impact: "active/yes/total" */
  ssvc: string | null;
  epss: number | null;
  cwes: string[];
  kev: string | null;
  ransomware: number;
  msf: MsfModule[];
  nuclei: string | null;
  edb: { id: number; type: string; ok: number }[];
  changed_at: string;
  affected: Pick<Affected, "r" | "fix" | "eco">;
}

export interface KbResult {
  product: string;
  vendor: string;
  /** CVEs on file; `cves` holds the most important ones when there are more than the limit. */
  total: number;
  cves: KbCve[];
}

/** Reachable over the network, without an account or a victim's click. */
export function isUnauthRemote(vector: string | null): boolean {
  if (!vector) return false;
  if (/(?:^|\/)Au:/.test(vector)) return /(?:^|\/)AV:N/.test(vector) && /Au:N/.test(vector); // CVSS 2
  return /AV:N/.test(vector) && /PR:N/.test(vector) && /UI:N/.test(vector);
}

// --- Findings ---------------------------------------------------------------------------------------------------------------
export interface Hit {
  component: Component;
  product: ProductKey;
  verdict: Verdict;
  range: string | null;
  fix: string | null;
  /** The product only comes with the component. */
  related: boolean;
}

export interface Finding {
  cve: KbCve;
  /** Best hit first. */
  hits: Hit[];
  verdict: Verdict;
  score: number;
}

export interface CheckResult {
  findings: Finding[];
  /** CVEs left out because the version is not affected. */
  ruledOut: number;
  /** Products with more CVEs than were compared. */
  truncated: { product: ProductKey; total: number; compared: number }[];
}

const ORDER: Record<Verdict, number> = { yes: 0, maybe: 1, unknown: 2, no: 3 };

/** How interesting a CVE is to someone testing the target: can it be exploited today, by whom, how reliably. */
export function exploitScore(c: KbCve): number {
  const exploit = c.msf.some((m) => m.type === "exploit");
  return (c.kev ? 60 : 0) + (c.ransomware ? 10 : 0)
    + (exploit ? 40 : c.msf.length ? 15 : 0) + (c.msf.some((m) => m.check) ? 5 : 0)
    + (c.nuclei ? 25 : 0) + (c.edb.some((e) => e.ok) ? 15 : c.edb.length ? 8 : 0)
    + (c.ssvc?.startsWith("active") && !c.kev ? 30 : 0)
    + (isUnauthRemote(c.vector) ? 25 : 0) + (c.epss ?? 0) * 40 + (c.cvss ?? 0) * 3;
}

/** Something a tester can fire or that is being used in the wild, as opposed to "high CVSS". */
export const hasWeapon = (c: KbCve): boolean => !!(c.kev || c.msf.length || c.nuclei || c.edb.length || c.ssvc?.startsWith("active"));

/** Splits the products of a stack over requests: 8 products or about 500 CVEs each, so an answer stays small. */
export function packKeys(keys: readonly ProductKey[], index: ProductIndex, maxKeys = 8, maxCves = 500): ProductKey[][] {
  const size = ([product, vendor]: ProductKey) => Math.min(index.byProduct.get(product)?.find((r) => r[1] === vendor)?.[2] ?? 0, 400);
  const packs: { keys: ProductKey[]; cves: number }[] = [];
  for (const [key, n] of keys.map((k) => [k, size(k)] as const).sort((a, b) => b[1] - a[1])) {
    const pack = packs.find((p) => p.keys.length < maxKeys && p.cves + n <= maxCves);
    if (pack) {
      pack.keys.push(key);
      pack.cves += n;
    } else packs.push({ keys: [key], cves: n });
  }
  return packs.map((p) => p.keys);
}

const isJava = ([product, vendor]: ProductKey) => vendor === "oracle" && /^(?:jdk|jre)$/.test(product);

export function checkStack(components: readonly Component[], results: readonly KbResult[]): CheckResult {
  const byKey = new Map(results.map((r) => [`${r.product}|${r.vendor}`, r]));
  const findings = new Map<string, Finding>();
  const ruledOut = new Set<string>();
  for (const component of components) {
    for (const [keys, related] of [[component.keys, false], [component.related, true]] as const) {
      for (const product of keys) {
        for (const cve of byKey.get(keyId(product))?.cves ?? []) {
          // The version of a bundled part is not the version of the product around it.
          const m = matchVersion(related ? null : component.version, cve.affected, { alt: component.alt, lastOnly: isJava(product) });
          // "Exchange 2016 CU23" and "SharePoint 2019" get a security update every month that the name does not show.
          if (m.verdict === "yes" && product[1] === "microsoft" && m.range?.startsWith("=") && !/\d+\.\d+\.\d{4}/.test(m.range)) m.verdict = "maybe";
          if (m.verdict === "no") {
            ruledOut.add(cve.cve);
            continue;
          }
          if (related && !hasWeapon(cve)) continue;
          const hit: Hit = { component, product, verdict: m.verdict, range: m.range, fix: m.fix, related };
          const f = findings.get(cve.cve);
          if (!f) findings.set(cve.cve, { cve, hits: [hit], verdict: m.verdict, score: 0 });
          else {
            // Two vendor spellings of one product are one hit; the more certain one stays.
            const i = f.hits.findIndex((h) => h.component === component);
            if (i < 0) f.hits.push(hit);
            else if (ORDER[hit.verdict] < ORDER[f.hits[i].verdict]) f.hits[i] = hit;
          }
        }
      }
    }
  }
  for (const f of findings.values()) {
    f.hits.sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict]);
    f.verdict = f.hits[0].verdict;
    const certain = f.verdict === "yes" ? (f.hits.every((h) => h.verdict !== "yes" || h.component.distro) ? 60 : 100) : f.verdict === "maybe" ? 50 : 0;
    f.score = certain + exploitScore(f.cve);
    ruledOut.delete(f.cve.cve);
  }
  return {
    findings: [...findings.values()].sort((a, b) => b.score - a.score || (a.cve.cve < b.cve.cve ? 1 : -1)),
    ruledOut: ruledOut.size,
    truncated: results.filter((r) => r.total > r.cves.length)
      .map((r) => ({ product: [r.product, r.vendor] as ProductKey, total: r.total, compared: r.cves.length })),
  };
}

/** Without a version every CVE of a product is a "maybe": keeps the best few per component, and says how many are left
 *  out, so that one "WordPress" does not bury the rest. */
export function limitUnknown(findings: readonly Finding[], perComponent = 15): { shown: Finding[]; hidden: Map<Component, number> } {
  const seen = new Map<Component, number>();
  const hidden = new Map<Component, number>();
  const shown = findings.filter((f) => {
    if (f.verdict !== "unknown") return true;
    const c = f.hits[0].component;
    const n = (seen.get(c) ?? 0) + 1;
    seen.set(c, n);
    if (n <= perComponent) return true;
    hidden.set(c, (hidden.get(c) ?? 0) + 1);
    return false;
  });
  return { shown, hidden };
}

export interface VerdictText {
  label: string;
  tone: "red" | "amber" | "slate";
}

/** What the match means for a tester, in a few words. */
export function verdictText(h: Pick<Hit, "verdict" | "related" | "component" | "product">): VerdictText {
  if (h.related) return { label: `Cek manual: ${productLabel(h.product)} bawaan ${h.component.name}`, tone: "slate" };
  if (h.verdict === "yes") return h.component.distro ? { label: "Cek patch distro", tone: "amber" } : { label: "Versi terdampak", tone: "red" };
  if (h.verdict === "maybe") return { label: h.product[1] === "microsoft" ? "Cek level patch" : "Cek versi lengkap", tone: "amber" };
  return { label: h.component.version ? "Cek manual" : "Versi belum diketahui", tone: "slate" };
}
