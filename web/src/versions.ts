// Is this version inside the affected ranges of a CVE? Pure functions, shared by "Cek Stack" in the browser, the
// alert job in the Worker and the detail panel. The range strings come from fetcher/reconfeed/affected.py:
// ">=7.0.0,<7.0.6" (all must hold), "=2.4.49", "*" (no version given), "<=7.4.*" (the whole branch), and "~text"
// for anything that is not a version expression ("~…" marks a list that was cut).

/** yes/no: decided. maybe: the version is too coarse to tell ("7.4" against "<7.4.30"). unknown: the CVE record or
 *  the stack gives no version to compare. */
export type Verdict = "yes" | "maybe" | "no" | "unknown";

type Token = readonly [rank: number, n: number, text: string];
const PRE = new Set(["alpha", "beta", "rc", "m", "pre", "preview", "dev", "snapshot"]);
const NUM = 3;
const LETTER = 2;
const PRE_RELEASE = 0;

const tokenize = (v: string): Token[] =>
  (v.toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((t) =>
    /^\d/.test(t) ? [NUM, Number(t), ""] : [PRE.has(t) ? PRE_RELEASE : LETTER, 0, t],
  );

/** 7.4.0 = 7.4 and 9.0.0-M1 = 9.0-M1: zeros that end a run of numbers carry no information. */
function trimZeros(tokens: Token[]): Token[] {
  return tokens.filter((t, i) => {
    if (t[0] !== NUM || t[1] !== 0 || i === 0) return true;
    let j = i;
    while (j < tokens.length && tokens[j][0] === NUM && tokens[j][1] === 0) j++;
    return j < tokens.length && tokens[j][0] === NUM;
  });
}

/** Orders versions: 7.4-rc1 < 7.4 = 7.4.0 < 7.4a < 7.4.1 < 7.10. */
export function compareVersions(a: string, b: string): number {
  const x = trimZeros(tokenize(a));
  const y = trimZeros(tokenize(b));
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i];
    const q = y[i];
    if (!p || !q) {
      const [rest, sign] = p ? [p, 1] : [q, -1];
      return rest[0] === PRE_RELEASE ? -sign : sign;
    }
    const d = p[0] - q[0] || p[1] - q[1] || (p[2] < q[2] ? -1 : p[2] > q[2] ? 1 : 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

const same = (a: Token | undefined, b: Token | undefined) => !!a && !!b && a[0] === b[0] && a[1] === b[1] && a[2] === b[2];

/** "7.4" against "7.4.30", "1.1.1" against "1.1.1k", "R2" against "R2 SP1": the stack may simply have left out the
 *  rest. Returns what is left of the bound, or null when the version is not a shorter form of it. */
function missingPart(version: string, bound: string): Token[] | null {
  const v = tokenize(version);
  const b = tokenize(bound);
  if (!v.length || v.length >= b.length || !v.every((t, i) => same(t, b[i]))) return null;
  return b[v.length][0] === PRE_RELEASE ? null : b.slice(v.length);
}

type Tri = "yes" | "maybe" | "no";

function holds(version: string, op: string, bound: string): Tri {
  if (/(?:\.[x*])+$/i.test(bound)) {
    // "7.4.*" and "9.1.x.x": the branch as a whole.
    const base = bound.replace(/(?:\.[x*])+$/i, "");
    const v = tokenize(version);
    if (tokenize(base).every((t, i) => same(t, v[i])))
      return op === "<" || op === ">" ? "no" : "yes";
    if (missingPart(version, base)) return "maybe";
    if (op === "=") return "no";
    const c = compareVersions(version, base);
    return (op[0] === "<" ? c < 0 : c > 0) ? "yes" : "no";
  }
  const rest = missingPart(version, bound);
  if (rest) {
    // Every 7.4.x is >= 7.4.0; whether it is >= 7.4.30 depends on the part we were not told.
    const zero = rest.every((t) => t[0] === NUM && t[1] === 0);
    if (zero && op === ">=") return "yes";
    if (zero && op === "<") return "no";
    return "maybe";
  }
  const c = compareVersions(version, bound);
  const ok = op === "=" ? c === 0 : op === "<" ? c < 0 : op === "<=" ? c <= 0 : op === ">" ? c > 0 : c >= 0;
  return ok ? "yes" : "no";
}

/** Releases named after a year ("2019 cumulative update 12") and build numbers ("15.2.1118.7") do not compare. */
const style = (v: string): "year" | "number" | "text" => {
  const m = /^\D*?(\d+)/.exec(v);
  return !/^v?\d/i.test(v) ? "text" : Number(m![1]) >= 1990 ? "year" : "number";
};

/** null: the range is not something this version can be held against. */
function inRange(version: string, range: string, o: MatchOptions): Tri | null {
  let result: Tri = "yes";
  for (const part of range.split(",")) {
    const m = /^(>=|<=|>|<|=)\s*(.+)$/.exec(part.trim());
    if (!m) return null;
    const v = o.alt && style(version) !== style(m[2]) && style(o.alt) === style(m[2]) ? o.alt : version;
    if ((style(v) === "text") !== (style(m[2]) === "text")) return null;
    let r = holds(v, m[1], m[2]);
    if (r === "no" && o.lastOnly && m[1] === "=" && tokenize(v)[0]?.[1] === tokenize(m[2])[0]?.[1]
      && (tokenize(v)[0]?.[1] !== 1 || tokenize(v)[1]?.[1] === tokenize(m[2])[1]?.[1]) && compareVersions(v, m[2]) < 0) r = "maybe";
    if (r === "no") return "no";
    if (r === "maybe") result = "maybe";
  }
  return result;
}

export interface MatchOptions {
  /** The same version in the vendor's other notation: Exchange 15.2.1118.7 is 2019 cumulative update 12. */
  alt?: string | null;
  /** The vendor only names the last affected update (Oracle Java: "8u451" stands for everything before it too). */
  lastOnly?: boolean;
}

/** One product of a CVE: `r` affected ranges, `fix` fixed versions. */
export interface Affected {
  v: string;
  p: string;
  r: string[];
  fix?: string[];
  /** Package ecosystem, when the entry comes from a GitHub advisory. */
  eco?: string;
}

export interface Match {
  verdict: Verdict;
  /** The range that decided it, or the closest thing to show. */
  range: string | null;
  /** First fixed version on the matching branch. */
  fix: string | null;
}

const upperBound = (range: string) => /(?:^|,)<(?!=)\s*([^,]+)/.exec(range)?.[1] ?? null;

/** The fix for this version: the end of the matching range, else the next listed fix on the same branch. A fix on
 *  another branch is left out: "upgrade 7.2.3 to 7.4.11" would be wrong advice when 7.2.13 exists. */
function fixFor(version: string | null, range: string | null, fixes: string[] = []): string | null {
  const end = range && upperBound(range);
  if (end) return end;
  if (!version) return fixes.length === 1 ? fixes[0] : null;
  const v = tokenize(version);
  const branch = (f: string) => {
    const t = tokenize(f);
    return same(t[0], v[0]) && (v.length < 3 || t.length < 3 || same(t[1], v[1]));
  };
  return fixes.filter((f) => branch(f) && compareVersions(f, version) > 0).sort(compareVersions)[0] ?? null;
}

export function matchVersion(version: string | null, entry: Pick<Affected, "r" | "fix">, options: MatchOptions = {}): Match {
  const usable = entry.r.filter((r) => r !== "*" && !r.startsWith("~"));
  const text = entry.r.find((r) => r.startsWith("~") && r !== "~…");
  const undecided = (): Match => ({
    verdict: "unknown",
    range: usable[0] ?? text?.slice(1) ?? null,
    fix: fixFor(null, usable.length === 1 ? usable[0] : null, entry.fix),
  });
  if (!version || !usable.length) return undecided();
  let maybe: string | null = null;
  let compared = 0;
  for (const range of usable) {
    const r = inRange(version, range, options);
    if (r === "yes") return { verdict: "yes", range, fix: fixFor(version, range, entry.fix) };
    if (r === "maybe") maybe ??= range;
    if (r) compared++;
  }
  if (maybe) return { verdict: "maybe", range: maybe, fix: fixFor(version, maybe, entry.fix) };
  // Nothing matched, but part of the list was free text, cut off or in another notation: that is not a clean "no".
  if (text || !compared || entry.r.includes("~…")) return undecided();
  return { verdict: "no", range: null, fix: null };
}

/** ">=7.0.0,<7.0.6" -> "7.0.0 sampai sebelum 7.0.6", for the detail panel and the report. */
export function rangeLabel(range: string): string {
  if (range === "*") return "semua versi / versi tidak disebut";
  if (range === "~…") return "dan versi lain";
  if (range.startsWith("~")) return range.slice(1);
  const parts = range.split(",").map((p) => /^(>=|<=|>|<|=)(.+)$/.exec(p.trim()));
  const lo = parts.find((m) => m?.[1][0] === ">");
  const hi = parts.find((m) => m?.[1][0] === "<");
  const eq = parts.find((m) => m?.[1] === "=");
  if (eq) return eq[2];
  if (lo && hi) return `${lo[1] === ">" ? "setelah " : ""}${lo[2]} sampai ${hi[1] === "<" ? "sebelum " : ""}${hi[2]}`;
  if (hi) return hi[1] === "<" ? `sebelum ${hi[2]}` : `sampai ${hi[2]}`;
  if (lo) return lo[1] === ">" ? `setelah ${lo[2]}` : `mulai ${lo[2]}`;
  return range;
}

// --- Versions as people and scanners write them ----------------------------------------------------------------------
const DISTRO = /ubuntu|debian|\bdeb\d|\+deb|\.el\d|\.fc\d|\.amzn|\+dfsg|~bpo|\bmga\d|\.oe\d/i;

export interface CleanVersion {
  /** Comparable version, null when there is none in the text. */
  version: string | null;
  /** A distribution package: fixes are backported, so the upstream version alone does not prove anything. */
  distro: boolean;
}

/** "8.2p1 Ubuntu 4ubuntu0.5" -> 8.2p1 (distro), "7.0 U3c" -> "7.0 update 3c", "3.X - 4.X" -> none. */
export function cleanVersion(raw: string | null | undefined): CleanVersion {
  const text = (raw ?? "").trim();
  const distro = DISTRO.test(text);
  let v = text.replace(/^(?:version|versi|ver\.?|v)\s*(?=\d)/i, "").replace(/^\d+:(?=\d)/, ""); // Debian epoch
  const java = /^(?:1\.(\d)\.0_(\d+)|(\d)u(\d+))\b/i.exec(v); // 1.8.0_292, 8u292
  if (java) return { version: `1.${java[1] ?? java[3]}.0 update ${Number(java[2] ?? java[4])}`, distro };
  const m = /^\d[\w.]*(?:\(\d+\)\w*)?(?:[-_+~][\w.]+)*/.exec(v);
  // "3.X - 4.X" and "9.6.0 or later" are nmap's way of saying that it could not tell.
  if (!m || /^\d+\.x\b/i.test(m[0]) || /\bor (?:later|newer|above)\b/i.test(v)) return { version: null, distro };
  const update = /^\s*,?\s*(?:u|update|cu|cumulative update|sp|service pack|patch|p|build|hotfix)\s?(\d+[a-z]?)\b/i.exec(v.slice(m[0].length));
  v = m[0];
  // Package revisions: 7.4.3-4ubuntu2.18, 2.4.6-97.el7, 9.2p1-2+deb12u2, 1.18.0-r3, 5.7.33-0ubuntu0.16.04.1-log
  if (distro) v = v.replace(/[-+~].*$/, "");
  v = v.replace(/-r\d+$/, "").replace(/[-_+](?:mariadb|log|fips|community|enterprise|standard|ce|ee|fpm|slim|bookworm|bullseye|buster|jammy|focal|alpine|apache|cli|lts|release|final|ga|stable)\b.*$/i, "");
  v = v.replace(/[.\-_+~]+$/, "").replace(/\.x$/i, "").replace(/_/g, ".");
  if (update) {
    const kind = /cu|cumulative/i.test(update[0]) ? "cumulative update" : /sp|service/i.test(update[0]) ? "sp" : /patch|\bp/i.test(update[0]) ? "patch" : /build/i.test(update[0]) ? "build" : "update";
    v += ` ${kind} ${update[1].toLowerCase()}`;
  }
  return { version: v || null, distro };
}
