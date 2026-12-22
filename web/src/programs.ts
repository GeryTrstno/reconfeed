// Filtering and sorting of the bug bounty catalogue. Pure functions.
import { bountyLabel } from "./format";
import type { Program } from "./types";

export interface ProgramFilters {
  q: string;
  platforms: string[];
  paid: boolean;
  wildcard: boolean;
  mobile: boolean;
  followed: boolean;
  sort: "changed" | "reward" | "targets" | "name";
}
export const DEFAULT_PROGRAM_FILTERS: ProgramFilters = { q: "", platforms: [], paid: false, wildcard: false, mobile: false, followed: false, sort: "changed" };

/** Rough exchange rates, only to put programs that pay in different currencies in one order. */
const TO_USD: Record<string, number> = { USD: 1, EUR: 1.1, GBP: 1.3, CHF: 1.1, INR: 0.012 };
const usd = (p: Program) => (p.max ?? 0) * (TO_USD[p.currency ?? "USD"] ?? 1);

export function filterPrograms(programs: readonly Program[], f: ProgramFilters, followed: ReadonlySet<string>): Program[] {
  const words = f.q.toLowerCase().split(/\s+/).filter(Boolean);
  const by: Record<ProgramFilters["sort"], (a: Program, b: Program) => number> = {
    changed: (a, b) => (b.changed_at ?? "").localeCompare(a.changed_at ?? ""),
    reward: (a, b) => usd(b) - usd(a),
    targets: (a, b) => b.targets - a.targets,
    name: () => 0,
  };
  return programs
    .filter((p) => {
      const text = `${p.name} ${p.id}`.toLowerCase();
      return words.every((w) => text.includes(w)) && (!f.platforms.length || f.platforms.includes(p.platform)) && (!f.paid || p.bounty > 0)
        && (!f.wildcard || p.wildcards > 0) && (!f.mobile || p.assets.includes("mobile")) && (!f.followed || followed.has(p.id));
    })
    .sort((a, b) => by[f.sort](a, b) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
}

export const reward = (p: Program): string => bountyLabel({ max_bounty: p.max, currency: p.currency, bounty: p.bounty > 0 });

type Target = readonly [target: string, asset: string | null];

/** Same rule as is_wildcard() in fetcher/reconfeed/sources/bounty.py. */
export const isWildcard = ([target]: Target): boolean => target.startsWith("*.") || target.includes("://*.");

/** "https://*.example.com/*" -> "example.com", to hand to a subdomain finder. */
export const rootDomains = (wildcards: readonly Target[]): string[] =>
  [...new Set(wildcards.map(([t]) => t.replace(/^\w+:\/\//, "").replace(/^\*\.\s*/, "").replace(/[/:].*$/, "").toLowerCase()))]
    .filter((d) => /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(d));

export const isMobileTarget = ([, asset]: Target): boolean => asset === "mobile";
