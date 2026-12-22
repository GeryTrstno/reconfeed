const rtf = new Intl.RelativeTimeFormat("id", { numeric: "auto" });
const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60],
];

export function relTime(iso: string | null): string {
  if (!iso) return "";
  const diff = (new Date(iso).getTime() - Date.now()) / 1000;
  for (const [unit, sec] of STEPS) {
    if (Math.abs(diff) >= sec) return rtf.format(Math.round(diff / sec), unit);
  }
  return "baru saja";
}

export function wib(iso: string | null, withTime = true): string {
  if (!iso) return "";
  return new Intl.DateTimeFormat("id-ID", {
    dateStyle: "medium",
    ...(withTime ? { timeStyle: "short" } : {}),
    timeZone: "Asia/Jakarta",
  }).format(new Date(iso));
}

export function cvssClass(score: number | null): string {
  if (score == null) return "bg-slate-700/60 text-slate-300";
  if (score >= 9) return "bg-red-500/20 text-red-300 ring-1 ring-red-500/40";
  if (score >= 7) return "bg-orange-500/20 text-orange-300 ring-1 ring-orange-500/30";
  if (score >= 4) return "bg-yellow-500/15 text-yellow-300";
  return "bg-emerald-500/15 text-emerald-300";
}

export const SOURCE_LABEL: Record<string, string> = {
  nvd: "NVD", "cisa-kev": "CISA KEV", ghsa: "GitHub Advisory", "exploit-db": "Exploit-DB", ctftime: "CTFtime",
  bleepingcomputer: "BleepingComputer", thehackernews: "The Hacker News", krebsonsecurity: "Krebs on Security",
  securityweek: "SecurityWeek", darkreading: "Dark Reading", "portswigger-research": "PortSwigger Research",
  "project-zero": "Project Zero", detikinet: "detikInet", "kompas-tekno": "Kompas Tekno",
  "fortinet-psirt": "Fortinet PSIRT", msrc: "Microsoft MSRC", "cisco-psirt": "Cisco PSIRT",
  signals: "Metasploit & nuclei", "epss-refresh": "EPSS (refresh harian)", kb: "Basis data exploit",
  // phase 2: bug bounty, jobs, business
  hackerone: "HackerOne", bugcrowd: "Bugcrowd", intigriti: "Intigriti", yeswehack: "YesWeHack",
  infosecwriteups: "InfoSec Write-ups", "medium-bugbounty": "Medium #bug-bounty", remoteok: "Remote OK", remotive: "Remotive",
  himalayas: "Himalayas", hn: "HN Who's Hiring", "hn-hiring": "HN Who's Hiring",
  "cnbcindonesia-market": "CNBC Indonesia Market", "cnbcindonesia-news": "CNBC Indonesia", "cnbcindonesia-tech": "CNBC Indonesia Tech",
  katadata: "Katadata", detikfinance: "detikFinance", techinasia: "Tech in Asia", e27: "e27", kontan: "Kontan", bisnis: "Bisnis.com",
};

/** "Hingga $7,500" / "VDP" for a bug bounty program item. */
export function bountyLabel(extra: Record<string, any>): string {
  if (extra.max_bounty) {
    const sym = extra.currency === "EUR" ? "€" : extra.currency && extra.currency !== "USD" ? `${extra.currency} ` : "$";
    return `Hingga ${sym}${Number(extra.max_bounty).toLocaleString("en-US")}`;
  }
  return extra.bounty ? "Bounty" : "VDP";
}
export const sourceLabel = (s: string) => SOURCE_LABEL[s] ?? s;

/** Only return http(s) URLs for use in an href. A feed-supplied `javascript:`/`data:` URL
 * would otherwise execute on click (React does not sanitize hrefs). Returns undefined for
 * anything else, so the anchor renders without navigating. */
export function safeHref(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? url : undefined;
  } catch {
    return undefined;
  }
}
