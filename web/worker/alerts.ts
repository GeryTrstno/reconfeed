// Telegram alerts between the daily digests: CVE escalations, new CVEs for a saved stack, new matches of a saved
// filter, changes at followed bug bounty programs. One message per run at most, and none when there is nothing.
import { eventLabel, type ItemEvent } from "../src/events";
import type { Finding } from "../src/stackCheck";
import { parseComponents, type EngagementRow } from "./engagements";
import type { Env } from "./env";
import { indexRecent, matchRecent, recentCves } from "./kb";
import { parseItem } from "./item";
import { buildArrivals } from "./query";
import { loadSettings, readState, writeState, type Settings } from "./state";
import { appLink, compose, esc, isNight, link, sendTelegram, telegramReady, type Section } from "./telegram";
import { notBefore, viewQuery, type ViewRow } from "./views";

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");
/** Rows carry the time their fetch started and become visible minutes later; looking back a little further than the
 *  last run and skipping what was already sent keeps them from slipping through. */
const OVERLAP = 30 * 60_000;
const FIRST_RUN = 2 * 3600_000;
const MAX_SENT = 800;
const VIEW_LIMIT = 60;

interface AlertItem {
  id: string;
  title: string;
  url: string | null;
  cvss: number | null;
  in_kev: boolean;
  has_exploit: boolean;
  tags: string[];
  events: ItemEvent[];
  extra: Record<string, any>;
}

export interface AlertData {
  escalations: AlertItem[];
  engagements: { id: number; name: string; findings: Finding[] }[];
  views: { id: number; name: string; items: AlertItem[] }[];
  programs: AlertItem[];
  /** What goes into this message, to be remembered once it has been sent. */
  keys: string[];
}

const ITEM = "id, title, url, cvss, in_kev, has_exploit, tags, events, extra, is_critical, is_followed, watch_hits";

export async function collectAlerts(db: D1Database, settings: Settings, since: string, now: Date, sent: ReadonlySet<string> = new Set()): Promise<AlertData> {
  const [stacks, saved] = await db.batch<Record<string, unknown>>([
    db.prepare("SELECT id, name, components, checked_at, alert_since FROM engagement WHERE alert = 1 LIMIT 30"),
    db.prepare("SELECT id, name, query, alert_since FROM saved_view WHERE alert = 1 LIMIT 15"),
  ]) as unknown as [D1Result<EngagementRow>, D1Result<ViewRow>];
  const later = (a: string, b: string) => (a > b ? a : b);
  const sentTo = (prefix: string) => [...sent].filter((k) => k.startsWith(prefix)).map((k) => k.slice(prefix.length));

  const arrivals = saved.results.map((v) =>
    buildArrivals(viewQuery(v.query), later(since, v.alert_since), VIEW_LIMIT, { columns: ITEM, exclude: sentTo(`v${v.id}:`) }));
  const [escalated, scope, ...found] = await db.batch<Record<string, unknown>>([
    db.prepare(
      `SELECT ${ITEM} FROM (SELECT item_id, max(kind = 'kev') AS kev FROM item_event WHERE at > ?1 GROUP BY item_id) e
       CROSS JOIN v_items ON id = e.item_id
       WHERE ${settings.escalation === "off" ? "0" : settings.escalation === "watch" ? "is_watched = 1" : "(e.kev = 1 OR is_watched = 1)"}
       ORDER BY priority DESC LIMIT 40`,
    ).bind(since),
    db.prepare(
      `SELECT ${ITEM} FROM (SELECT id AS new_id FROM items WHERE fetched_at > ?1 AND +category = 'bounty') n
       CROSS JOIN v_items ON id = n.new_id WHERE is_followed = 1 AND ?2 ORDER BY priority DESC LIMIT 20`,
    ).bind(since, settings.programs ? 1 : 0),
    ...arrivals.map(({ sql, params }) => db.prepare(sql).bind(...params)),
  ]);

  const keys: string[] = [];
  const fresh = <T>(rows: T[], key: (r: T) => string) =>
    rows.filter((r) => {
      if (sent.has(key(r))) return false;
      keys.push(key(r));
      return true;
    });
  const items = (r: D1Result<Record<string, unknown>>) => r.results.map((x) => parseItem(x) as unknown as AlertItem);

  const escalations = items(escalated)
    .map((i) => ({ ...i, events: fresh(i.events.filter((e) => e.at > since), (e) => `x:${i.id}:${e.kind}`) }))
    .filter((i) => i.events.length);
  const shown = new Set(escalations.map((i) => i.id));

  const recent = indexRecent(stacks.results.length
    ? await recentCves(db, stacks.results.reduce((min, r) => (later(since, r.alert_since) < min ? later(since, r.alert_since) : min), iso(now.getTime())))
    : []);
  const engagements = stacks.results.map((r) => ({
    id: r.id, name: r.name,
    findings: fresh(matchRecent(parseComponents(r.components), recent, later(since, r.alert_since)), (f) => `e${r.id}:${f.cve.cve}`),
  })).filter((e) => e.findings.length);

  const views = saved.results
    .map((v, i) => ({ id: v.id, name: v.name, items: fresh(items(found[i]).filter((x) => !shown.has(x.id)), (x) => `v${v.id}:${x.id}`) }))
    .filter((v) => v.items.length);

  return { escalations, engagements, views, programs: fresh(items(scope), (i) => `p:${i.id}`), keys };
}

const badges = (i: AlertItem) => [i.cvss ? `CVSS ${i.cvss}` : "", i.in_kev ? "KEV" : "", i.tags.includes("metasploit") ? "Metasploit" : i.has_exploit ? "exploit" : ""].filter(Boolean).join(" · ");
const line = (title: string, url: string | null, note: string) => `• ${link(title, url, 110)}${note ? ` <i>${esc(note)}</i>` : ""}`;

function findingLine(f: Finding): string {
  const [hit] = f.hits;
  const where = `${hit.component.name}${hit.component.version ? ` ${hit.component.version}` : ""}`;
  const note = [f.cve.kev ? "KEV" : "", f.cve.msf.length ? "Metasploit" : "", f.cve.nuclei ? "nuclei" : "", f.cve.edb.length ? "exploit" : "",
    f.cve.cvss ? `CVSS ${f.cve.cvss}` : "", hit.fix ? `perbaikan ${hit.fix}` : ""].filter(Boolean).join(" · ");
  return line(`${f.cve.cve} ${where}: ${f.cve.name ?? f.cve.title}`, `https://nvd.nist.gov/vuln/detail/${f.cve.cve}`, note);
}

/** The message, or null when there is nothing to tell. */
export function formatAlert(d: AlertData, env: Pick<Env, "APP_URL">): string | null {
  const PER_SECTION = 8;
  const sections: Section[] = [
    {
      title: "🔺 CVE naik level",
      lines: d.escalations.slice(0, PER_SECTION + 4).map((i) =>
        line(i.title, i.url, [i.events.map((e) => eventLabel(e.kind)).join(" + "), i.cvss ? `CVSS ${i.cvss}` : ""].filter(Boolean).join(" · "))),
      more: Math.max(d.escalations.length - PER_SECTION - 4, 0),
    },
    ...d.engagements.map((e) => ({
      title: `🎯 ${esc(e.name)}: ${e.findings.length} CVE baru untuk stack ini`,
      lines: e.findings.slice(0, PER_SECTION).map(findingLine),
      more: Math.max(e.findings.length - PER_SECTION, 0),
    })),
    ...d.views.map((v) => ({
      title: `🔎 ${esc(v.name)}: ${v.items.length}${v.items.length >= VIEW_LIMIT ? "+" : ""} item baru`,
      lines: v.items.slice(0, PER_SECTION).map((i) => line(i.title, i.url, badges(i))),
      more: Math.max(v.items.length - PER_SECTION, 0),
    })),
    { title: "🐞 Program yang kamu ikuti", lines: d.programs.slice(0, PER_SECTION).map((i) => line(i.title, i.url, "")), more: Math.max(d.programs.length - PER_SECTION, 0) },
  ];
  if (!sections.some((s) => s.lines.length)) return null;
  return compose("<b>ReconFeed · Alert</b>", sections, appLink(env));
}

interface AlertState {
  since: string;
  sent: string[];
}

const parseState = (value: string | null): AlertState | null => {
  try {
    const s = JSON.parse(value ?? "null");
    return s && typeof s.since === "string" && Array.isArray(s.sent) ? s : null;
  } catch {
    return null;
  }
};

/** Cron job: everything new since the last message. The position only moves on once Telegram has accepted it. */
export async function runAlerts(env: Env, now = new Date()): Promise<{ sent: boolean; reason?: string }> {
  if (!telegramReady(env)) return { sent: false, reason: "telegram not configured" };
  const db = env.DB;
  const state = parseState(await readState(db, "alerts"));
  const start = state ? iso(Date.parse(state.since) - OVERLAP) : iso(now.getTime() - FIRST_RUN);
  const data = await collectAlerts(db, await loadSettings(db), notBefore(start, now, 1), now, new Set(state?.sent));
  const text = formatAlert(data, env);
  if (text) {
    const r = await sendTelegram(env, text, { silent: isNight(now) });
    if (!r.sent) return r;
  }
  const next: AlertState = { since: iso(now.getTime()), sent: [...data.keys, ...(state?.sent ?? [])].slice(0, MAX_SENT) };
  await writeState(db, "alerts", JSON.stringify(next)).run();
  return text ? { sent: true } : { sent: false, reason: "nothing new" };
}

/** "Kirim contoh": the last 24 hours in the same format, without touching the position. */
export async function sendSampleAlert(env: Env, now = new Date()): Promise<{ sent: boolean; reason?: string }> {
  if (!telegramReady(env)) return { sent: false, reason: "telegram not configured" };
  const data = await collectAlerts(env.DB, await loadSettings(env.DB), iso(now.getTime() - 86400_000), now);
  const text = formatAlert(data, env);
  return text ? sendTelegram(env, text) : { sent: false, reason: "tidak ada yang cocok dalam 24 jam terakhir" };
}
