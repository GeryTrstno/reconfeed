import { eventLabel, headlineEvent, type ItemEvent } from "../src/events";
import type { Env } from "./env";
import { buildItemsQuery, ISO_NOW } from "./query";
import { appLink, compose, esc, link as anchor, sendTelegram } from "./telegram";

interface Row {
  id: string;
  category: string;
  title: string;
  url: string | null;
  cvss: number | null;
  in_kev: number;
  has_exploit: number;
  watch_hits: string;
  event_start: string | null;
  priority: number;
  /** JSON list of escalations; absent in tests that do not care. */
  events?: string;
}

const link = (r: Row) => anchor(r.title, r.url);

/** "Masuk CISA KEV" when that is why an older CVE is in today's digest. */
function escalation(r: Row): string {
  const day = new Date(Date.now() - 86400_000).toISOString();
  const recent = (JSON.parse(r.events ?? "[]") as ItemEvent[]).filter((e) => e.at >= day);
  const top = headlineEvent(recent);
  return top ? eventLabel(top.kind) : "";
}

export function formatDigest(crit: Row[], watch: Row[], news: Row[], events: Row[], appUrl?: string): string {
  const date = new Intl.DateTimeFormat("id-ID", { dateStyle: "full", timeZone: "Asia/Jakarta" }).format(new Date());
  const header = `<b>ReconFeed · Digest harian</b>\n${esc(date)}`;
  const section = (title: string, rows: Row[], fmt: (r: Row) => string) => ({ title, lines: rows.map((r) => `• ${fmt(r)}`) });
  const sections = [
    section("🔴 CVE kritis (24 jam)", crit, (r) => {
      const badges = [escalation(r), r.cvss ? `CVSS ${r.cvss}` : "", r.in_kev ? "KEV" : "", r.has_exploit ? "exploit" : ""].filter(Boolean);
      return `${link(r)} <i>${badges.join(" · ")}</i>`;
    }),
    section("👀 Watchlist", watch, (r) => `${link(r)} <i>[${esc(JSON.parse(r.watch_hits).join(", "))}]</i>`),
    section("📰 Berita teratas", news, link),
    section("🏁 CTF 7 hari ke depan", events, (r) => {
      const d = r.event_start
        ? new Intl.DateTimeFormat("id-ID", { dateStyle: "medium", timeStyle: "short", timeZone: "Asia/Jakarta" }).format(new Date(r.event_start))
        : "";
      return `${link(r)} <i>${esc(d)} WIB</i>`;
    }),
  ];
  const quiet = !sections.some((s) => s.lines.length);
  return compose(quiet ? `${header}\n\nTidak ada item baru yang menonjol hari ini.` : header, sections, appLink({ APP_URL: appUrl }));
}

export async function sendDigest(env: Env): Promise<{ sent: boolean; reason?: string; counts?: number[] }> {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return { sent: false, reason: "telegram not configured" };
  const db = env.DB;
  const today = { days: 1, sort: "priority" } as const;
  const [crit, watched, news, events] = await db.batch<Row & { is_critical: number }>([
    ...[
      buildItemsQuery({ ...today, category: "cve", critical: true, limit: 8 }),
      buildItemsQuery({ ...today, anyCategory: true, watch: true, limit: 14 }),
      buildItemsQuery({ ...today, category: "news", limit: 6 }),
    ].map(({ sql, params }) => db.prepare(sql).bind(...params)),
    db.prepare(`SELECT id, category, title, url, cvss, in_kev, has_exploit, watch_hits, event_start, priority FROM v_items
       WHERE category = 'event' AND event_start BETWEEN ${ISO_NOW}
       AND strftime('%Y-%m-%dT%H:%M:%SZ','now','+7 days') ORDER BY event_start LIMIT 6`),
  ]);
  // The queries return one row more than asked for (the next page).
  crit.results.length = Math.min(crit.results.length, 8);
  news.results.length = Math.min(news.results.length, 6);
  const watch = { results: watched.results.filter((r) => !r.is_critical).slice(0, 6) };
  const text = formatDigest(crit.results, watch.results, news.results, events.results, env.APP_URL);
  const sent = await sendTelegram(env, text);
  if (!sent.sent) return sent;
  return { sent: true, counts: [crit.results.length, watch.results.length, news.results.length, events.results.length] };
}
