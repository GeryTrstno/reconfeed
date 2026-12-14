import type { Env } from "./env";
import { ISO_NOW } from "./query";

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
}

const esc = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

/** Only http(s) URLs are allowed in an href (Telegram HTML), mirroring the web UI. */
const safeUrl = (url: string | null | undefined): string | null => {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
};

const link = (r: Row) => {
  const label = esc(r.title.slice(0, 140));
  const url = safeUrl(r.url);
  return url ? `<a href="${esc(url)}">${label}</a>` : label;
};

export function formatDigest(crit: Row[], watch: Row[], news: Row[], events: Row[], appUrl?: string): string {
  const date = new Intl.DateTimeFormat("id-ID", { dateStyle: "full", timeZone: "Asia/Jakarta" }).format(new Date());
  const parts = [`<b>ReconFeed · Digest harian</b>\n${esc(date)}`];
  const section = (title: string, rows: Row[], fmt: (r: Row) => string) => {
    if (rows.length) parts.push(`\n<b>${title}</b>\n` + rows.map((r) => `• ${fmt(r)}`).join("\n"));
  };
  section("🔴 CVE kritis (24 jam)", crit, (r) => {
    const badges = [r.cvss ? `CVSS ${r.cvss}` : "", r.in_kev ? "KEV" : "", r.has_exploit ? "exploit" : ""].filter(Boolean);
    return `${link(r)} <i>${badges.join(" · ")}</i>`;
  });
  section("👀 Watchlist", watch, (r) => `${link(r)} <i>[${esc(JSON.parse(r.watch_hits).join(", "))}]</i>`);
  section("📰 Berita teratas", news, link);
  section("🏁 CTF 7 hari ke depan", events, (r) => {
    const d = r.event_start
      ? new Intl.DateTimeFormat("id-ID", { dateStyle: "medium", timeStyle: "short", timeZone: "Asia/Jakarta" }).format(new Date(r.event_start))
      : "";
    return `${link(r)} <i>${esc(d)} WIB</i>`;
  });
  if (parts.length === 1) parts.push("\nTidak ada item baru yang menonjol hari ini.");
  const appHref = safeUrl(appUrl);
  if (appHref) parts.push(`\n<a href="${esc(appHref)}">Buka dashboard</a>`);
  return parts.join("\n").slice(0, 4000); // Telegram limit is 4096 chars
}

export async function sendDigest(env: Env): Promise<{ sent: boolean; reason?: string; counts?: number[] }> {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return { sent: false, reason: "telegram not configured" };
  const db = env.DB;
  const base = "SELECT id, category, title, url, cvss, in_kev, has_exploit, watch_hits, event_start, priority FROM v_items";
  const since = "coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 days')";
  const [crit, watch, news, events] = await db.batch<Row>([
    db.prepare(`${base} WHERE category = 'cve' AND is_critical = 1 AND ${since} ORDER BY priority DESC LIMIT 8`),
    db.prepare(`${base} WHERE watch_hits <> '[]' AND is_critical = 0 AND ${since} ORDER BY priority DESC LIMIT 6`),
    db.prepare(`${base} WHERE category = 'news' AND ${since} ORDER BY priority DESC LIMIT 6`),
    db.prepare(`${base} WHERE category = 'event' AND event_start BETWEEN ${ISO_NOW}
       AND strftime('%Y-%m-%dT%H:%M:%SZ','now','+7 days') ORDER BY event_start LIMIT 6`),
  ]);
  const text = formatDigest(crit.results, watch.results, news.results, events.results, env.APP_URL);
  const sent = await sendTelegram(env, text);
  if (!sent.sent) return sent;
  return { sent: true, counts: [crit.results.length, watch.results.length, news.results.length, events.results.length] };
}

/** Send one HTML message to the owner's Telegram chat. No-op until the bot secrets are configured. */
export async function sendTelegram(env: Env, text: string): Promise<{ sent: boolean; reason?: string }> {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return { sent: false, reason: "telegram not configured" };
  const resp = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text, parse_mode: "HTML", link_preview_options: { is_disabled: true } }),
  });
  return resp.ok ? { sent: true } : { sent: false, reason: `telegram ${resp.status}` };
}
