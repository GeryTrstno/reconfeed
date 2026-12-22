// Telegram messages (HTML mode): escaping, links, length limit, and the send itself.
import type { Env } from "./env";

export const esc = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

/** Only http(s) URLs are allowed in an href (Telegram HTML), mirroring the web UI. */
export const safeUrl = (url: string | null | undefined): string | null => {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
};

export const link = (title: string, url: string | null | undefined, max = 140): string => {
  const label = esc(title.length > max ? `${title.slice(0, max - 1)}…` : title);
  const href = safeUrl(url);
  return href ? `<a href="${esc(href)}">${label}</a>` : label;
};

export interface Section {
  title: string;
  lines: string[];
  /** Matches that are not in `lines`. */
  more?: number;
}

/** Telegram allows 4096 characters after parsing; counting the markup as well keeps a margin. */
const LIMIT = 4000;

/** Header, sections, footer. Whole lines are dropped when it gets too long: a message cut in the middle of a tag is
 *  rejected by Telegram, and nothing would arrive at all. */
export function compose(header: string, sections: Section[], footer = ""): string {
  let left = LIMIT - header.length - footer.length - 2;
  const parts = [header];
  for (const s of sections.filter((x) => x.lines.length)) {
    const title = `\n<b>${s.title}</b>`;
    const kept: string[] = [];
    let room = left - title.length - 40; // the "+N lagi" line
    for (const line of s.lines) {
      if (line.length + 1 > room) break;
      kept.push(line);
      room -= line.length + 1;
    }
    if (!kept.length) continue;
    const more = s.lines.length - kept.length + (s.more ?? 0);
    const block = [title, ...kept, ...(more > 0 ? [`<i>+${more} lagi</i>`] : [])].join("\n");
    parts.push(block);
    left -= block.length + 1;
  }
  if (footer) parts.push(`\n${footer}`);
  return parts.join("\n");
}

export const appLink = (env: Pick<Env, "APP_URL">, hash = "", label = "Buka dashboard"): string => {
  const base = safeUrl(env.APP_URL);
  return base ? `<a href="${esc(base.replace(/\/$/, "") + (hash ? `/#${hash}` : ""))}">${esc(label)}</a>` : "";
};

export const telegramReady = (env: Env) => !!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID);

/** Night in Jakarta (22:00-06:00): the message still arrives, without a sound. */
export const isNight = (now: Date) => {
  const hour = (now.getUTCHours() + 7) % 24;
  return hour >= 22 || hour < 6;
};

/** Send one HTML message to the owner's Telegram chat. No-op until the bot secrets are configured. Never throws: the
 *  callers keep what was not sent for their next run. */
export async function sendTelegram(env: Env, text: string, opts: { silent?: boolean } = {}): Promise<{ sent: boolean; reason?: string }> {
  if (!telegramReady(env)) return { sent: false, reason: "telegram not configured" };
  const resp = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chat_id: env.TELEGRAM_CHAT_ID, text, parse_mode: "HTML", link_preview_options: { is_disabled: true },
      ...(opts.silent ? { disable_notification: true } : {}),
    }),
    signal: AbortSignal.timeout(10_000),
  }).catch(() => null);
  if (!resp) return { sent: false, reason: "Telegram tidak bisa dihubungi" };
  return resp.ok ? { sent: true } : { sent: false, reason: `telegram ${resp.status}` };
}
