import type { Env } from "./env";
import { sendTelegram } from "./telegram";

// Operational jobs run from the Worker's Cron Trigger:
//  1. dispatchFetch: GitHub's `schedule` trigger is best effort and drops many runs under load, so the
//     Worker (whose cron is reliable) starts the fetch workflow through the API every 2 hours.
//  2. checkSources: alert on Telegram when a source keeps failing or the whole pipeline stops.

export const FETCH_WORKFLOW = "fetch.yml";
const REPO_RE = /^[\w.-]+\/[\w.-]+$/;

export async function dispatchFetch(env: Env, fetchFn: typeof fetch = fetch): Promise<{ dispatched: boolean; reason?: string }> {
  const repo = env.GH_REPO ?? "";
  if (!env.GH_DISPATCH_TOKEN || !REPO_RE.test(repo)) return { dispatched: false, reason: "github dispatch not configured" };
  const resp = await fetchFn(`https://api.github.com/repos/${repo}/actions/workflows/${FETCH_WORKFLOW}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GH_DISPATCH_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "reconfeed-worker",
      "content-type": "application/json",
    },
    body: JSON.stringify({ ref: env.GH_REF || "main" }),
  });
  return resp.status === 204 ? { dispatched: true } : { dispatched: false, reason: `github ${resp.status}` };
}

export interface SourceRow {
  source: string;
  last_run: string | null;
  last_success: string | null;
  last_status: string | null;
}

export interface FeedRow {
  source: string;
  feed: string;
  category: string | null;
  checked_at: string;
  entries: number | null;
  newest_at: string | null;
  last_new_at: string | null;
  last_count: number;
  stale_days: number;
  error: string | null;
}

/**
 * ok: the newest entry is within `stale_days`. stale: the feed answers but its newest entry is older (it
 * stopped publishing, or a mirror froze). empty: it answers with no usable entries. error: the last fetch
 * failed. unknown: never fetched successfully yet (e.g. only transient failures so far).
 */
export type FeedStatus = "ok" | "stale" | "empty" | "error" | "unknown";
export interface FeedHealth extends FeedRow {
  status: FeedStatus;
}

export interface Health {
  /** No source has run for `hours`: the fetch workflow itself is not running. */
  stalled: boolean;
  /** Sources that still run (within 7 days) but have not succeeded for `hours`. */
  failing: { source: string; last_success: string | null; status: string }[];
  /** Feeds (RSS, job APIs) that are not "ok"; only feeds still configured (checked within 7 days). */
  feeds: { feed: string; status: FeedStatus; newest_at: string | null; error: string | null }[];
}

const ms = (iso: string | null) => (iso ? Date.parse(iso) : NaN);

export function feedStatus(r: FeedRow, now: number): FeedStatus {
  if (r.error) return "error";
  if (r.entries == null) return "unknown";
  if (r.entries === 0) return "empty";
  // Undated feeds (no pubDate anywhere) cannot be judged by age; fall back to "did anything new arrive".
  const newest = Number.isFinite(ms(r.newest_at)) ? ms(r.newest_at) : ms(r.last_new_at);
  if (!Number.isFinite(newest)) return "stale";
  return now - newest > Math.max(1, r.stale_days) * 86400_000 ? "stale" : "ok";
}

const STATUS_ORDER: Record<FeedStatus, number> = { error: 0, empty: 1, stale: 2, unknown: 3, ok: 4 };

/** Feeds still in the config (checked within 7 days), worst first. */
export function assessFeeds(rows: FeedRow[], now: number): FeedHealth[] {
  const active = now - 7 * 86400_000;
  return rows
    .filter((r) => ms(r.checked_at) >= active)
    .map((r) => ({ ...r, status: feedStatus(r, now) }))
    .sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || a.feed.localeCompare(b.feed));
}

export function assessHealth(rows: SourceRow[], now: number, hours: number, feedRows: FeedRow[] = []): Health {
  const cutoff = now - hours * 3600_000;
  const active = now - 7 * 86400_000;
  const lastRun = Math.max(...rows.map((r) => ms(r.last_run)).filter(Number.isFinite), -Infinity);
  const failing = rows
    .filter((r) => ms(r.last_run) >= active && !(ms(r.last_success) >= cutoff))
    .map((r) => ({ source: r.source, last_success: r.last_success, status: (r.last_status ?? "").slice(0, 120) }))
    .sort((a, b) => a.source.localeCompare(b.source));
  const feeds = assessFeeds(feedRows, now)
    .filter((f) => f.status !== "ok" && f.status !== "unknown")
    .map((f) => ({ feed: f.feed, status: f.status, newest_at: f.newest_at, error: f.error }));
  return { stalled: rows.length > 0 && lastRun < cutoff, failing, feeds };
}

/** Stable key of the current problem set, so the same alert is not repeated every 2 hours. */
export const healthKey = (h: Health) =>
  (h.stalled ? "stalled;" : "") +
  h.failing.map((f) => f.source).join(",") +
  (h.feeds.length ? ";feeds:" + h.feeds.map((f) => `${f.feed}=${f.status}`).join(",") : "");

const FEED_LABEL: Record<FeedStatus, string> = {
  error: "gagal",
  empty: "kosong",
  stale: "basi",
  unknown: "belum ada data",
  ok: "normal",
};
export const feedStatusLabel = (s: FeedStatus) => FEED_LABEL[s];

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function formatHealthAlert(h: Health, hours: number): string {
  if (!h.stalled && !h.failing.length && !h.feeds.length) return "✅ <b>ReconFeed</b>: semua sumber kembali normal.";
  const lines = ["⚠️ <b>ReconFeed: masalah fetch</b>"];
  if (h.stalled) lines.push(`Tidak ada fetch yang berjalan dalam ${hours} jam terakhir. Cek workflow <i>fetch</i> di GitHub Actions.`);
  if (h.failing.length) {
    lines.push(`Sumber yang gagal ≥ ${hours} jam:`);
    for (const f of h.failing) lines.push(`• <b>${esc(f.source)}</b>: ${esc(f.status || "belum pernah sukses")}`);
  }
  if (h.feeds.length) {
    lines.push("Feed bermasalah:");
    for (const f of h.feeds) {
      const detail = f.status === "error" ? f.error ?? "" : f.status === "stale" && f.newest_at ? `entri terbaru ${f.newest_at.slice(0, 10)}` : "";
      lines.push(`• <b>${esc(f.feed)}</b>: ${FEED_LABEL[f.status]}${detail ? ` (${esc(detail.slice(0, 120))})` : ""}`);
    }
  }
  return lines.join("\n");
}

/** Everything the Settings > Kesehatan sumber panel shows. Missing feed_health table (schema not applied
 * yet) degrades to sources only. */
export async function loadHealth(db: D1Database, now = Date.now()) {
  const [src, feeds] = await Promise.all([
    db.prepare("SELECT source, last_run, last_success, last_status, last_count FROM fetch_state ORDER BY source").all<SourceRow & { last_count: number | null }>(),
    db.prepare("SELECT * FROM feed_health").all<FeedRow>().catch(() => ({ results: [] as FeedRow[] })),
  ]);
  return { sources: src.results, feeds: feeds.results, assessedFeeds: assessFeeds(feeds.results, now) };
}

export async function checkSources(env: Env): Promise<{ key: string; alerted: boolean; reason?: string }> {
  const hours = Math.min(Math.max(Number(env.STALE_HOURS) || 6, 2), 72);
  const db = env.DB;
  const { sources, feeds } = await loadHealth(db);
  const health = assessHealth(sources, Date.now(), hours, feeds);
  const key = healthKey(health);
  const prev = await db.prepare("SELECT value FROM alert_state WHERE key = 'sources'").first<{ value: string }>();
  if ((prev?.value ?? "") === key) return { key, alerted: false, reason: "unchanged" };
  const sent = await sendTelegram(env, formatHealthAlert(health, hours));
  // Remember the state only once the owner has actually been told (so alerts start working as soon as
  // Telegram is configured).
  if (sent.sent) {
    await db
      .prepare(
        `INSERT INTO alert_state (key, value, updated_at) VALUES ('sources', ?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      )
      .bind(key)
      .run();
  }
  return { key, alerted: sent.sent, reason: sent.reason };
}
