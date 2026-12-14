import { sendTelegram } from "./digest";
import type { Env } from "./env";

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

export interface Health {
  /** No source has run for `hours`: the fetch workflow itself is not running. */
  stalled: boolean;
  /** Sources that still run (within 7 days) but have not succeeded for `hours`. */
  failing: { source: string; last_success: string | null; status: string }[];
}

const ms = (iso: string | null) => (iso ? Date.parse(iso) : NaN);

export function assessHealth(rows: SourceRow[], now: number, hours: number): Health {
  const cutoff = now - hours * 3600_000;
  const active = now - 7 * 86400_000;
  const lastRun = Math.max(...rows.map((r) => ms(r.last_run)).filter(Number.isFinite), -Infinity);
  const failing = rows
    .filter((r) => ms(r.last_run) >= active && !(ms(r.last_success) >= cutoff))
    .map((r) => ({ source: r.source, last_success: r.last_success, status: (r.last_status ?? "").slice(0, 120) }))
    .sort((a, b) => a.source.localeCompare(b.source));
  return { stalled: rows.length > 0 && lastRun < cutoff, failing };
}

/** Stable key of the current problem set, so the same alert is not repeated every 2 hours. */
export const healthKey = (h: Health) => (h.stalled ? "stalled;" : "") + h.failing.map((f) => f.source).join(",");

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function formatHealthAlert(h: Health, hours: number): string {
  if (!h.stalled && !h.failing.length) return "✅ <b>ReconFeed</b>: semua sumber kembali normal.";
  const lines = ["⚠️ <b>ReconFeed: masalah fetch</b>"];
  if (h.stalled) lines.push(`Tidak ada fetch yang berjalan dalam ${hours} jam terakhir. Cek workflow <i>fetch</i> di GitHub Actions.`);
  if (h.failing.length) {
    lines.push(`Sumber yang gagal ≥ ${hours} jam:`);
    for (const f of h.failing) lines.push(`• <b>${esc(f.source)}</b>: ${esc(f.status || "belum pernah sukses")}`);
  }
  return lines.join("\n");
}

export async function checkSources(env: Env): Promise<{ key: string; alerted: boolean; reason?: string }> {
  const hours = Math.min(Math.max(Number(env.STALE_HOURS) || 6, 2), 72);
  const db = env.DB;
  const { results } = await db.prepare("SELECT source, last_run, last_success, last_status FROM fetch_state").all<SourceRow>();
  const health = assessHealth(results, Date.now(), hours);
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
