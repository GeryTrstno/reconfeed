// Small values kept in alert_state: written by the fetcher (trends, product list) and by the Worker (settings).
import { ISO_NOW } from "./query";

export const readState = async (db: D1Database, key: string): Promise<string | null> =>
  (await db.prepare("SELECT value FROM alert_state WHERE key = ?").bind(key).first<{ value: string }>())?.value ?? null;

export const writeState = (db: D1Database, key: string, value: string) =>
  db.prepare(`INSERT INTO alert_state (key, value, updated_at) VALUES (?, ?, ${ISO_NOW})
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`).bind(key, value);

/** kev: every CVE that enters CISA KEV, plus any escalation on the watchlist. watch: the watchlist only. */
export type EscalationAlert = "kev" | "watch" | "off";
export interface Settings {
  escalation: EscalationAlert;
  /** Scope changes and new targets of followed bug bounty programs. */
  programs: boolean;
}
export const DEFAULT_SETTINGS: Settings = { escalation: "kev", programs: true };

export function parseSettings(value: unknown): Settings {
  const v = (value && typeof value === "object" ? value : {}) as Partial<Settings>;
  return {
    escalation: ["kev", "watch", "off"].includes(v.escalation as string) ? v.escalation! : DEFAULT_SETTINGS.escalation,
    programs: typeof v.programs === "boolean" ? v.programs : DEFAULT_SETTINGS.programs,
  };
}

export async function loadSettings(db: D1Database): Promise<Settings> {
  try {
    return parseSettings(JSON.parse((await readState(db, "settings")) ?? "{}"));
  } catch {
    return DEFAULT_SETTINGS;
  }
}
