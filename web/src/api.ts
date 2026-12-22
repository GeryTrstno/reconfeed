import { demoApi, IS_DEMO } from "./demo";
import { itemsParams, statsParams, type TimeWindow } from "./filters";
import type { ProductKey, ProductRow } from "./products";
import type { Component, KbResult } from "./stackCheck";
import type {
  AlertSettings, Engagement, EngagementSummary, Facets, Filters, HealthReport, Highlights, Item, Program, ProgramDetail, SavedView, Stats, Trends, WatchTerm,
} from "./types";

export interface SetupInfo {
  detected: { team_domain?: string; aud?: string };
  verified: boolean;
}

export class SetupRequired extends Error {
  constructor(public info: SetupInfo) {
    super("setup_required");
  }
}

// Cloudflare Access session expired: reload so the page navigation goes through the login flow
// again. At most once a minute, so a login that does not fix it cannot turn into a reload loop.
function reauth(): never {
  const KEY = "reconfeed:reauth";
  const last = Number(sessionStorage.getItem(KEY) ?? 0);
  if (Date.now() - last > 60_000) {
    sessionStorage.setItem(KEY, String(Date.now()));
    window.location.reload();
  }
  throw new Error("unauthorized");
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  let resp: Response;
  try {
    resp = await fetch(`/api${path}`, {
      ...init,
      credentials: "same-origin",
      headers: { "content-type": "application/json", "X-ReconFeed": "1", ...(init?.headers ?? {}) },
    });
  } catch (e) {
    // Online but the request failed outright: Access answers an expired session with a redirect to
    // its own (cross-origin) login page, which fetch() cannot follow.
    if (navigator.onLine) reauth();
    throw e;
  }
  if (resp.status === 401 || resp.redirected) reauth();
  if (resp.status === 503) {
    const body = await resp.json().catch(() => null);
    if (body?.error === "setup_required") throw new SetupRequired(body as SetupInfo);
  }
  if (!resp.ok) throw new Error(`${resp.status} ${await resp.text()}`);
  return resp.json() as Promise<T>;
}

const send = <T = { ok: true }>(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown) =>
  req<T>(path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });

export interface EngagementInput {
  name: string;
  stack: string;
  components: Component[];
  alert: boolean;
}

const liveApi = {
  items: (f: Filters, offset = 0) => req<{ items: Item[]; next_offset: number | null }>(`/items?${itemsParams(f, offset)}`),
  stats: (w: TimeWindow) => req<Stats>(`/stats?${statsParams(w)}`),
  highlights: () => req<Highlights>("/highlights"),
  health: () => req<HealthReport>("/health"),
  facets: () => req<Facets>("/facets"),
  tags: () => req<{ tag: string; n: number }[]>("/tags"),
  setRead: (id: string, on: boolean) => req(`/items/${encodeURIComponent(id)}/read`, { method: on ? "PUT" : "DELETE" }),
  setBookmark: (id: string, on: boolean) =>
    req(`/items/${encodeURIComponent(id)}/bookmark`, { method: on ? "PUT" : "DELETE" }),
  readAll: (category?: string) =>
    req(`/items/read-all${category ? `?category=${encodeURIComponent(category)}` : ""}`, { method: "POST" }),
  watchlist: () => req<WatchTerm[]>("/watchlist"),
  addWatch: (term: string, kind: string, weight: number) =>
    req("/watchlist", { method: "POST", body: JSON.stringify({ term, kind, weight }) }),
  delWatch: (id: number) => req(`/watchlist/${id}`, { method: "DELETE" }),
  testDigest: () => req<{ sent: boolean; reason?: string }>("/digest/test", { method: "POST" }),
  testAlert: () => send<{ sent: boolean; reason?: string }>("POST", "/alerts/test"),
  settings: () => req<{ alerts: AlertSettings; telegram: boolean }>("/settings"),
  saveSettings: (alerts: AlertSettings) => send<{ alerts: AlertSettings; telegram: boolean }>("PUT", "/settings", { alerts }),

  views: () => req<SavedView[]>("/views"),
  addView: (name: string, query: string, alert: boolean) => send<{ id: number }>("POST", "/views", { name, query, alert }),
  /** seen: its matches count as new only from now on. */
  putView: (id: number, patch: { name?: string; alert?: boolean; seen?: true }) => send("PUT", `/views/${id}`, patch),
  delView: (id: number) => send("DELETE", `/views/${id}`),

  kbProducts: () => req<ProductRow[]>("/kb/products"),
  kbMatch: (keys: ProductKey[]) => send<KbResult[]>("POST", "/kb/match", { keys }),
  engagements: () => req<EngagementSummary[]>("/engagements"),
  engagement: (id: number) => req<Engagement>(`/engagements/${id}`),
  addEngagement: (e: EngagementInput) => send<{ id: number }>("POST", "/engagements", e),
  /** checked: the findings have been seen, so "new" starts from now. */
  putEngagement: (id: number, patch: Partial<EngagementInput> & { checked?: true }) => send("PUT", `/engagements/${id}`, patch),
  delEngagement: (id: number) => send("DELETE", `/engagements/${id}`),

  programs: () => req<{ programs: Program[]; followed: string[] }>("/programs"),
  program: (id: string) => req<ProgramDetail>(`/programs/${encodeURIComponent(id)}`),
  follow: (id: string, on: boolean) => send(on ? "PUT" : "DELETE", `/programs/${encodeURIComponent(id)}/follow`),
  trends: () => req<Trends | null>("/trends"),
};

export const api: typeof liveApi = IS_DEMO ? demoApi : liveApi;
