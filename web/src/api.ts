import type { Filters, Highlights, Item, Stats, WatchTerm } from "./types";

export interface SetupInfo {
  detected: { team_domain?: string; aud?: string };
  verified: boolean;
}

export class SetupRequired extends Error {
  constructor(public info: SetupInfo) {
    super("setup_required");
  }
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`/api${path}`, {
    ...init,
    credentials: "same-origin",
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
  if (resp.status === 401 || resp.redirected) {
    // Cloudflare Access session expired: reload to go through the login flow again.
    window.location.reload();
    throw new Error("unauthorized");
  }
  if (resp.status === 503) {
    const body = await resp.json().catch(() => null);
    if (body?.error === "setup_required") throw new SetupRequired(body as SetupInfo);
  }
  if (!resp.ok) throw new Error(`${resp.status} ${await resp.text()}`);
  return resp.json() as Promise<T>;
}

export function itemsQuery(f: Filters, offset = 0): string {
  const p = new URLSearchParams();
  if (f.tab === "bookmarks") p.set("bookmarked", "1");
  else if (f.tab !== "all") p.set("category", f.tab);
  if (f.q) p.set("q", f.q);
  if (f.tag) p.set("tag", f.tag);
  if (f.critical) p.set("critical", "1");
  if (f.watch) p.set("watch", "1");
  if (f.unread) p.set("unread", "1");
  p.set("sort", f.sort);
  p.set("days", String(f.days));
  if (offset) p.set("offset", String(offset));
  return p.toString();
}

export const api = {
  items: (f: Filters, offset = 0) => req<{ items: Item[]; next_offset: number | null }>(`/items?${itemsQuery(f, offset)}`),
  stats: () => req<Stats>("/stats"),
  highlights: () => req<Highlights>("/highlights"),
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
};
