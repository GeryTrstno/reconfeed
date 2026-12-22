// The page a URL hash names. The feed keeps its filters in the hash (filters.ts); the other pages start with `page=`.
export type Page = "feed" | "stack" | "programs" | "trends";

export interface Route {
  page: Page;
  /** What is open on the page: a saved engagement, a bug bounty program. */
  id: string;
}

const PAGES: readonly string[] = ["stack", "programs", "trends"];

export function parseRoute(hash: string): Route {
  const p = new URLSearchParams(hash.replace(/^#/, ""));
  const page = p.get("page") ?? "";
  return PAGES.includes(page) ? { page: page as Page, id: (p.get("id") ?? "").slice(0, 120) } : { page: "feed", id: "" };
}

/** Hash of a page other than the feed. */
export const routeHash = ({ page, id }: Route): string => `#${new URLSearchParams({ page, ...(id ? { id } : {}) })}`;
