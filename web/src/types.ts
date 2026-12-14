export type Category = "cve" | "news" | "event" | "biz" | "bounty" | "job";

export interface Item {
  id: string;
  category: Category;
  source: string;
  title: string;
  url: string | null;
  summary: string | null;
  lang: string;
  published_at: string | null;
  fetched_at: string;
  tags: string[];
  severity: string | null;
  cvss: number | null;
  epss: number | null;
  in_kev: boolean;
  has_exploit: boolean;
  event_start: string | null;
  event_end: string | null;
  extra: Record<string, any>;
  read_at: string | null;
  bookmarked_at: string | null;
  watch_hits: string[];
  priority: number;
  is_critical: boolean;
}

export interface Stats {
  categories: { category: Category; total: number; unread: number }[];
  critical_24h: number;
  sources: { source: string; last_run: string; last_success: string | null; last_status: string; last_count: number }[];
}

export interface WatchTerm {
  id: number;
  term: string;
  kind: "vendor" | "product" | "keyword";
  weight: number;
}

export type Severity = "critical" | "high" | "medium" | "low";

export interface Filters {
  tab: "all" | Category | "bookmarks";
  q: string;
  /** Match any of these tags. */
  tags: string[];
  /** Match any of these sources. */
  sources: string[];
  severity: Severity[];
  /** CVSS range, 0..10; the full range means "no CVSS filter". */
  cvssMin: number;
  cvssMax: number;
  /** EPSS probability 0..1; 0 means off. */
  epssMin: number;
  kev: boolean;
  exploit: boolean;
  critical: boolean;
  watch: boolean;
  unread: boolean;
  sort: "recent" | "priority";
  days: number;
  /** Custom date range (YYYY-MM-DD, WIB). Overrides `days` when set. */
  from: string;
  to: string;
}

export interface Facets {
  sources: { source: string; category: Category; n: number }[];
}

export interface Highlights {
  critical: Item[];
  events: Item[];
  watch: Item[];
  bounty?: Item[];
}
