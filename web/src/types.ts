import type { ItemEvent } from "./events";
import type { Component } from "./stackCheck";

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
  /** Bug bounty item of a followed program. */
  is_followed?: boolean;
  /** What changed after the CVE was first stored: entered KEV, got an exploit, … */
  events?: ItemEvent[];
  /** When the list places it: publication, or the latest escalation. */
  sort_at?: string | null;
  /** Other outlets' write-ups of the same story (this item leads the cluster). */
  related?: RelatedItem[];
  /** Demo snapshot only: id of the cluster's lead item when this item is folded into it. */
  cluster_lead?: string;
}

export interface RelatedItem {
  id: string;
  source: string;
  title: string;
  url: string | null;
  published_at: string | null;
}

export type FeedStatus = "ok" | "stale" | "empty" | "error" | "unknown";

export interface FeedHealth {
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
  status: FeedStatus;
}

export interface HealthReport {
  stale_hours: number;
  stalled: boolean;
  failing: string[];
  sources: Stats["sources"];
  feeds: FeedHealth[];
}

export interface Stats {
  categories: { category: Category; total: number; unread: number }[];
  critical_24h: number;
  /** CVEs that escalated in the list's time window. */
  escalated?: number;
  sources: { source: string; last_run: string; last_success: string | null; last_status: string; last_count: number }[];
  /** Feeds that are stale, empty or failing (absent in the demo). */
  feed_issues?: { feed: string; status: FeedStatus }[];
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
  /** Only CVEs that escalated after they were first stored. */
  escalated: boolean;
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
  escalated?: Item[];
  events: Item[];
  watch: Item[];
  bounty?: Item[];
}

/** A filter combination kept under a name; `query` is the URL hash. */
export interface SavedView {
  id: number;
  name: string;
  query: string;
  alert: boolean;
  /** Items that arrived since it was last opened, up to 100. */
  fresh: number;
}

export interface AlertSettings {
  escalation: "kev" | "watch" | "off";
  programs: boolean;
}

export interface Program {
  id: string;
  platform: string;
  name: string;
  url: string | null;
  bounty: number;
  min: number | null;
  max: number | null;
  currency: string | null;
  assets: string[];
  wildcards: number;
  targets: number;
  first_seen: string;
  /** Null: unchanged since the catalogue was first loaded. */
  changed_at: string | null;
}

export interface ProgramDetail {
  /** [target, asset tag] */
  targets: [string, string | null][];
  activity: Item[];
}

/** A saved stack of "Cek Stack" in the list. */
export interface EngagementSummary {
  id: number;
  name: string;
  alert: boolean;
  checked_at: string;
  updated_at: string;
  /** Number of components. */
  components: number;
  /** CVEs that became relevant since it was last opened. */
  fresh: number;
}

export interface Engagement extends Omit<EngagementSummary, "components" | "fresh"> {
  /** The pasted text, as saved. */
  stack: string;
  components: Component[];
}

/** One name with its weekly counts, oldest week first; the last one is the current week. */
export interface TrendRow {
  name: string;
  now: number;
  /** Average of the weeks before. */
  avg: number;
  weeks: number[];
  score: number;
}

/** Written by fetcher/reconfeed/trends.py. */
export interface Trends {
  generated_at: string;
  /** Last day of each 7-day window, oldest first; the series below have the same length. */
  weeks: string[];
  baseline: number;
  severe: number[];
  exploited: number[];
  kev: number[];
  classes: TrendRow[];
  /** name: "vendor|product" */
  products: TrendRow[];
  vendors: TrendRow[];
  kev_vendors: { name: string; n: number }[];
  new_kev: { cve: string; title: string; cvss: number | null; date: string; ransomware: boolean }[];
  new_tools: { cve: string; title: string; cvss: number | null; at: string; kev: boolean; msf: boolean; nuclei: boolean; edb: boolean }[];
  events: Record<string, number>;
  topics: { tag: string; now: number; prev: number }[];
}
