import { Bookmark, Briefcase, Bug, Flag, SlidersHorizontal, TrendingUp, LayoutGrid, Newspaper, Settings, ShieldAlert, Star, CircleDot, Flame, type LucideIcon } from "lucide-react";
import { relTime, sourceLabel } from "../format";
import type { Filters, Stats } from "../types";

export const NAV: { key: Filters["tab"]; label: string; icon: LucideIcon }[] = [
  { key: "all", label: "Semua", icon: LayoutGrid },
  { key: "cve", label: "CVE & Advisory", icon: ShieldAlert },
  { key: "news", label: "Berita", icon: Newspaper },
  { key: "bounty", label: "Bug Bounty", icon: Bug },
  { key: "job", label: "Lowongan", icon: Briefcase },
  { key: "biz", label: "Bisnis", icon: TrendingUp },
  { key: "event", label: "Event & CTF", icon: Flag },
  { key: "bookmarks", label: "Bookmark", icon: Bookmark },
];

export interface TabCount {
  total: number;
  unread: number;
}

/** Tab badge: items in the current time window (what the list shows), with a dot when some are unread. */
export function CountBadge({ c, active, className = "" }: { c: TabCount; active: boolean; className?: string }) {
  if (c.total <= 0) return null;
  const label = c.unread > 0 ? `${c.total} item, ${c.unread} belum dibaca` : `${c.total} item`;
  return (
    <span
      title={label}
      aria-label={label}
      className={`inline-flex items-center gap-1 rounded-full px-1.5 text-[11px] ${active ? "bg-cyan-500/20 text-cyan-200" : "bg-slate-800 text-slate-400"} ${className}`}
    >
      {c.unread > 0 && <span className="size-1.5 rounded-full bg-cyan-400" />}
      {c.total > 99 ? "99+" : c.total}
    </span>
  );
}

interface Props {
  f: Filters;
  stats: Stats | null;
  tags: { tag: string; n: number }[];
  counts: (cat?: string) => TabCount;
  update: (patch: Partial<Filters>) => void;
  openSettings: () => void;
  openFilters: () => void;
  activeCount: number;
}

function Toggle({ on, onClick, icon: Icon, label, tone }: { on: boolean; onClick: () => void; icon: LucideIcon; label: string; tone: string }) {
  return (
    <button
      onClick={onClick}
      aria-pressed={on}
      className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-1.5 text-sm transition ${
        on ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
      }`}
    >
      <Icon className={`size-4 ${on ? tone : ""}`} />
      {label}
      <span
        className={`ml-auto flex h-4 w-7 items-center rounded-full p-0.5 transition ${on ? "bg-cyan-500" : "bg-slate-700"}`}
        aria-hidden
      >
        <span className={`size-3 rounded-full bg-white transition ${on ? "translate-x-3" : ""}`} />
      </span>
    </button>
  );
}

export function Sidebar({ f, stats, tags, counts, update, openSettings, openFilters, activeCount }: Props) {
  const sources = stats?.sources ?? [];
  const healthy = sources.filter((s) => s.last_status === "ok").length;
  const lastRun = sources.map((s) => s.last_run).sort().at(-1) ?? null;
  const feedIssues = stats?.feed_issues ?? [];
  const allOk = healthy === sources.length && !feedIssues.length;

  return (
    <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 flex-col border-r border-slate-800/80 bg-[#0a101d] lg:flex">
      <div className="flex items-center gap-2.5 px-5 pt-5 pb-4">
        <img src={`${import.meta.env.BASE_URL}favicon.svg`} alt="" className="size-8" />
        <div className="leading-tight">
          <h1 className="text-lg font-bold tracking-tight">
            Recon<span className="text-cyan-400">Feed</span>
          </h1>
          <p className="text-[11px] text-slate-500">IT & Security Intel</p>
        </div>
      </div>

      <div className="scrollbar-hover flex-1 space-y-6 overflow-y-auto px-3 pb-4">
        {stats && stats.critical_24h > 0 && (
          <button
            onClick={() => update({ tab: "cve", critical: true })}
            className="flex w-full items-center gap-3 rounded-xl border border-red-500/30 bg-red-950/30 px-3 py-2.5 text-left transition hover:border-red-500/60"
          >
            <span className="grid size-8 place-items-center rounded-lg bg-red-500/20">
              <ShieldAlert className="size-4.5 text-red-300" />
            </span>
            <span className="leading-tight">
              <span className="block text-sm font-semibold text-red-200">{stats.critical_24h} CVE kritis</span>
              <span className="text-xs text-red-300/70">24 jam terakhir</span>
            </span>
          </button>
        )}

        <nav aria-label="Kategori">
          <p className="mb-1.5 px-3 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">Feed</p>
          <ul className="space-y-0.5">
            {NAV.map(({ key, label, icon: Icon }) => {
              const active = f.tab === key;
              const n = key === "bookmarks" ? null : counts(key === "all" ? undefined : key);
              return (
                <li key={key}>
                  <button
                    onClick={() => update({ tab: key })}
                    aria-current={active ? "page" : undefined}
                    className={`relative flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition ${
                      active ? "bg-cyan-500/10 text-cyan-100" : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
                    }`}
                  >
                    {active && <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-cyan-400" />}
                    <Icon className={`size-4 ${active ? "text-cyan-400" : ""}`} />
                    {label}
                    {n && <CountBadge c={n} active={active} className="ml-auto" />}
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <div>
          <p className="mb-1.5 px-3 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">Filter</p>
          <div className="space-y-0.5">
            <Toggle on={f.critical} onClick={() => update({ critical: !f.critical })} icon={Flame} label="Kritis saja" tone="text-red-400" />
            <Toggle on={f.watch} onClick={() => update({ watch: !f.watch })} icon={Star} label="Watchlist" tone="text-cyan-400" />
            <Toggle on={f.unread} onClick={() => update({ unread: !f.unread })} icon={CircleDot} label="Belum dibaca" tone="text-cyan-400" />
            <button
              onClick={openFilters}
              className="flex w-full items-center gap-2.5 rounded-lg px-3 py-1.5 text-sm text-slate-400 transition hover:bg-slate-800/50 hover:text-slate-200"
            >
              <SlidersHorizontal className="size-4" />
              Filter lanjutan
              {activeCount > 0 && <span className="ml-auto rounded-full bg-cyan-500/20 px-1.5 text-[11px] text-cyan-200">{activeCount} aktif</span>}
            </button>
          </div>
        </div>

        {tags.length > 0 && (
          <div>
            <p className="mb-2 px-3 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">Tag populer</p>
            <div className="flex flex-wrap gap-1.5 px-3">
              {tags.slice(0, 14).map(({ tag, n }) => (
                <button
                  key={tag}
                  onClick={() => update({ tags: f.tags.includes(tag) ? f.tags.filter((t) => t !== tag) : [...f.tags, tag] })}
                  className={`rounded-md px-1.5 py-0.5 text-xs transition ${
                    f.tags.includes(tag) ? "bg-cyan-500/20 text-cyan-200" : "bg-slate-800/80 text-slate-400 hover:text-slate-100"
                  }`}
                >
                  #{tag} <span className="text-slate-500">{n}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="border-t border-slate-800/80 p-3">
        <button
          onClick={openSettings}
          className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-400 transition hover:bg-slate-800/50 hover:text-slate-200"
        >
          <Settings className="size-4" />
          Pengaturan & watchlist
        </button>
        {sources.length > 0 && (
          <button
            onClick={openSettings}
            className="mt-1 flex w-full flex-wrap items-center gap-x-2 px-3 text-left text-xs text-slate-500 hover:text-slate-300"
            title={feedIssues.length ? `Feed perlu dicek: ${feedIssues.map((f) => sourceLabel(f.feed)).join(", ")}` : undefined}
          >
            <span className={`size-1.5 rounded-full ${allOk ? "bg-emerald-400" : "bg-amber-400"}`} />
            {healthy}/{sources.length} sumber OK · {relTime(lastRun)}
            {feedIssues.length > 0 && <span className="text-amber-300">· {feedIssues.length} feed perlu dicek</span>}
          </button>
        )}
      </div>
    </aside>
  );
}
