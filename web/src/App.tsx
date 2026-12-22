import { CheckCheck, Keyboard, Loader2, RefreshCw, Save, Search, Settings, ShieldAlert, SlidersHorizontal, X } from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, SetupRequired, type SetupInfo } from "./api";
import { DetailSheet } from "./components/DetailSheet";
import { FilterSheet } from "./components/FilterSheet";
import { KeyboardHelp } from "./components/KeyboardHelp";
import { ItemCard } from "./components/ItemCard";
import { SettingsSheet } from "./components/SettingsSheet";
import { RightRail } from "./components/RightRail";
import { DemoBanner } from "./components/DemoBanner";
import { SetupScreen } from "./components/SetupScreen";
import { BottomNav, CountBadge, FreshBadge, NAV, Sidebar, TOOLS } from "./components/Sidebar";
import { SaveView } from "./components/SaveView";
import { activeFilters, clearedFilters, DEFAULT_FILTERS, parseFilters, serializeFilters, TAB_KEYS } from "./filters";
import { safeHref, sourceLabel } from "./format";
import { keyAction, moveCursor } from "./keys";
import { cveStub } from "./links";
import { IS_DEMO } from "./demo";
import { onNeedRefresh, updateSW } from "./pwa";
import { parseRoute, routeHash, type Page, type Route } from "./route";
import { isNewSince } from "./visit";
import { previousVisit } from "./visitStore";
import type { EngagementSummary, Facets, Filters, Highlights, Item, SavedView, Stats } from "./types";

const StackPage = lazy(() => import("./pages/StackPage"));
const ProgramsPage = lazy(() => import("./pages/ProgramsPage"));
const TrendsPage = lazy(() => import("./pages/TrendsPage"));

const TABS = NAV;

const readHash = (): Filters => parseFilters(window.location.hash, TAB_KEYS);

function feedUrl(f: Filters): string {
  const qs = serializeFilters(f);
  return qs ? `#${qs}` : window.location.pathname;
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      aria-pressed={on}
      className={`shrink-0 rounded-full border px-3 py-1 text-xs font-medium transition ${
        on ? "border-cyan-500 bg-cyan-500/15 text-cyan-200" : "border-slate-700 text-slate-400 hover:text-slate-200"
      }`}
    >
      {children}
    </button>
  );
}

const PageLoader = () => (
  <div className="flex justify-center py-24" role="status" aria-label="Memuat">
    <Loader2 className="size-6 animate-spin text-slate-500" />
  </div>
);

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  const [f, setF] = useState<Filters>(readHash);
  const [items, setItems] = useState<Item[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [stats, setStats] = useState<Stats | null>(null);
  const [tags, setTags] = useState<{ tag: string; n: number }[]>([]);
  const [highlights, setHighlights] = useState<Highlights | null>(null);
  const [settings, setSettings] = useState(false);
  const [filterOpen, setFilterOpen] = useState(false);
  const [facets, setFacets] = useState<Facets | null>(null);
  const [qInput, setQInput] = useState(f.q);
  const [setup, setSetup] = useState<SetupInfo | null>(null);
  const reqId = useRef(0);
  const [detail, setDetail] = useState<Item | null>(null);
  const [cursor, setCursor] = useState(-1);
  const [help, setHelp] = useState(false);
  const [updateReady, setUpdateReady] = useState(false);
  const [views, setViews] = useState<SavedView[]>([]);
  const [saving, setSaving] = useState(false);
  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const searchRef = useRef<HTMLInputElement>(null);
  /** Filters of the list in `items`, so coming back from another page does not load it again. */
  const loaded = useRef<string | null>(null);
  const feedScroll = useRef(0);
  const onFeed = route.page === "feed";
  useEffect(() => onNeedRefresh(() => setUpdateReady(true)), []);

  const go = (page: Page, id = "") => {
    if (page === route.page && id === route.id) return;
    if (onFeed) feedScroll.current = window.scrollY;
    const next = { page, id };
    history.pushState(null, "", page === "feed" ? feedUrl(f) : routeHash(next));
    setRoute(next);
  };
  useEffect(() => {
    const onPop = () => {
      const next = parseRoute(window.location.hash);
      setRoute(next);
      if (next.page !== "feed") return;
      const filters = readHash();
      setF(filters);
      setQInput(filters.q);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  useLayoutEffect(() => {
    window.scrollTo(0, onFeed ? feedScroll.current : 0);
  }, [route.page, onFeed]);

  const update = (patch: Partial<Filters>) => {
    setF((prev) => ({ ...prev, ...patch }));
    go("feed");
  };

  const load = useCallback(async (filters: Filters, offset = 0) => {
    const id = ++reqId.current;
    setLoading(true);
    setError("");
    try {
      const res = await api.items(filters, offset);
      if (id !== reqId.current) return;
      setItems((prev) => (offset ? [...prev, ...res.items] : res.items));
      if (!offset) setCursor(-1);
      setNext(res.next_offset);
    } catch (e) {
      if (e instanceof SetupRequired) setSetup(e.info);
      else if (id === reqId.current) {
        const status = e instanceof Error ? e.message.split(" ")[0] : "";
        setError(`Gagal memuat data${/^\d{3}$/.test(status) ? ` (HTTP ${status})` : ""}. Coba lagi.`);
      }
      console.error(e);
    } finally {
      if (id === reqId.current) setLoading(false);
    }
  }, []);

  // Badges count over the same time window as the list ("7 hari" or a custom range).
  const loadStats = useCallback(
    () =>
      api
        .stats({ days: f.days, from: f.from, to: f.to })
        .then(setStats)
        .catch((e) => (e instanceof SetupRequired ? setSetup(e.info) : console.error(e))),
    [f.days, f.from, f.to],
  );

  useEffect(() => {
    if (!onFeed) return;
    history.replaceState(null, "", feedUrl(f));
    const key = serializeFilters(f);
    if (loaded.current === key) return;
    loaded.current = key;
    load(f);
  }, [f, load, onFeed]);
  useEffect(() => {
    loadStats();
  }, [loadStats]);
  const loadViews = useCallback(() => api.views().then(setViews).catch(() => undefined), []);
  const loadEngagements = useCallback(() => api.engagements().then(setEngagements).catch(() => undefined), []);
  useEffect(() => {
    api.tags().then(setTags).catch(() => undefined);
    api.highlights().then(setHighlights).catch(() => undefined);
    api.facets().then(setFacets).catch(() => undefined);
    loadViews();
    loadEngagements();
  }, [loadViews, loadEngagements]);

  // debounce search box
  useEffect(() => {
    const t = setTimeout(() => qInput !== f.q && update({ q: qInput }), 350);
    return () => clearTimeout(t);
  }, [qInput]); // eslint-disable-line react-hooks/exhaustive-deps

  const patchItem = (id: string, patch: Partial<Item>) => {
    setItems((xs) => xs.map((x) => (x.id === id ? { ...x, ...patch } : x)));
    setDetail((d) => (d && d.id === id ? { ...d, ...patch } : d));
  };

  const markRead = (item: Item, on: boolean) => {
    patchItem(item.id, { read_at: on ? new Date().toISOString() : null });
    // The badge moves along without asking the server to count again. Bookmarks can be older than the badge's window.
    const bump = (by: number) =>
      f.tab !== "bookmarks" && !!item.read_at !== on &&
      setStats((s) => s && { ...s, categories: s.categories.map((c) => (c.category === item.category ? { ...c, unread: Math.max(0, c.unread + by) } : c)) });
    bump(on ? -1 : 1);
    api.setRead(item.id, on).catch(() => {
      patchItem(item.id, { read_at: item.read_at });
      bump(on ? 1 : -1);
    });
  };

  const toggleBookmark = (item: Item) => {
    const on = !item.bookmarked_at;
    patchItem(item.id, { bookmarked_at: on ? new Date().toISOString() : null });
    api.setBookmark(item.id, on).catch(() => patchItem(item.id, { bookmarked_at: item.bookmarked_at }));
  };

  // Badge = how many items the tab lists for the current time window (matches "N item" above the list),
  // plus how many of those are unread. "Semua" mixes only CVEs and security news (MIXED_FEED in worker/query.ts).
  const counts = (cat?: string) =>
    (stats?.categories ?? [])
      .filter((c) => (cat ? c.category === cat : c.category === "cve" || c.category === "news"))
      .reduce((n, c) => ({ total: n.total + (c.total ?? 0), unread: n.unread + (c.unread ?? 0) }), { total: 0, unread: 0 });

  const refresh = () => {
    load(f);
    loadStats();
    loadViews();
    api.highlights().then(setHighlights).catch(() => undefined);
  };
  const markAllRead = async () => {
    await api.readAll(f.tab === "all" ? "cve,news" : f.tab !== "bookmarks" ? f.tab : undefined);
    setItems((xs) => xs.map((x) => ({ ...x, read_at: x.read_at ?? new Date().toISOString() })));
    loadStats();
  };
  const openDetail = (item: Item) => {
    setDetail(item);
    setCursor(items.findIndex((x) => x.id === item.id));
    if (!item.read_at) markRead(item, true);
  };
  const searchFor = (q: string) => {
    setDetail(null);
    setQInput(q);
    update({ q, tab: "all" });
  };
  /** The feed with these filters and nothing else. */
  const showFeed = (filters: Partial<Filters>) => {
    setQInput(filters.q ?? "");
    setF({ ...DEFAULT_FILTERS, ...filters });
    go("feed");
  };
  /** Detail panel for a CVE that is only known by its number: what is on file here comes in when it is found. */
  const openCve = (cve: string, known: Partial<Item>) => {
    const stub = cveStub(cve, known);
    if (!stub) return;
    setDetail(stub);
    api
      .items({ ...DEFAULT_FILTERS, tab: "cve", q: cve, days: 365 })
      .then((r) => {
        const own = r.items.find((x) => x.id === stub.id);
        if (!own) return;
        setDetail((d) => (d === stub ? own : d));
        if (!own.read_at) markRead(own, true);
      })
      .catch(() => undefined);
  };

  const hash = serializeFilters(f);
  const activeView = views.find((v) => v.query === hash);
  const applyView = (v: SavedView) => {
    const filters = parseFilters(v.query, TAB_KEYS);
    setQInput(filters.q);
    setF(filters);
    go("feed");
    setViews((xs) => xs.map((x) => (x.id === v.id ? { ...x, fresh: 0 } : x)));
    api.putView(v.id, { seen: true }).catch(() => undefined);
  };
  const saveView = async (name: string, alert: boolean) => {
    await api.addView(name, hash, alert);
    setSaving(false);
    await loadViews();
  };
  const freshStack = engagements.reduce((n, e) => n + e.fresh, 0);

  // Keyboard shortcuts (see components/KeyboardHelp.tsx). Disabled while typing or while a panel is open.
  const kb = useRef({ items, cursor, overlay: false, openDetail, markRead, toggleBookmark, refresh });
  kb.current = { items, cursor, overlay: !onFeed || !!detail || filterOpen || settings || help, openDetail, markRead, toggleBookmark, refresh };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const s = kb.current;
      if (s.overlay) return;
      const action = keyAction(e);
      if (!action) return;
      const item = s.items[s.cursor];
      e.preventDefault();
      switch (action) {
        case "next":
        case "prev": {
          const i = moveCursor(s.cursor, action, s.items.length);
          setCursor(i);
          const id = s.items[i]?.id;
          if (id) document.querySelector(`[data-item-id="${CSS.escape(id)}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
          break;
        }
        case "detail":
          if (item) s.openDetail(item);
          break;
        case "visit": {
          const href = item && safeHref(item.url);
          if (href) {
            window.open(href, "_blank", "noopener,noreferrer");
            if (!item.read_at) s.markRead(item, true);
          }
          break;
        }
        case "read":
          if (item) s.markRead(item, !item.read_at);
          break;
        case "bookmark":
          if (item) s.toggleBookmark(item);
          break;
        case "search":
          searchRef.current?.focus();
          break;
        case "refresh":
          s.refresh();
          break;
        case "help":
          setHelp(true);
          break;
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const newCount = items.filter((x) => isNewSince(x.fetched_at, previousVisit)).length;
  const title = activeView?.name ?? TABS.find((t) => t.key === f.tab)?.label ?? "Semua";
  const chips = activeFilters(f, sourceLabel);
  const countLabel = `${items.length}${next != null ? "+" : ""}`;
  const addTag = (tag: string) => !f.tags.includes(tag) && update({ tags: [...f.tags, tag] });

  const sortSelect = (
    <select
      value={f.sort}
      onChange={(e) => update({ sort: e.target.value as Filters["sort"] })}
      className="shrink-0 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-xs lg:py-2 lg:text-sm"
      aria-label="Urutan"
    >
      <option value="recent">Terbaru</option>
      <option value="priority">Prioritas</option>
    </select>
  );
  const daysSelect =
    f.tab !== "event" && f.tab !== "bookmarks" ? (
      <select
        value={f.from || f.to ? "custom" : f.days}
        onChange={(e) => (e.target.value === "custom" ? setFilterOpen(true) : update({ days: Number(e.target.value), from: "", to: "" }))}
        className="shrink-0 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-xs lg:py-2 lg:text-sm"
        aria-label="Rentang waktu"
      >
        <option value={1}>24 jam</option>
        <option value={3}>3 hari</option>
        <option value={7}>7 hari</option>
        <option value={30}>30 hari</option>
        <option value={90}>90 hari</option>
        <option value="custom">{f.from || f.to ? "Rentang custom" : "Custom…"}</option>
      </select>
    ) : null;
  const searchBox = (
    <label className="relative block flex-1">
      <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-slate-500" />
      <input
        ref={searchRef}
        value={qInput}
        onChange={(e) => setQInput(e.target.value)}
        type="search"
        placeholder="Cari CVE, vendor, judul berita…"
        className="w-full rounded-lg border border-slate-700 bg-slate-900/80 py-2 pr-3 pl-9 text-sm outline-none placeholder:text-slate-500 focus:border-cyan-500"
      />
    </label>
  );
  const iconBtn = "rounded-lg p-2 text-slate-400 hover:bg-slate-800 hover:text-slate-100";
  const filterBtn = (cls: string) => (
    <button
      onClick={() => setFilterOpen(true)}
      className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border transition ${
        chips.length ? "border-cyan-500/60 bg-cyan-500/10 text-cyan-200" : "border-slate-700 text-slate-300 hover:bg-slate-800"
      } ${cls}`}
    >
      <SlidersHorizontal className="size-3.5" />
      Filter
      {chips.length > 0 && <span className="rounded-full bg-cyan-500/25 px-1.5 text-[11px]">{chips.length}</span>}
    </button>
  );
  const chipRow = chips.length > 0 && (
    <>
      {chips.map((c) => (
        <button
          key={c.key}
          onClick={() => update(c.clear)}
          className="inline-flex shrink-0 items-center gap-1 rounded-full bg-slate-800 px-2.5 py-0.5 text-xs text-slate-200 hover:bg-slate-700"
          aria-label={`Hapus filter ${c.label}`}
        >
          {c.label} <X className="size-3" />
        </button>
      ))}
      {chips.length > 1 && (
        <button onClick={() => update(clearedFilters(f))} className="shrink-0 px-1 text-xs text-slate-500 hover:text-slate-200">
          Hapus semua
        </button>
      )}
      {!activeView && f.tab !== "bookmarks" && (
        <button onClick={() => setSaving((x) => !x)} aria-expanded={saving} className="inline-flex shrink-0 items-center gap-1 px-1 text-xs font-medium text-cyan-300 hover:text-cyan-200">
          <Save className="size-3" /> Simpan filter
        </button>
      )}
    </>
  );
  const saveForm = saving && !activeView && chips.length > 0 && (
    <SaveView key={hash} suggestion={chips.map((c) => c.label).slice(0, 3).join(" · ").slice(0, 40)} onSave={saveView} onClose={() => setSaving(false)} />
  );

  if (setup) {
    return (
      <div className="min-h-dvh px-4">
        <SetupScreen info={setup} />
      </div>
    );
  }

  return (
    <div className="min-h-dvh">
      <Sidebar
        page={route.page}
        go={go}
        f={f}
        stats={stats}
        tags={tags}
        counts={counts}
        update={update}
        openSettings={() => setSettings(true)}
        openFilters={() => setFilterOpen(true)}
        activeCount={chips.length}
        views={views}
        activeView={activeView?.id}
        applyView={applyView}
        freshStack={freshStack}
      />

      <div className="lg:pl-64">
        {IS_DEMO && <DemoBanner />}
        {/* Mobile header */}
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#0b1220]/90 px-3 pt-[max(0.75rem,env(safe-area-inset-top))] pb-2 backdrop-blur sm:px-5 lg:hidden">
          <div className="flex items-center gap-2">
            <img src={`${import.meta.env.BASE_URL}favicon.svg`} alt="" className="size-7" />
            <h1 className="text-lg font-bold tracking-tight">
              Recon<span className="text-cyan-400">Feed</span>
            </h1>
            {!onFeed && <span className="truncate text-sm text-slate-400">{TOOLS.find((t) => t.page === route.page)?.label}</span>}
            {onFeed && stats && stats.critical_24h > 0 && (
              <button
                onClick={() => update({ tab: "cve", critical: true })}
                className="ml-1 inline-flex items-center gap-1 rounded-full bg-red-500/15 px-2 py-0.5 text-xs font-semibold text-red-300"
                title="CVE kritis 24 jam terakhir"
              >
                <ShieldAlert className="size-3.5" /> {stats.critical_24h} kritis
              </button>
            )}
            <div className="ml-auto flex items-center gap-1">
              {onFeed && (
                <button onClick={refresh} className={iconBtn} aria-label="Muat ulang">
                  <RefreshCw className={`size-4.5 ${loading ? "animate-spin" : ""}`} />
                </button>
              )}
              <button onClick={() => setSettings(true)} className={iconBtn} aria-label="Pengaturan">
                <Settings className="size-4.5" />
              </button>
            </div>
          </div>
          {onFeed && <div className="mt-2">{searchBox}</div>}
          {onFeed && <nav className="scrollbar-none mt-2 -mb-2 flex gap-1 overflow-x-auto" aria-label="Kategori">
            {TABS.map((t) => {
              const n = t.key === "bookmarks" ? null : counts(t.key === "all" ? undefined : t.key);
              const active = f.tab === t.key;
              return (
                <button
                  key={t.key}
                  onClick={() => update({ tab: t.key })}
                  className={`shrink-0 border-b-2 px-3 py-2 text-sm font-medium transition ${
                    active ? "border-cyan-400 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {t.label}
                  {n && <CountBadge c={n} active={false} className="ml-1.5" />}
                </button>
              );
            })}
          </nav>}
        </header>

        {!onFeed && (
          <main className="mx-auto max-w-[1600px] px-3 pb-24 sm:px-5 lg:px-8 lg:pb-16">
            <Suspense fallback={<PageLoader />}>
              {route.page === "stack" && <StackPage id={Number(route.id) || null} go={go} engagements={engagements} kbStatus={stats?.sources.find((s) => s.source === "kb")?.last_status} onChanged={loadEngagements} />}
              {route.page === "programs" && <ProgramsPage id={route.id} go={go} onDetail={openDetail} />}
              {route.page === "trends" && <TrendsPage onCve={openCve} onFeed={showFeed} />}
            </Suspense>
          </main>
        )}

        {onFeed && <>
        {/* Desktop top bar */}
        <header className="sticky top-0 z-20 hidden border-b border-slate-800/80 bg-[#0b1220]/90 backdrop-blur lg:block">
          <div className="mx-auto flex max-w-[1600px] items-center gap-3 px-8 py-3">
            {searchBox}
            {filterBtn("px-3 py-2 text-sm")}
            {sortSelect}
            {daysSelect}
            <button onClick={markAllRead} className={iconBtn} title="Tandai semua sudah dibaca" aria-label="Tandai semua sudah dibaca">
              <CheckCheck className="size-4.5" />
            </button>
            <button onClick={refresh} className={iconBtn} title="Muat ulang (r)" aria-label="Muat ulang">
              <RefreshCw className={`size-4.5 ${loading ? "animate-spin" : ""}`} />
            </button>
            <button onClick={() => setHelp(true)} className={iconBtn} title="Shortcut keyboard (?)" aria-label="Shortcut keyboard">
              <Keyboard className="size-4.5" />
            </button>
          </div>
        </header>

        <div className="mx-auto max-w-[1600px] px-3 pb-24 sm:px-5 lg:px-8 lg:pb-16 xl:grid xl:grid-cols-[minmax(0,1fr)_340px] xl:items-start xl:gap-8">
          <div className="min-w-0">
          {/* Desktop page title */}
          <div className="hidden items-end gap-3 pt-6 pb-1 lg:flex">
            <h2 className="text-xl font-semibold text-slate-100">{title}</h2>
            <p className="pb-0.5 text-sm text-slate-500">
              {countLabel} item
              {newCount > 0 && <span className="ml-2 text-cyan-300">· {newCount} baru sejak kunjungan terakhir</span>}
            </p>
          </div>
          {chips.length > 0 && <div className="hidden flex-wrap items-center gap-1.5 pt-2 lg:flex">{chipRow}</div>}

          {/* Phones: saved filters (the sidebar has them on wide screens) */}
          {views.length > 0 && (
            <div className="scrollbar-none mt-3 flex gap-2 overflow-x-auto lg:hidden" aria-label="Filter tersimpan">
              {views.map((v) => (
                <button
                  key={v.id}
                  onClick={() => applyView(v)}
                  aria-pressed={v.id === activeView?.id}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium ${
                    v.id === activeView?.id ? "border-cyan-500 bg-cyan-500/15 text-cyan-200" : "border-slate-700 bg-slate-900/60 text-slate-300"
                  }`}
                >
                  {v.name}
                  <FreshBadge n={v.fresh} what="item baru" />
                </button>
              ))}
            </div>
          )}

          {/* Mobile filter chips */}
          <div className="scrollbar-none mt-3 flex items-center gap-2 overflow-x-auto pb-1 lg:hidden">
            {filterBtn("px-2.5 py-1 text-xs")}
            <Chip on={f.critical} onClick={() => update({ critical: !f.critical })}>🔴 Kritis</Chip>
            <Chip on={f.escalated} onClick={() => update({ escalated: !f.escalated })}>Eskalasi{stats?.escalated ? ` ${stats.escalated}` : ""}</Chip>
            <Chip on={f.watch} onClick={() => update({ watch: !f.watch })}>★ Watchlist</Chip>
            <Chip on={f.unread} onClick={() => update({ unread: !f.unread })}>Belum dibaca</Chip>
            <span className="ml-auto" />
            {sortSelect}
            {daysSelect}
            <button onClick={markAllRead} className="shrink-0 rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100" aria-label="Tandai semua sudah dibaca">
              <CheckCheck className="size-4" />
            </button>
          </div>

          {chips.length > 0 && <div className="scrollbar-none mt-2 flex items-center gap-1.5 overflow-x-auto lg:hidden">{chipRow}</div>}
          {saveForm}

          <main className="mt-3 space-y-3 lg:mt-4">
            {error && <p className="rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-300">{error}</p>}
            {items.map((it, i) => (
              <ItemCard
                key={it.id}
                item={it}
                onOpen={(x) => !x.read_at && markRead(x, true)}
                onToggleRead={(x) => markRead(x, !x.read_at)}
                onToggleBookmark={toggleBookmark}
                onTag={addTag}
                onDetail={openDetail}
                selected={i === cursor}
                isNew={isNewSince(it.fetched_at, previousVisit)}
              />
            ))}
            {!loading && !items.length && !error && (
              <div className="py-16 text-center text-sm text-slate-500">
                <p>Tidak ada item untuk filter ini.</p>
                {chips.length > 0 && (
                  <button onClick={() => update(clearedFilters(f))} className="mt-3 rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800">
                    Hapus semua filter
                  </button>
                )}
              </div>
            )}
            {loading && (
              <div className="flex justify-center py-6">
                <Loader2 className="size-5 animate-spin text-slate-500" />
              </div>
            )}
            {next != null && !loading && (
              <button onClick={() => load(f, next)} className="w-full rounded-lg border border-slate-800 py-2.5 text-sm text-slate-300 hover:bg-slate-900">
                Muat lebih banyak
              </button>
            )}
          </main>
          </div>
          <div className="xl:pt-6">
            <RightRail data={highlights} update={update} onOpen={(x) => !x.read_at && markRead(x, true)} onDetail={openDetail} />
          </div>
        </div>
        </>}
      </div>
      <BottomNav page={route.page} go={go} freshStack={freshStack} />

      <FilterSheet open={filterOpen} onClose={() => setFilterOpen(false)} f={f} update={update} facets={facets} tags={tags} count={countLabel} />
      <DetailSheet
        item={detail}
        onClose={() => setDetail(null)}
        onToggleBookmark={toggleBookmark}
        onSearch={searchFor}
        onProgram={(id) => {
          setDetail(null);
          go("programs", id);
        }}
      />
      <KeyboardHelp open={help} onClose={() => setHelp(false)} />
      {updateReady && (
        <div role="status" className="fixed inset-x-3 bottom-[calc(4rem+env(safe-area-inset-bottom))] z-50 lg:bottom-4 mx-auto flex max-w-md items-center gap-3 rounded-xl border border-cyan-500/40 bg-[#0d1526] px-4 py-3 shadow-xl">
          <p className="flex-1 text-sm text-slate-200">Versi baru ReconFeed tersedia.</p>
          <button onClick={() => setUpdateReady(false)} className="text-sm text-slate-400 hover:text-slate-200">
            Nanti
          </button>
          <button onClick={() => updateSW(true)} className="rounded-lg bg-cyan-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-cyan-500">
            Muat ulang
          </button>
        </div>
      )}
      <SettingsSheet open={settings} onClose={() => setSettings(false)} stats={stats} views={views} onViews={loadViews} onChanged={() => load(f)} />
    </div>
  );
}
