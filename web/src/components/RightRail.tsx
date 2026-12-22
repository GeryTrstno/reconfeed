import { ArrowRight, Bug, CalendarDays, ChevronsUp, Flag, ShieldAlert, Star } from "lucide-react";
import type { ReactNode } from "react";
import { eventLabel, headlineEvent } from "../events";
import { bountyLabel, cvssClass, relTime, safeHref, sourceLabel, wib } from "../format";
import type { Filters, Highlights, Item } from "../types";

function Panel({ icon, title, tone, onMore, children }: { icon: ReactNode; title: string; tone: string; onMore?: () => void; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/40">
      <header className="flex items-center gap-2 border-b border-slate-800/80 px-4 py-2.5">
        <span className={tone}>{icon}</span>
        <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
        {onMore && (
          <button onClick={onMore} className="ml-auto inline-flex items-center gap-1 text-xs text-slate-500 hover:text-cyan-300">
            Semua <ArrowRight className="size-3" />
          </button>
        )}
      </header>
      <ul className="divide-y divide-slate-800/70">{children}</ul>
    </section>
  );
}

function Empty({ text }: { text: string }) {
  return <li className="px-4 py-3 text-xs text-slate-500">{text}</li>;
}

function Row({ item, meta, onOpen }: { item: Item; meta: ReactNode; onOpen: (i: Item) => void }) {
  return (
    <li>
      <a
        href={safeHref(item.url)}
        target="_blank"
        rel="noopener noreferrer"
        onClick={() => onOpen(item)}
        className="block px-4 py-2.5 transition hover:bg-slate-800/40"
      >
        <p className="line-clamp-2 text-[13px] leading-snug font-medium text-slate-200">{item.title}</p>
        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">{meta}</div>
      </a>
    </li>
  );
}

function daysUntil(iso: string | null): string {
  if (!iso) return "";
  const d = Math.round((new Date(iso).getTime() - Date.now()) / 86_400_000);
  return d <= 0 ? "hari ini" : d === 1 ? "besok" : `${d} hari lagi`;
}

interface Props {
  data: Highlights | null;
  update: (p: Partial<Filters>) => void;
  onOpen: (i: Item) => void;
  onDetail: (i: Item) => void;
}

export function RightRail({ data, update, onOpen, onDetail }: Props) {
  if (!data) return null;
  return (
    <aside className="scrollbar-hover sticky top-[84px] hidden max-h-[calc(100dvh-100px)] space-y-4 overflow-y-auto pr-1 pb-6 xl:block">
      <Panel
        icon={<ShieldAlert className="size-4" />}
        title="CVE kritis · 3 hari"
        tone="text-red-400"
        onMore={() => update({ tab: "cve", critical: true, sort: "priority" })}
      >
        {data.critical.length === 0 && <Empty text="Tidak ada CVE kritis baru." />}
        {data.critical.map((it) => (
          <Row
            key={it.id}
            item={it}
            onOpen={onOpen}
            meta={
              <>
                {it.cvss != null && <span className={`rounded px-1 font-mono font-semibold ${cvssClass(it.cvss)}`}>{it.cvss.toFixed(1)}</span>}
                {it.in_kev && <span className="rounded bg-red-600/80 px-1 font-semibold text-white">KEV</span>}
                {it.has_exploit && <span className="rounded bg-fuchsia-500/20 px-1 text-fuchsia-300">exploit</span>}
                <span>{sourceLabel(it.source)}</span>
              </>
            }
          />
        ))}
      </Panel>

      {!!data.escalated?.length && (
        <Panel
          icon={<ChevronsUp className="size-4" />}
          title="Eskalasi CVE · 7 hari"
          tone="text-amber-400"
          onMore={() => update({ tab: "cve", escalated: true, sort: "recent" })}
        >
          {data.escalated.map((it) => {
            const e = headlineEvent(it.events ?? []);
            return (
              <li key={it.id}>
                {/* The panel has the history, the source page does not. */}
                <button onClick={() => onDetail(it)} className="block w-full px-4 py-2.5 text-left transition hover:bg-slate-800/40">
                  <span className="line-clamp-2 text-[13px] leading-snug font-medium text-slate-200">{it.title}</span>
                  <span className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                    {e && <span className="rounded bg-amber-500/20 px-1 font-semibold text-amber-200">{eventLabel(e.kind)}</span>}
                    {e && <span>{relTime(e.at)}</span>}
                    {it.cvss != null && <span className={`rounded px-1 font-mono font-semibold ${cvssClass(it.cvss)}`}>{it.cvss.toFixed(1)}</span>}
                  </span>
                </button>
              </li>
            );
          })}
        </Panel>
      )}

      <Panel icon={<Flag className="size-4" />} title="CTF terdekat" tone="text-emerald-400" onMore={() => update({ tab: "event" })}>
        {data.events.length === 0 && <Empty text="Belum ada event terjadwal." />}
        {data.events.map((it) => (
          <Row
            key={it.id}
            item={it}
            onOpen={onOpen}
            meta={
              <>
                <CalendarDays className="size-3" />
                <span>{wib(it.event_start)} WIB</span>
                <span className="rounded bg-emerald-500/15 px-1 text-emerald-300">{daysUntil(it.event_start)}</span>
                {it.extra.duration_h != null && <span>{it.extra.duration_h} jam</span>}
                <span>{it.extra.onsite ? "Onsite" : "Online"}</span>
              </>
            }
          />
        ))}
      </Panel>

      {data.bounty && data.bounty.length > 0 && (
        <Panel icon={<Bug className="size-4" />} title="Bug bounty · 7 hari" tone="text-emerald-400" onMore={() => update({ tab: "bounty" })}>
          {data.bounty.map((it) => (
            <Row
              key={it.id}
              item={it}
              onOpen={onOpen}
              meta={
                <>
                  {it.is_followed && <span className="rounded bg-cyan-500/15 px-1 text-cyan-300">★ Diikuti</span>}
                  <span className="rounded bg-emerald-500/15 px-1 text-emerald-300">{it.extra.kind === "new" ? "Program baru" : "Scope berubah"}</span>
                  <span>{bountyLabel(it.extra)}</span>
                  <span>{sourceLabel(it.source)}</span>
                  <span>{relTime(it.published_at)}</span>
                </>
              }
            />
          ))}
        </Panel>
      )}

      <Panel icon={<Star className="size-4" />} title="Watchlist" tone="text-cyan-400" onMore={() => update({ watch: true, sort: "priority" })}>
        {data.watch.length === 0 && <Empty text="Belum ada item yang cocok dengan watchlist." />}
        {data.watch.map((it) => (
          <Row
            key={it.id}
            item={it}
            onOpen={onOpen}
            meta={
              <>
                {it.watch_hits.slice(0, 3).map((w) => (
                  <span key={w} className="rounded bg-cyan-500/15 px-1 text-cyan-300">★ {w}</span>
                ))}
                <span>{sourceLabel(it.source)}</span>
              </>
            }
          />
        ))}
      </Panel>
    </aside>
  );
}
