import { Bookmark, BookmarkCheck, Briefcase, Bug, CalendarDays, Check, ChevronsUp, ExternalLink, Flag, Layers, Newspaper, PanelRightOpen, ShieldAlert, TrendingUp, Undo2 } from "lucide-react";
import { cweName } from "../cwe";
import { eventDetail, eventLabel, headlineEvent } from "../events";
import { bountyLabel, cvssClass, relTime, safeHref, sourceLabel, wib } from "../format";
import type { Item } from "../types";

interface Props {
  item: Item;
  onOpen: (item: Item) => void;
  onToggleRead: (item: Item) => void;
  onToggleBookmark: (item: Item) => void;
  onTag: (tag: string) => void;
  onDetail: (item: Item) => void;
  /** Keyboard cursor is on this card (j/k). */
  selected?: boolean;
  /** Arrived since the previous visit. */
  isNew?: boolean;
}

const ICON = { cve: ShieldAlert, news: Newspaper, event: Flag, biz: TrendingUp, bounty: Bug, job: Briefcase } as const;
const HIDDEN_TAGS = new Set(["critical", "kev", "exploit-available", "new-program", "scope-update", "scope-added", "metasploit", "nuclei-template", "wildcard-added", "mobile-added"]);
const badge = "rounded-md px-1.5 py-0.5";

export function ItemCard({ item, onOpen, onToggleRead, onToggleBookmark, onTag, onDetail, selected, isNew }: Props) {
  const Icon = ICON[item.category] ?? Newspaper;
  const read = !!item.read_at;
  const time = item.category === "event" ? null : item.published_at ?? item.fetched_at;
  // Why an older CVE is at the top again.
  const escalation = headlineEvent(item.events ?? []);
  const ssvc = item.extra.ssvc?.e;

  return (
    <article
      data-item-id={item.id}
      onClick={(e) => {
        // A click on the card body (not on a link or button) opens the detail panel.
        if (!(e.target as HTMLElement).closest("a, button")) onDetail(item);
      }}
      className={`group relative cursor-pointer rounded-xl border p-4 transition ${selected ? "ring-2 ring-cyan-400/70" : ""} ${
        item.is_critical
          ? "border-red-500/40 bg-red-950/20"
          : item.watch_hits.length || item.is_followed
            ? "border-cyan-500/30 bg-cyan-950/10"
            : "border-slate-800 bg-slate-900/50"
      } ${read ? "opacity-60" : ""}`}
    >
      <header className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400">
        <Icon className="size-3.5 shrink-0" aria-hidden />
        <span className="font-medium text-slate-300">{sourceLabel(item.source)}</span>
        {time && <time dateTime={time} title={wib(time)}>· {escalation && "terbit "}{relTime(time)}</time>}
        {item.lang === "id" && <span className="rounded bg-slate-800 px-1.5 py-px">ID</span>}
        {!read && <span className="size-1.5 rounded-full bg-cyan-400" aria-label="belum dibaca" />}
        {isNew && <span className="rounded bg-cyan-500/20 px-1.5 py-px text-[10px] font-semibold tracking-wide text-cyan-200">BARU</span>}
      </header>

      {escalation && (
        <p className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-amber-200/80">
          <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/20 px-1.5 py-0.5 font-semibold text-amber-200">
            <ChevronsUp className="size-3.5" aria-hidden />
            {eventLabel(escalation.kind)}
          </span>
          <time dateTime={escalation.at} title={wib(escalation.at)}>{relTime(escalation.at)}</time>
          {eventDetail(escalation) && <span>· {eventDetail(escalation)}</span>}
        </p>
      )}

      <h3 className="text-[15px] leading-snug font-semibold text-slate-100">
        <a
          href={safeHref(item.url)}
          target="_blank"
          rel="noopener noreferrer"
          onClick={() => onOpen(item)}
          className="hover:text-cyan-300 hover:underline"
        >
          {item.title}
          <ExternalLink className="ml-1 inline size-3 opacity-0 transition group-hover:opacity-60" aria-hidden />
        </a>
      </h3>

      {item.category === "event" && (
        <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-300">
          <span className="inline-flex items-center gap-1">
            <CalendarDays className="size-3.5" aria-hidden />
            {wib(item.event_start)} WIB
          </span>
          {item.extra.duration_h != null && <span>{item.extra.duration_h} jam</span>}
          {item.extra.format && <span>{item.extra.format}</span>}
          {item.extra.weight > 0 && <span>bobot {item.extra.weight}</span>}
          <span>{item.extra.onsite ? `Onsite${item.extra.location ? ` · ${item.extra.location}` : ""}` : "Online"}</span>
        </p>
      )}

      {item.summary && <p className="mt-1.5 line-clamp-3 text-sm text-slate-400">{item.summary}</p>}

      {!!item.related?.length && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs" aria-label="Diberitakan juga oleh">
          <span className="inline-flex items-center gap-1 rounded-md bg-violet-500/15 px-1.5 py-0.5 font-medium text-violet-300" title="Berita yang sama dari outlet lain">
            <Layers className="size-3" aria-hidden />+{item.related.length} sumber
          </span>
          {item.related.slice(0, 4).map((r) => (
            <a
              key={r.id}
              href={safeHref(r.url)}
              target="_blank"
              rel="noopener noreferrer"
              title={r.title}
              className="rounded-md bg-slate-800/80 px-1.5 py-0.5 text-slate-300 hover:text-cyan-300"
            >
              {sourceLabel(r.source)}
            </a>
          ))}
          {item.related.length > 4 && <span className="text-slate-500">+{item.related.length - 4} lagi</span>}
        </div>
      )}

      {item.category === "bounty" && Array.isArray(item.extra.added) && item.extra.added.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1" aria-label="Target baru">
          {item.extra.added.slice(0, 8).map((t: string) => (
            <code key={t} className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">+ {t}</code>
          ))}
          {item.extra.added_count > 8 && <span className="px-1 text-[11px] text-slate-500">+{item.extra.added_count - 8} lagi</span>}
        </div>
      )}

      <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-xs">
        {item.cvss != null && (
          <span className={`rounded-md px-1.5 py-0.5 font-mono font-semibold ${cvssClass(item.cvss)}`}>CVSS {item.cvss.toFixed(1)}</span>
        )}
        {item.in_kev && <span className="rounded-md bg-red-600/80 px-1.5 py-0.5 font-semibold text-white">KEV</span>}
        {ssvc === "active" && !item.in_kev && (
          <span className={`${badge} bg-red-500/20 font-semibold text-red-200`} title="Menurut penilaian SSVC dari CISA">Dieksploitasi aktif</span>
        )}
        {item.has_exploit && (
          <span className="rounded-md bg-fuchsia-500/20 px-1.5 py-0.5 font-medium text-fuchsia-300">Exploit publik</span>
        )}
        {ssvc === "poc" && !item.has_exploit && (
          <span className={`${badge} bg-fuchsia-500/10 text-fuchsia-300`} title="Menurut penilaian SSVC dari CISA">PoC publik</span>
        )}
        {item.tags.includes("metasploit") && (
          <span className="rounded-md bg-fuchsia-500/10 px-1.5 py-0.5 text-fuchsia-300" title="Ada modul Metasploit">Metasploit</span>
        )}
        {item.tags.includes("nuclei-template") && (
          <span className="rounded-md bg-sky-500/15 px-1.5 py-0.5 text-sky-300" title="Ada template deteksi nuclei">nuclei</span>
        )}
        {item.epss != null && item.epss >= 0.01 && (
          <span className="rounded-md bg-slate-800 px-1.5 py-0.5 text-slate-300" title="Probabilitas dieksploitasi 30 hari (EPSS)">
            EPSS {(item.epss * 100).toFixed(item.epss < 0.1 ? 1 : 0)}%
          </span>
        )}
        {item.category === "bounty" && item.extra.kind && (
          <>
            {item.extra.kind === "new" ? (
              <span className={`${badge} bg-emerald-500/20 font-semibold text-emerald-300`}>Program baru</span>
            ) : (
              <span className={`${badge} bg-sky-500/15 font-medium text-sky-300`}>Scope berubah</span>
            )}
            {item.is_followed && <span className={`${badge} bg-cyan-500/15 font-medium text-cyan-300`}>★ Diikuti</span>}
            {item.tags.includes("wildcard-added") && <span className={`${badge} bg-emerald-500/20 font-semibold text-emerald-300`}>Wildcard baru</span>}
            {item.tags.includes("mobile-added") && <span className={`${badge} bg-emerald-500/20 font-semibold text-emerald-300`}>Aplikasi mobile baru</span>}
            <span className={`${badge} ${item.extra.bounty ? "bg-amber-500/15 text-amber-300" : "bg-slate-800 text-slate-300"}`}>
              {bountyLabel(item.extra)}
            </span>
            {item.extra.targets_in_scope > 0 && <span className={`${badge} bg-slate-800 text-slate-300`}>{item.extra.targets_in_scope} target</span>}
          </>
        )}
        {item.category === "job" && (
          <>
            {item.extra.salary && <span className={`${badge} bg-emerald-500/15 font-medium text-emerald-300`}>{item.extra.salary}</span>}
            {item.extra.location && <span className={`${badge} bg-slate-800 text-slate-300`}>{item.extra.location}</span>}
          </>
        )}
        {item.watch_hits.map((w) => (
          <span key={w} className="rounded-md bg-cyan-500/15 px-1.5 py-0.5 font-medium text-cyan-300">★ {w}</span>
        ))}
        {item.tags
          .filter((t) => !HIDDEN_TAGS.has(t))
          .slice(0, 6)
          .map((t) => (
            <button key={t} onClick={() => onTag(t)} title={cweName(t) ?? undefined} className="rounded-md bg-slate-800/80 px-1.5 py-0.5 text-slate-400 hover:text-slate-100">
              #{t}
            </button>
          ))}
        <div className="ml-auto flex items-center gap-1">
          <button
            onClick={() => onDetail(item)}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Lihat detail"
            title="Lihat detail (Enter)"
          >
            <PanelRightOpen className="size-4" />
          </button>
          <button
            onClick={() => onToggleRead(item)}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label={read ? "Tandai belum dibaca" : "Tandai sudah dibaca"}
            title={read ? "Tandai belum dibaca" : "Tandai sudah dibaca"}
          >
            {read ? <Undo2 className="size-4" /> : <Check className="size-4" />}
          </button>
          <button
            onClick={() => onToggleBookmark(item)}
            className={`rounded-md p-1.5 hover:bg-slate-800 ${item.bookmarked_at ? "text-amber-300" : "text-slate-400 hover:text-slate-100"}`}
            aria-label={item.bookmarked_at ? "Hapus bookmark" : "Bookmark"}
            title={item.bookmarked_at ? "Hapus bookmark" : "Bookmark"}
          >
            {item.bookmarked_at ? <BookmarkCheck className="size-4" /> : <Bookmark className="size-4" />}
          </button>
        </div>
      </div>
    </article>
  );
}
