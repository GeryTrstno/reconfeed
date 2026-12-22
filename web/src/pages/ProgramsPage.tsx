// Bug bounty programs of four platforms: find one worth the time, follow it, take its targets along.
import { Asterisk, ChevronDown, ExternalLink, Globe, Loader2, Search, Smartphone, Star } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { CopyButton, PageTitle, Pill } from "../components/ui";
import { relTime, safeHref, sourceLabel, wib } from "../format";
import { DEFAULT_PROGRAM_FILTERS, filterPrograms, isMobileTarget, isWildcard, reward, rootDomains, type ProgramFilters } from "../programs";
import type { Page } from "../route";
import type { Item, Program, ProgramDetail } from "../types";

const PLATFORMS = ["hackerone", "bugcrowd", "intigriti", "yeswehack"];
const ASSET: Record<string, string> = { web: "Web", mobile: "Mobile", network: "Jaringan", "source-code": "Source code", hardware: "Hardware", ai: "AI", web3: "Web3" };
const PAGE = 60;

type TargetKind = "all" | "wildcard" | "mobile";

function Details({ program, onDetail }: { program: Program; onDetail: (item: Item) => void }) {
  const [detail, setDetail] = useState<ProgramDetail | null>(null);
  const [error, setError] = useState(false);
  const [kind, setKind] = useState<TargetKind>("all");
  useEffect(() => {
    let on = true;
    api.program(program.id).then((d) => on && setDetail(d), () => on && setError(true));
    return () => {
      on = false;
    };
  }, [program.id]);
  if (error) return <p className="px-4 pb-4 text-sm text-red-300">Detail program gagal dimuat.</p>;
  if (!detail) return <Loader2 className="mx-auto mb-4 size-5 animate-spin text-slate-500" aria-label="Memuat" />;

  const wildcards = detail.targets.filter(isWildcard);
  const mobile = detail.targets.filter(isMobileTarget);
  const list = kind === "wildcard" ? wildcards : kind === "mobile" ? mobile : detail.targets;
  const roots = rootDomains(wildcards);
  return (
    <div className="grid gap-5 border-t border-slate-800 px-4 py-4 lg:grid-cols-[minmax(0,1fr)_320px]">
      <section className="min-w-0">
        <div className="mb-2.5 flex flex-wrap items-center gap-2">
          <Pill on={kind === "all"} onClick={() => setKind("all")}>Semua target ({detail.targets.length})</Pill>
          {wildcards.length > 0 && <Pill on={kind === "wildcard"} onClick={() => setKind("wildcard")}>Wildcard ({wildcards.length})</Pill>}
          {mobile.length > 0 && <Pill on={kind === "mobile"} onClick={() => setKind("mobile")}>Aplikasi mobile ({mobile.length})</Pill>}
          {list.length > 0 && (
            <span className="ml-auto flex flex-wrap gap-x-4 gap-y-1 text-xs text-cyan-300">
              {roots.length > 0 && (
                <CopyButton text={`${roots.join("\n")}\n`} label="Domain di balik wildcard, satu per baris, misalnya untuk subfinder -dL" className="hover:text-cyan-200">
                  {`Salin ${roots.length} domain root`}
                </CopyButton>
              )}
              <CopyButton text={() => `${list.map(([t]) => t).join("\n")}\n`} label="Daftar target, satu per baris" className="hover:text-cyan-200">
                {`Salin ${list.length} target`}
              </CopyButton>
            </span>
          )}
        </div>
        {list.length ? (
          <ul className="max-h-80 overflow-y-auto rounded-lg border border-slate-800 bg-black/20 py-1.5 font-mono text-xs">
            {list.map(([target, tag], i) => (
              <li key={`${target}${i}`} className="flex items-baseline gap-3 px-3 py-0.5">
                <span className="min-w-0 break-all text-slate-200">{target}</span>
                {tag && <span className="ml-auto shrink-0 font-sans text-[11px] text-slate-500">{ASSET[tag] ?? tag}</span>}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-500">Program ini tidak mencantumkan targetnya di data publik.</p>
        )}
        {program.targets > detail.targets.length && (
          <p className="mt-2 text-xs text-amber-200/80">Demo hanya memuat {detail.targets.length} dari {program.targets} target program ini.</p>
        )}
        <p className="mt-2 text-xs text-slate-500">Baca aturan dan pengecualian di halaman programnya sebelum mulai mengetes.</p>
      </section>
      <section>
        <h4 className="mb-2 text-xs font-semibold tracking-wide text-slate-400 uppercase">Perubahan scope</h4>
        {detail.activity.length ? (
          <ul className="space-y-1.5">
            {detail.activity.map((it) => (
              <li key={it.id}>
                <button onClick={() => onDetail(it)} className="block w-full rounded-lg border border-slate-800 px-3 py-2 text-left text-sm text-slate-200 hover:border-slate-600">
                  {it.extra.kind === "new" ? "Program baru" : [it.extra.added_count && `+${it.extra.added_count} target`, it.extra.removed_count && `-${it.extra.removed_count} target`].filter(Boolean).join(", ") || it.title}
                  {it.tags.includes("wildcard-added") && <span className="ml-1.5 text-xs text-emerald-300">wildcard baru</span>}
                  {it.tags.includes("mobile-added") && <span className="ml-1.5 text-xs text-emerald-300">aplikasi baru</span>}
                  <span className="block text-xs text-slate-500">{relTime(it.published_at ?? it.fetched_at)}</span>
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-500">Belum ada perubahan sejak {wib(program.first_seen, false)}.</p>
        )}
      </section>
    </div>
  );
}

interface Props {
  /** Program that is open. */
  id: string;
  go: (page: Page, id?: string) => void;
  onDetail: (item: Item) => void;
}

export default function ProgramsPage({ id, go, onDetail }: Props) {
  const [programs, setPrograms] = useState<Program[] | null>(null);
  const [followed, setFollowed] = useState<ReadonlySet<string>>(new Set());
  const [error, setError] = useState(false);
  const [f, setF] = useState<ProgramFilters>(DEFAULT_PROGRAM_FILTERS);
  const [limit, setLimit] = useState(PAGE);
  // Opened by a link from elsewhere, not by a click in the list: comes first, until the filters change.
  const clicked = useRef("");
  const [linked, setLinked] = useState(id);
  const patch = (p: Partial<ProgramFilters>) => {
    setLinked("");
    setF((x) => ({ ...x, ...p }));
    setLimit(PAGE);
  };
  useEffect(() => {
    api.programs().then(
      (r) => {
        setPrograms(r.programs);
        setFollowed(new Set(r.followed));
      },
      () => setError(true),
    );
  }, []);

  useEffect(() => {
    if (id && id !== clicked.current) setLinked(id);
  }, [id]);
  const toggleOpen = (p: Program) => {
    clicked.current = p.id;
    go("programs", p.id === id ? "" : p.id);
  };
  const list = useMemo(() => {
    const found = filterPrograms(programs ?? [], f, followed);
    const first = programs?.find((p) => p.id === linked);
    return first ? [first, ...found.filter((p) => p !== first)] : found;
  }, [programs, f, followed, linked]);

  const toggleFollow = (p: Program) => {
    const on = !followed.has(p.id);
    const change = (add: boolean) =>
      setFollowed((x) => {
        const next = new Set(x);
        if (add) next.add(p.id);
        else next.delete(p.id);
        return next;
      });
    change(on);
    api.follow(p.id, on).catch(() => change(!on));
  };

  return (
    <>
      <PageTitle title="Program Bounty">
        Program publik di HackerOne, Bugcrowd, Intigriti, dan YesWeHack. Kalau scope program yang kamu ikuti berubah, itemnya ditandai di feed, masuk filter Watchlist, dan
        dikabari lewat Telegram.
      </PageTitle>

      <div className="flex flex-wrap items-center gap-2">
        <label className="relative block min-w-0 flex-1 basis-60 sm:max-w-sm">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={f.q}
            onChange={(e) => patch({ q: e.target.value })}
            placeholder="Cari program"
            aria-label="Cari program"
            className="w-full rounded-lg border border-slate-700 bg-slate-900/80 py-2 pr-3 pl-9 text-sm outline-none placeholder:text-slate-500 focus:border-cyan-500"
          />
        </label>
        <select
          value={f.sort}
          onChange={(e) => patch({ sort: e.target.value as ProgramFilters["sort"] })}
          aria-label="Urutan"
          className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-2 text-sm"
        >
          <option value="changed">Terakhir berubah</option>
          <option value="reward">Bounty terbesar</option>
          <option value="targets">Target terbanyak</option>
          <option value="name">Nama</option>
        </select>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Pill on={f.followed} onClick={() => patch({ followed: !f.followed })}>★ Diikuti ({followed.size})</Pill>
        <Pill on={f.paid} onClick={() => patch({ paid: !f.paid })}>Ada bounty</Pill>
        <Pill on={f.wildcard} onClick={() => patch({ wildcard: !f.wildcard })}>Ada wildcard</Pill>
        <Pill on={f.mobile} onClick={() => patch({ mobile: !f.mobile })}>Ada aplikasi mobile</Pill>
        <span className="mx-1 hidden h-4 w-px bg-slate-700 sm:block" />
        {PLATFORMS.map((p) => (
          <Pill key={p} on={f.platforms.includes(p)} onClick={() => patch({ platforms: f.platforms.includes(p) ? f.platforms.filter((x) => x !== p) : [...f.platforms, p] })}>
            {sourceLabel(p)}
          </Pill>
        ))}
        {programs && <span className="ml-auto text-xs text-slate-500">{list.length} program</span>}
      </div>

      {error && <p className="mt-4 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-300">Daftar program gagal dimuat. Muat ulang halaman untuk mencoba lagi.</p>}
      {!programs && !error && <Loader2 className="mx-auto my-16 size-6 animate-spin text-slate-500" aria-label="Memuat" />}

      <ul className="mt-4 space-y-2">
        {list.slice(0, limit).map((p) => {
          const open = p.id === id;
          const on = followed.has(p.id);
          return (
            <li key={p.id} className={`rounded-xl border bg-slate-900/50 ${open ? "border-slate-600" : on ? "border-cyan-500/30" : "border-slate-800"}`}>
              <div className="flex items-center gap-1 pr-3">
                <button
                  onClick={() => toggleFollow(p)}
                  aria-pressed={on}
                  aria-label={on ? `Berhenti mengikuti ${p.name}` : `Ikuti ${p.name}`}
                  title={on ? "Berhenti mengikuti" : "Ikuti program ini"}
                  className={`self-stretch px-3 ${on ? "text-cyan-300" : "text-slate-600 hover:text-slate-300"}`}
                >
                  <Star className="size-4.5" fill={on ? "currentColor" : "none"} />
                </button>
                <button onClick={() => toggleOpen(p)} aria-expanded={open} className="grid min-w-0 flex-1 gap-x-4 gap-y-1 py-3 text-left sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center">
                  <span className="min-w-0">
                    <span className="block truncate text-sm font-medium text-slate-100">{p.name}</span>
                    <span className="mt-0.5 block text-xs text-slate-500">
                      {sourceLabel(p.platform)}
                      {p.changed_at && ` · berubah ${relTime(p.changed_at)}`}
                    </span>
                  </span>
                  <span className="flex flex-wrap items-center gap-1.5 text-xs">
                    {p.wildcards > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300" title={`${p.wildcards} target wildcard`}>
                        <Asterisk className="size-3" aria-hidden />{p.wildcards} wildcard
                      </span>
                    )}
                    {p.assets.includes("mobile") && (
                      <span className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-1.5 py-0.5 text-slate-300">
                        <Smartphone className="size-3" aria-hidden />Mobile
                      </span>
                    )}
                    {p.targets > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-1.5 py-0.5 text-slate-300">
                        <Globe className="size-3" aria-hidden />{p.targets} target
                      </span>
                    )}
                    <span className={`min-w-24 rounded-md px-1.5 py-0.5 text-center font-medium ${p.bounty ? "bg-amber-500/15 text-amber-300" : "bg-slate-800 text-slate-400"}`}>{reward(p)}</span>
                  </span>
                </button>
                <a href={safeHref(p.url)} target="_blank" rel="noopener noreferrer" aria-label={`Buka ${p.name} di ${sourceLabel(p.platform)}`} title="Buka halaman program" className="rounded-md p-1.5 text-slate-500 hover:bg-slate-800 hover:text-slate-200">
                  <ExternalLink className="size-4" />
                </a>
                <ChevronDown className={`hidden size-4 text-slate-600 transition sm:block ${open ? "rotate-180" : ""}`} aria-hidden />
              </div>
              {open && <Details program={p} onDetail={onDetail} />}
            </li>
          );
        })}
      </ul>
      {programs && !list.length && <p className="py-16 text-center text-sm text-slate-500">Tidak ada program yang cocok dengan filter ini.</p>}
      {list.length > limit && (
        <button onClick={() => setLimit(limit + 200)} className="mt-3 w-full rounded-lg border border-slate-800 py-2.5 text-sm text-slate-300 hover:bg-slate-900">
          Muat lebih banyak
        </button>
      )}
    </>
  );
}
