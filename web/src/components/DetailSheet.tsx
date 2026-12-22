import { Bookmark, BookmarkCheck, CalendarClock, ExternalLink, Gauge, History as HistoryIcon, Layers, Package, Search, ShieldAlert, Swords, Target, Trophy, X } from "lucide-react";
import { useEffect } from "react";
import { cweName } from "../cwe";
import { cvssClass, relTime, safeHref, sourceLabel, wib } from "../format";
import { cveOf, cveRefs, cweUrl, relatedCves } from "../links";
import type { MsfModule } from "../stackCheck";
import type { Item } from "../types";
import type { Affected } from "../versions";
import { AffectedVersions, ExtLink as A, History, Ssvc, Weapons } from "./CveDetails";

interface Props {
  item: Item | null;
  onClose: () => void;
  onToggleBookmark: (item: Item) => void;
  onSearch: (q: string) => void;
  /** Open a bug bounty program by its id. */
  onProgram: (id: string) => void;
}

function Section({ title, icon, children }: { title: string; icon?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="border-t border-slate-800 px-5 py-4">
      <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold tracking-wide text-slate-400 uppercase">
        {icon}
        {title}
      </h3>
      {children}
    </section>
  );
}

const Stat = ({ label, children, hint }: { label: string; children: React.ReactNode; hint?: string }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2" title={hint}>
    <div className="text-[11px] text-slate-500">{label}</div>
    <div className="mt-0.5 text-sm font-semibold text-slate-100">{children}</div>
  </div>
);

/** Entries with something to say about versions; "affected, version unknown" is left out. */
const withVersions = (list: unknown): Affected[] =>
  (Array.isArray(list) ? list : []).filter((a): a is Affected => typeof a?.p === "string" && Array.isArray(a.r) && (a.r.some((r: string) => r !== "*") || !!a.fix?.length));

export function DetailSheet({ item, onClose, onToggleBookmark, onSearch, onProgram }: Props) {
  useEffect(() => {
    if (!item) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [item, onClose]);

  if (!item) return null;
  const x = item.extra ?? {};
  const cve = cveOf(item);
  const related = relatedCves(item).filter((c) => c !== cve || !item.id.startsWith("cve:"));
  const kev = x.kev as { due_date?: string; action?: string; vendor?: string; product?: string; date_added?: string } | undefined;
  const msf = (Array.isArray(x.metasploit) ? x.metasploit : []).filter((m): m is MsfModule & { name?: string } => typeof m?.path === "string");
  const hasNuclei = item.tags.includes("nuclei-template") || typeof x.nuclei === "string";
  const hasMsf = msf.length > 0 || item.tags.includes("metasploit");
  const products: string[] = Array.isArray(x.products) ? x.products : [];
  const packages: string[] = Array.isArray(x.packages) ? x.packages : [];
  const cwes: string[] = Array.isArray(x.cwes) ? x.cwes : item.tags.filter((t) => /^cwe-\d+$/.test(t)).map((t) => t.toUpperCase());
  const refs = [...new Set<string>((Array.isArray(x.refs) ? x.refs : []).filter((r: unknown) => typeof r === "string" && safeHref(r)))];
  const time = item.published_at ?? item.fetched_at;
  const isVuln = item.category === "cve";
  const affected = [...withVersions(x.pkg), ...withVersions(x.affected)];
  const events = item.events ?? [];
  const known = item.source !== "kb"; // opened by CVE number: not (yet) an item of the feed

  return (
    <div className="fixed inset-0 z-40 flex items-end bg-black/60 backdrop-blur-sm sm:items-stretch sm:justify-end" onClick={onClose}>
      <aside
        role="dialog"
        aria-label="Detail item"
        className="flex max-h-[90dvh] w-full flex-col rounded-t-2xl border-t border-slate-800 bg-[#0d1526] sm:h-full sm:max-h-none sm:max-w-xl sm:rounded-none sm:border-t-0 sm:border-l"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-start gap-3 px-5 pt-4 pb-3">
          <div className="min-w-0 flex-1">
            <p className="text-xs text-slate-400">
              {sourceLabel(item.source)}
              {known && <> · <time dateTime={time} title={wib(time)}>{relTime(time)}</time></>}
              {cve && <span className="ml-2 font-mono text-slate-300">{cve}</span>}
            </p>
            <h2 className="mt-1 text-base leading-snug font-semibold text-slate-100">{item.title}</h2>
          </div>
          {known && (
            <button
              onClick={() => onToggleBookmark(item)}
              className={`rounded-md p-1.5 hover:bg-slate-800 ${item.bookmarked_at ? "text-amber-300" : "text-slate-400"}`}
              aria-label={item.bookmarked_at ? "Hapus bookmark" : "Bookmark"}
            >
              {item.bookmarked_at ? <BookmarkCheck className="size-5" /> : <Bookmark className="size-5" />}
            </button>
          )}
          <button onClick={onClose} className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800" aria-label="Tutup">
            <X className="size-5" />
          </button>
        </header>

        <div className="scrollbar-hover flex-1 overflow-y-auto pb-6">
          {isVuln && (
            <div className="grid grid-cols-2 gap-2 px-5 pb-4 sm:grid-cols-4">
              <Stat label="CVSS" hint={typeof x.vector === "string" ? x.vector : undefined}>
                {item.cvss != null ? (
                  <span className={`rounded px-1.5 font-mono ${cvssClass(item.cvss)}`}>{item.cvss.toFixed(1)}</span>
                ) : (
                  "—"
                )}
                {item.severity && <span className="ml-1.5 text-xs font-normal text-slate-400 capitalize">{item.severity}</span>}
              </Stat>
              <Stat label="EPSS (30 hari)" hint="Probabilitas dieksploitasi dalam 30 hari (FIRST.org)">
                {item.epss != null ? `${(item.epss * 100).toFixed(item.epss < 0.1 ? 1 : 0)}%` : "—"}
              </Stat>
              <Stat label="CISA KEV">{item.in_kev ? <span className="text-red-300">Ya</span> : "Tidak"}</Stat>
              <Stat label="Exploit publik">
                {item.has_exploit ? <span className="text-fuchsia-300">Ada</span> : x.ssvc?.e === "poc" ? <span className="text-fuchsia-300">PoC</span> : hasNuclei ? <span className="text-sky-300">Template deteksi</span> : "Belum"}
              </Stat>
            </div>
          )}

          {item.summary && <p className="px-5 pb-4 text-sm leading-relaxed whitespace-pre-line text-slate-300">{item.summary}</p>}

          <div className="flex flex-wrap gap-2 px-5 pb-4">
            {safeHref(item.url) && (
              <a
                href={safeHref(item.url)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-cyan-500"
              >
                Buka sumber <ExternalLink className="size-3.5" />
              </a>
            )}
            {cve &&
              cveRefs(cve).map((r) => (
                <a
                  key={r.label}
                  href={r.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-sm text-slate-300 hover:bg-slate-800"
                >
                  {r.label} <ExternalLink className="size-3" />
                </a>
              ))}
            {typeof x.pid === "string" && (
              <button onClick={() => onProgram(x.pid)} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-sm text-slate-300 hover:bg-slate-800">
                <Trophy className="size-3.5" /> Lihat program dan semua target
              </button>
            )}
          </div>

          {events.length > 0 && (
            <Section title="Riwayat" icon={<HistoryIcon className="size-3.5" />}>
              <History events={events} published={item.published_at} />
            </Section>
          )}

          {kev && (
            <Section title="CISA KEV" icon={<CalendarClock className="size-3.5" />}>
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                {kev.vendor && (
                  <>
                    <dt className="text-slate-500">Produk</dt>
                    <dd className="text-slate-200">
                      {kev.vendor} {kev.product}
                    </dd>
                  </>
                )}
                {kev.date_added && (
                  <>
                    <dt className="text-slate-500">Masuk KEV</dt>
                    <dd className="text-slate-200">{kev.date_added}</dd>
                  </>
                )}
                {kev.due_date && (
                  <>
                    <dt className="text-slate-500">Tenggat (FCEB)</dt>
                    <dd className="text-slate-200">{kev.due_date}</dd>
                  </>
                )}
                {kev.action && (
                  <>
                    <dt className="text-slate-500">Tindakan</dt>
                    <dd className="text-slate-300">{kev.action}</dd>
                  </>
                )}
              </dl>
            </Section>
          )}

          {(hasMsf || hasNuclei || item.has_exploit) && (
            <Section title="Exploit dan deteksi" icon={<Swords className="size-3.5" />}>
              <Weapons cve={cve} msf={msf} nuclei={hasNuclei ? x.nuclei ?? true : null} edb={[]} />
              {!msf.length && hasMsf && (
                <p className="text-sm">
                  <span className="rounded bg-fuchsia-500/20 px-1.5 text-[11px] text-fuchsia-300">Metasploit</span>{" "}
                  <A href={cve ? `https://www.rapid7.com/db/?q=${encodeURIComponent(cve)}&type=metasploit` : null}>Cari modul di Rapid7 DB</A>
                </p>
              )}
              {item.has_exploit && !hasMsf && (
                <p className={`text-sm text-slate-300 ${hasNuclei ? "mt-3" : ""}`}>Exploit publik tercatat. Lihat tautan Exploit-DB dan PoC di GitHub di atas.</p>
              )}
            </Section>
          )}

          {affected.length > 0 && (
            <Section title="Versi rentan dan perbaikannya" icon={<Package className="size-3.5" />}>
              <AffectedVersions entries={affected} />
            </Section>
          )}

          {x.ssvc && (
            <Section title="Penilaian CISA (SSVC)" icon={<Gauge className="size-3.5" />}>
              <Ssvc e={x.ssvc.e} a={x.ssvc.a} i={x.ssvc.i} />
            </Section>
          )}

          {(products.length > 0 || packages.length > 0 || cwes.length > 0) && (
            <Section title="Produk dan kelas bug" icon={<Target className="size-3.5" />}>
              <div className="flex flex-wrap gap-1.5 text-xs">
                {[...products, ...packages].map((p) => (
                  <button key={p} onClick={() => onSearch(p)} className="rounded-md bg-slate-800 px-1.5 py-0.5 text-slate-300 hover:text-white" title={`Cari "${p}"`}>
                    {p}
                  </button>
                ))}
                {cwes.map((c) => (
                  <a key={c} href={cweUrl(c) ?? undefined} target="_blank" rel="noopener noreferrer" className="rounded-md bg-amber-500/10 px-1.5 py-0.5 text-amber-300 hover:underline">
                    {c}
                    {cweName(c) && ` ${cweName(c)}`}
                  </a>
                ))}
              </div>
            </Section>
          )}

          {related.length > 0 && (
            <Section title="CVE terkait" icon={<ShieldAlert className="size-3.5" />}>
              <div className="flex flex-wrap gap-1.5">
                {related.map((c) => (
                  <button key={c} onClick={() => onSearch(c)} className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-200 hover:bg-slate-700">
                    <Search className="size-3" /> {c}
                  </button>
                ))}
              </div>
            </Section>
          )}

          {!!item.related?.length && (
            <Section title={`Diberitakan juga oleh (${item.related.length})`} icon={<Layers className="size-3.5" />}>
              <ul className="space-y-1.5 text-sm">
                {item.related.map((r) => (
                  <li key={r.id}>
                    <span className="mr-1.5 text-xs font-medium text-slate-400">{sourceLabel(r.source)}</span>
                    <A href={r.url}>{r.title}</A>
                    {r.published_at && <span className="ml-1.5 text-xs text-slate-500">· {relTime(r.published_at)}</span>}
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {refs.length > 0 && (
            <Section title="Referensi">
              <ul className="space-y-1 text-sm break-all">
                {refs.map((r) => (
                  <li key={r}>
                    <A href={r}>{r}</A>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {item.tags.length > 0 && (
            <Section title="Tag">
              <p className="flex flex-wrap gap-1 text-xs text-slate-400">
                {item.tags.map((t) => (
                  <span key={t} className="rounded-md bg-slate-800/80 px-1.5 py-0.5">
                    #{t}
                  </span>
                ))}
              </p>
            </Section>
          )}
        </div>
      </aside>
    </div>
  );
}
