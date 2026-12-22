// What changed this week: computed twice a day by fetcher/reconfeed/trends.py from the exploit knowledge base.
import { ArrowDown, ArrowUp, Loader2, Minus } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api } from "../api";
import { Columns, RankedBars, Spark } from "../components/Charts";
import { PageTitle } from "../components/ui";
import { cweName } from "../cwe";
import { eventLabel } from "../events";
import { cvssClass, relTime, wib } from "../format";
import { productLabel } from "../products";
import type { Filters, Item, TrendRow, Trends } from "../types";

const day = new Intl.DateTimeFormat("id-ID", { day: "numeric", month: "short", timeZone: "UTC" });
/** "15 Des sampai 21 Des" for the 7-day window that ends on this date. */
function weekLabel(end: string): string {
  const to = new Date(`${end}T00:00:00Z`);
  return `${day.format(new Date(to.getTime() - 6 * 86400_000))} sampai ${day.format(to)}`;
}
const date = (iso: string) => day.format(new Date(`${iso.slice(0, 10)}T00:00:00Z`));
const average = (values: readonly number[]) => values.reduce((a, b) => a + b, 0) / (values.length || 1);

function Card({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/40 p-4">
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      {hint && <p className="mt-0.5 text-xs text-slate-500">{hint}</p>}
      <div className="mt-3">{children}</div>
    </section>
  );
}

/** This week's number against the weeks before, with the half year behind it. */
function Metric({ title, hint, values, t }: { title: string; hint: string; values: number[]; t: Trends }) {
  const now = values.at(-1) ?? 0;
  const base = average(values.slice(-1 - t.baseline, -1));
  const change = base ? Math.round((now / base - 1) * 100) : 0;
  const Icon = change > 0 ? ArrowUp : change < 0 ? ArrowDown : Minus;
  const labels = t.weeks.map(weekLabel);
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/40 p-4">
      <h3 className="text-sm text-slate-400" title={hint}>{title}</h3>
      <p className="mt-1 flex items-baseline gap-2.5">
        <span className="text-3xl font-semibold text-slate-100">{now}</span>
        <span className="inline-flex items-center gap-1 text-xs text-slate-400">
          <Icon className="size-3.5" aria-hidden />
          {change === 0 ? "sama dengan" : `${Math.abs(change)}% ${change > 0 ? "di atas" : "di bawah"}`} rata-rata {t.baseline} minggu ({base.toFixed(base < 10 ? 1 : 0)})
        </span>
      </p>
      <div className="mt-10">
        <Columns values={values} labels={labels} average={base} summary={`${title}: ${now} minggu ini, rata-rata ${base.toFixed(1)} per minggu.`} />
      </div>
      <p className="mt-1.5 flex justify-between text-[11px] text-slate-500">
        <span>{labels[0]}</span>
        <span>minggu ini</span>
      </p>
    </section>
  );
}

function RisingTable({ rows, name, onOpen, first }: { rows: TrendRow[]; name: (r: TrendRow) => ReactNode; onOpen: (r: TrendRow) => void; first: string }) {
  if (!rows.length) return <p className="text-sm text-slate-500">Tidak ada yang menonjol minggu ini.</p>;
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="text-left text-[11px] text-slate-500">
          <th className="pb-1 pl-2 font-normal">{first}</th>
          <th className="hidden pb-1 font-normal sm:table-cell">9 minggu</th>
          <th className="pb-1 text-right font-normal">Minggu ini</th>
          <th className="pr-2 pb-1 text-right font-normal">Biasanya</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.name} onClick={() => onOpen(r)} className="cursor-pointer hover:bg-slate-800/60">
            <td className="max-w-0 rounded-l-md py-1.5 pl-2">
              <button className="block w-full truncate text-left text-slate-200">{name(r)}</button>
            </td>
            <td className="hidden w-24 py-1.5 sm:table-cell"><Spark values={r.weeks} label={`Per minggu: ${r.weeks.join(", ")}`} /></td>
            <td className="w-20 py-1.5 text-right font-medium text-slate-100 tabular-nums">{r.now}</td>
            <td className="w-16 rounded-r-md py-1.5 pr-2 text-right text-slate-500 tabular-nums">{r.avg}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

interface CveRow {
  cve: string;
  title: string;
  cvss: number | null;
}

function CveList<T extends CveRow>({ rows, meta, onCve, known }: { rows: T[]; meta: (r: T) => ReactNode; onCve: (cve: string, known: Partial<Item>) => void; known: (r: T) => Partial<Item> }) {
  const [all, setAll] = useState(false);
  if (!rows.length) return <p className="text-sm text-slate-500">Belum ada.</p>;
  return (
    <>
      <ul className="-mx-2 divide-y divide-slate-800/70">
        {(all ? rows : rows.slice(0, 8)).map((r) => (
          <li key={r.cve}>
            <button onClick={() => onCve(r.cve, { title: r.title, cvss: r.cvss, ...known(r) })} className="block w-full rounded-md px-2 py-2 text-left hover:bg-slate-800/60">
              <span className="flex flex-wrap items-center gap-1.5 text-xs text-slate-400">
                <span className="font-mono text-slate-200">{r.cve}</span>
                {r.cvss != null && <span className={`rounded px-1 font-mono font-semibold ${cvssClass(r.cvss)}`}>{r.cvss.toFixed(1)}</span>}
                {meta(r)}
              </span>
              <span className="mt-0.5 line-clamp-1 block text-sm text-slate-300">{r.title}</span>
            </button>
          </li>
        ))}
      </ul>
      {rows.length > 8 && (
        <button onClick={() => setAll(!all)} className="mt-2 text-xs font-medium text-cyan-300 hover:text-cyan-200">
          {all ? "Tampilkan sedikit" : `Tampilkan semua (${rows.length})`}
        </button>
      )}
    </>
  );
}

interface Props {
  onCve: (cve: string, known: Partial<Item>) => void;
  /** Opens the feed with these filters and nothing else. */
  onFeed: (filters: Partial<Filters>) => void;
}

export default function TrendsPage({ onCve, onFeed }: Props) {
  const [t, setT] = useState<Trends | null | undefined>(undefined);
  const [error, setError] = useState(false);
  useEffect(() => {
    api.trends().then(setT, () => setError(true));
  }, []);

  const search = (q: string) => onFeed({ tab: "cve", q });
  const escalations = Object.entries(t?.events ?? {});
  const badge = "rounded px-1";
  return (
    <>
      <PageTitle title="Tren">
        Apa yang berubah minggu ini di dunia kerentanan: kelas bug yang naik, vendor yang ramai, dan CVE yang baru punya exploit.
        {t && ` Dihitung ${relTime(t.generated_at)}.`}
      </PageTitle>
      {error && <p className="rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-300">Data tren gagal dimuat. Muat ulang halaman untuk mencoba lagi.</p>}
      {t === undefined && !error && <Loader2 className="mx-auto my-16 size-6 animate-spin text-slate-500" aria-label="Memuat" />}
      {t === null && <p className="rounded-xl border border-slate-800 px-4 py-10 text-center text-sm text-slate-400">Belum ada data. Tren dihitung setelah basis data exploit selesai diisi, sekitar dua hari sejak fitur ini dipasang.</p>}
      {t && (
        <div className="space-y-5">
          <div className="grid gap-4 md:grid-cols-3">
            <Metric title="Masuk CISA KEV" hint="CVE yang dikonfirmasi CISA sudah dieksploitasi" values={t.kev} t={t} />
            <Metric title="CVE berat yang terbit" hint="CVSS 7 ke atas, lewat jaringan, tanpa bantuan korban; atau sudah punya exploit" values={t.severe} t={t} />
            <Metric title="Terbit dan sudah ada exploitnya" hint="Exploit, modul Metasploit, template nuclei, atau KEV" values={t.exploited} t={t} />
          </div>
          <details className="text-sm text-slate-400">
            <summary className="cursor-pointer text-xs hover:text-slate-200">Lihat angkanya per minggu</summary>
            <div className="mt-2 max-h-80 overflow-auto rounded-lg border border-slate-800">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-slate-950 text-left text-slate-500">
                  <tr>{["Minggu", "Masuk KEV", "CVE berat", "Sudah ada exploit"].map((h, i) => <th key={h} className={`px-3 py-2 font-medium ${i ? "text-right" : ""}`}>{h}</th>)}</tr>
                </thead>
                <tbody className="tabular-nums">
                  {t.weeks.map((w, i) => (
                    <tr key={w} className="border-t border-slate-800/70">
                      <td className="px-3 py-1.5">{weekLabel(w)}</td>
                      {[t.kev, t.severe, t.exploited].map((v, j) => <td key={j} className="px-3 py-1.5 text-right text-slate-200">{v[i]}</td>)}
                    </tr>
                  )).reverse()}
                </tbody>
              </table>
            </div>
          </details>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Kelas bug yang naik" hint="Dibanding rata-rata 8 minggu sebelumnya. Klik untuk melihat CVE-nya di feed.">
              <RisingTable
                first="Kelas"
                rows={t.classes}
                onOpen={(r) => onFeed({ tab: "cve", tags: [r.name.toLowerCase()] })}
                name={(r) => <>{cweName(r.name) ?? r.name} <span className="text-xs text-slate-500">{cweName(r.name) && r.name}</span></>}
              />
            </Card>
            <Card title="Produk yang mendadak ramai" hint="CVE berat minggu ini dibanding biasanya.">
              <RisingTable
                first="Produk"
                rows={t.products}
                onOpen={(r) => search(r.name.split("|")[1])}
                name={(r) => productLabel([r.name.split("|")[1], r.name.split("|")[0]])}
              />
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Baru masuk CISA KEV" hint="14 hari terakhir. Ini yang paling mungkin sudah dipakai menyerang.">
              <CveList
                rows={t.new_kev}
                onCve={onCve}
                known={() => ({ in_kev: true })}
                meta={(r) => (
                  <>
                    <span>{date(r.date)}</span>
                    {r.ransomware && <span className={`${badge} bg-red-500/20 text-red-200`}>Ransomware</span>}
                  </>
                )}
              />
            </Card>
            <Card title="Baru punya exploit atau template" hint="7 hari terakhir, termasuk CVE lama.">
              <CveList
                rows={t.new_tools}
                onCve={onCve}
                known={(r) => ({ in_kev: r.kev, has_exploit: r.msf || r.edb, tags: [...(r.msf ? ["metasploit"] : []), ...(r.nuclei ? ["nuclei-template"] : [])] })}
                meta={(r) => (
                  <>
                    {r.msf && <span className={`${badge} bg-fuchsia-500/20 text-fuchsia-300`}>Metasploit</span>}
                    {r.nuclei && <span className={`${badge} bg-sky-500/15 text-sky-300`}>nuclei</span>}
                    {r.edb && <span className={`${badge} bg-orange-500/15 text-orange-300`}>Exploit-DB</span>}
                    {r.kev && <span className={`${badge} bg-red-600/80 font-semibold text-white`}>KEV</span>}
                    <span>{relTime(r.at)}</span>
                  </>
                )}
              />
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Vendor dengan CVE berat terbanyak" hint="7 hari terakhir.">
              <RankedBars rows={t.vendors.map((r) => ({ key: r.name, label: productLabel([r.name, ""]), value: r.now, hint: `Biasanya ${r.avg} per minggu`, onClick: () => search(r.name) }))} />
            </Card>
            <Card title="Vendor yang paling sering masuk KEV" hint="3 bulan terakhir.">
              <RankedBars rows={t.kev_vendors.map((r) => ({ key: r.name, label: productLabel([r.name, ""]), value: r.n, onClick: () => onFeed({ tab: "cve", q: r.name, kev: true, days: 90 }) }))} />
            </Card>
          </div>

          {(escalations.length > 0 || t.topics.length > 0) && (
            <div className="grid gap-4 lg:grid-cols-2">
              {escalations.length > 0 && (
                <Card title="Eskalasi CVE minggu ini" hint="CVE lama yang statusnya berubah setelah terbit.">
                  <ul className="flex flex-wrap gap-2 text-sm">
                    {escalations.map(([kind, n]) => (
                      <li key={kind} className="rounded-lg bg-amber-500/10 px-3 py-1.5 text-amber-100">
                        <span className="font-semibold">{n}</span> {eventLabel(kind)}
                      </li>
                    ))}
                  </ul>
                  <button onClick={() => onFeed({ tab: "cve", escalated: true })} className="mt-3 text-xs font-medium text-cyan-300 hover:text-cyan-200">Lihat di feed</button>
                </Card>
              )}
              {t.topics.length > 0 && (
                <Card title="Topik berita" hint="Jumlah berita 7 hari terakhir, dan minggu sebelumnya di dalam kurung.">
                  <ul className="flex flex-wrap gap-1.5 text-xs">
                    {t.topics.map((x) => (
                      <li key={x.tag}>
                        <button onClick={() => onFeed({ tab: "news", tags: [x.tag] })} className="rounded-md bg-slate-800/80 px-2 py-1 text-slate-300 hover:text-slate-100">
                          #{x.tag} <span className="text-slate-500">{x.now} ({x.prev})</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </Card>
              )}
            </div>
          )}

          <p className="text-xs text-slate-500">
            Dihitung dari basis data exploit ReconFeed, bukan dari feed. "Minggu ini" berarti 7 hari sampai {wib(t.generated_at)} WIB. Untuk minggu terbaru, jumlah yang
            sudah ada exploitnya wajar lebih kecil karena exploit biasanya menyusul. Garis putus-putus adalah rata-rata {t.baseline} minggu sebelumnya.
          </p>
        </div>
      )}
    </>
  );
}
