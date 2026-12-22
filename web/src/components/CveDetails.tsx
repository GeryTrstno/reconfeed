// What is known about a CVE beyond its text: how to exploit it, which versions it affects, how it escalated. Used by the
// detail panel of the feed and by the findings of Cek Stack.
import { eventDetail, eventLabel, type ItemEvent } from "../events";
import { relTime, safeHref, wib } from "../format";
import { edbUrl, metasploitUrl, msfCommand, nucleiCommand, nucleiUrl, searchsploitCommand } from "../links";
import { productLabel } from "../products";
import type { KbCve, MsfModule } from "../stackCheck";
import { rangeLabel, type Affected } from "../versions";
import { Command } from "./ui";

export const ExtLink = ({ href, children }: { href: string | null | undefined; children: React.ReactNode }) => {
  const safe = safeHref(href);
  return safe ? (
    <a href={safe} target="_blank" rel="noopener noreferrer" className="text-cyan-300 hover:underline">
      {children}
    </a>
  ) : (
    <span>{children}</span>
  );
};

const RANK: Record<number, string> = { 600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low" };
const tag = "rounded px-1.5 text-[11px] leading-5";

interface WeaponsProps {
  cve: string | null;
  msf: (MsfModule & { name?: string })[];
  /** Path of the template, or true when only its existence is known. */
  nuclei: string | boolean | null;
  edb: KbCve["edb"];
  /** nuclei options that name the target: "-u https://10.0.0.5". */
  target?: string;
}

/** Everything that can be run against a target, with the command to do so. */
export function Weapons({ cve, msf, nuclei, edb, target }: WeaponsProps) {
  const template = cve && nuclei ? nucleiCommand([cve], target ?? "-u https://target") : null;
  return (
    <ul className="space-y-3 text-sm">
      {msf.map((m) => {
        const command = msfCommand(m.path);
        return (
          <li key={m.path} className="space-y-1.5">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
              <span className={`${tag} ${m.type === "exploit" ? "bg-fuchsia-500/20 text-fuchsia-300" : "bg-slate-800 text-slate-300"}`}>
                Metasploit {m.type === "exploit" ? "exploit" : "auxiliary"}
              </span>
              <ExtLink href={metasploitUrl(m.path)}>{m.name ?? m.path.split("/").at(-1)}</ExtLink>
              {!!m.rank && RANK[m.rank] && <span className="text-xs text-slate-500">rank {RANK[m.rank]}</span>}
              {m.check && <span className="text-xs text-emerald-300" title="Perintah check mengetes target tanpa mengeksploitasi">ada check</span>}
              {m.stability === "safe" && <span className="text-xs text-emerald-300">aman untuk layanan</span>}
              {m.stability === "crash" && <span className="text-xs text-amber-300">bisa menjatuhkan layanan</span>}
            </div>
            {command && <Command prompt="msf>" text={command} />}
          </li>
        );
      })}
      {nuclei && (
        <li className="space-y-1.5">
          <div className="flex flex-wrap items-baseline gap-2">
            <span className={`${tag} bg-sky-500/20 text-sky-300`}>nuclei</span>
            <ExtLink href={nucleiUrl(nuclei, cve)}>Template deteksi</ExtLink>
          </div>
          {template && <Command text={template} />}
        </li>
      )}
      {edb.length > 0 && (
        <li className="space-y-1.5">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <span className={`${tag} bg-orange-500/20 text-orange-300`}>Exploit-DB</span>
            {edb.map((e) => (
              <span key={e.id}>
                <ExtLink href={edbUrl(e.id)}>EDB-{e.id}</ExtLink>
                <span className="ml-1 text-xs text-slate-500">
                  {e.type}
                  {e.ok ? ", terverifikasi" : ""}
                </span>
              </span>
            ))}
          </div>
          {searchsploitCommand(edb[0].id) && <Command text={searchsploitCommand(edb[0].id)!} />}
        </li>
      )}
    </ul>
  );
}

// --- SSVC --------------------------------------------------------------------------------------------------------------
const EXPLOITATION: Record<string, string> = { active: "Aktif dieksploitasi", poc: "Sudah ada PoC", none: "Belum ada bukti" };
const yesNo = (v?: string) => (v === "yes" ? "Ya" : v === "no" ? "Tidak" : "?");
const impact = (v?: string) => (v === "total" ? "Total" : v === "partial" ? "Sebagian" : "?");

/** CISA's assessment: is it exploited, can it be automated, how much control does it give. */
export function Ssvc({ e, a, i }: { e?: string; a?: string; i?: string }) {
  const cell = "rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2";
  return (
    <dl className="grid grid-cols-3 gap-2 text-sm">
      <div className={cell}>
        <dt className="text-[11px] text-slate-500">Eksploitasi</dt>
        <dd className={`mt-0.5 font-semibold ${e === "active" ? "text-red-300" : e === "poc" ? "text-fuchsia-300" : "text-slate-200"}`}>{EXPLOITATION[e ?? ""] ?? "?"}</dd>
      </div>
      <div className={cell} title="Apakah penyerang bisa mengotomasi serangannya ke banyak target">
        <dt className="text-[11px] text-slate-500">Bisa diotomasi</dt>
        <dd className={`mt-0.5 font-semibold ${a === "yes" ? "text-amber-200" : "text-slate-200"}`}>{yesNo(a)}</dd>
      </div>
      <div className={cell} title="Seberapa besar kendali yang didapat penyerang atas sistemnya">
        <dt className="text-[11px] text-slate-500">Dampak teknis</dt>
        <dd className={`mt-0.5 font-semibold ${i === "total" ? "text-amber-200" : "text-slate-200"}`}>{impact(i)}</dd>
      </div>
    </dl>
  );
}

// --- Versions ----------------------------------------------------------------------------------------------------------
/** Affected versions of each product or package, with the release that fixes them. */
export function AffectedVersions({ entries }: { entries: Affected[] }) {
  return (
    <ul className="space-y-2.5 text-sm">
      {entries.map((a) => (
        <li key={`${a.eco ?? a.v}|${a.p}`} className="rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2">
          <p className="font-medium text-slate-100">
            {a.eco ? <code className="font-mono text-[13px]">{a.p}</code> : productLabel([a.p, a.v])}
            {a.eco && <span className="ml-2 text-xs font-normal text-slate-500">{a.eco}</span>}
          </p>
          <div className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
            <span className="text-xs leading-5 text-slate-500">Rentan</span>
            <span className="text-slate-300">{a.r.map(rangeLabel).join(", ")}</span>
            {!!a.fix?.length && (
              <>
                <span className="text-xs leading-5 text-slate-500">Perbaikan</span>
                <span className="font-medium text-emerald-300">{a.fix.join(", ")}</span>
              </>
            )}
          </div>
        </li>
      ))}
    </ul>
  );
}

// --- History -----------------------------------------------------------------------------------------------------------
/** What happened to the CVE since it was published, newest first. */
export function History({ events, published }: { events: ItemEvent[]; published: string | null }) {
  const rows = [
    ...[...events].sort((a, b) => b.at.localeCompare(a.at)).map((e) => ({ at: e.at, label: eventLabel(e.kind), detail: eventDetail(e), hot: true })),
    ...(published ? [{ at: published, label: "Terbit", detail: null, hot: false }] : []),
  ];
  return (
    <ol className="space-y-3 border-l border-slate-700 pl-4 text-sm">
      {rows.map((r) => (
        <li key={`${r.at}${r.label}`} className="relative">
          <span className={`absolute top-1.5 -left-[21px] size-2.5 rounded-full border-2 border-[#0d1526] ${r.hot ? "bg-amber-400" : "bg-slate-500"}`} aria-hidden />
          <p className={r.hot ? "font-medium text-amber-100" : "text-slate-300"}>{r.label}</p>
          <p className="text-xs text-slate-500">
            <time dateTime={r.at}>{wib(r.at)} WIB</time> · {relTime(r.at)}
            {r.detail && ` · ${r.detail}`}
          </p>
        </li>
      ))}
    </ol>
  );
}
