import { ChevronDown, ExternalLink } from "lucide-react";
import { useState } from "react";
import { cweName } from "../cwe";
import { cvssClass } from "../format";
import { cveRefs, cweUrl } from "../links";
import { productLabel } from "../products";
import { findingTitle, targetsOf } from "../report";
import { isUnauthRemote, verdictText, type Finding, type Hit } from "../stackCheck";
import { rangeLabel } from "../versions";
import { ExtLink, Ssvc, Weapons } from "./CveDetails";

const DOT = { red: "bg-red-400", amber: "bg-amber-400", slate: "bg-slate-500" };
const TEXT = { red: "text-red-300", amber: "text-amber-300", slate: "text-slate-400" };
const badge = "rounded-md px-1.5 py-0.5";

function Verdict({ hit, brief }: { hit: Hit; brief?: boolean }) {
  const v = verdictText(hit);
  const { component: c } = hit;
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
      <span className={`inline-flex items-center gap-1.5 font-semibold ${TEXT[v.tone]}`}>
        <span className={`size-1.5 rounded-full ${DOT[v.tone]}`} aria-hidden />
        {v.label}
      </span>
      <span className="text-slate-200">
        {c.name} {c.version && <code className="font-mono">{c.version}</code>}
      </span>
      {c.at.length > 0 && (
        <span className="font-mono text-[11px] text-slate-500" title={c.at.join("\n")}>
          {c.at.slice(0, brief ? 1 : 6).join(", ")}
          {c.at.length > (brief ? 1 : 6) && ` +${c.at.length - (brief ? 1 : 6)}`}
        </span>
      )}
      {!brief && hit.range && <span className="text-slate-400">rentan: {rangeLabel(hit.range)}</span>}
      {hit.fix && <span className="text-emerald-300">perbaikan: {hit.related && `${productLabel(hit.product)} `}{hit.fix}</span>}
    </span>
  );
}

function Details({ f }: { f: Finding }) {
  const c = f.cve;
  const [e, a, i] = (c.ssvc ?? "").split("/");
  const targets = targetsOf([f]);
  return (
    <div className="space-y-4 border-t border-slate-800 px-4 py-4">
      {c.name && <p className="text-sm leading-relaxed text-slate-300">{c.title}</p>}
      <div className="space-y-1.5">
        {f.hits.map((h) => <Verdict key={h.component.id} hit={h} />)}
      </div>
      {(c.msf.length > 0 || c.nuclei || c.edb.length > 0) && (
        <Weapons cve={c.cve} msf={c.msf} nuclei={c.nuclei} edb={c.edb} target={targets.length === 1 ? `-u ${targets[0]}` : targets.length ? "-l targets.txt" : undefined} />
      )}
      {c.ssvc && <Ssvc e={e} a={a} i={i} />}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-400">
        {cveRefs(c.cve).map((r) => (
          <span key={r.label} className="inline-flex items-center gap-1">
            <ExtLink href={r.href}>{r.label}</ExtLink>
            <ExternalLink className="size-3 text-slate-600" aria-hidden />
          </span>
        ))}
        {c.cwes.map((x) => <ExtLink key={x} href={cweUrl(x)}>{x}{cweName(x) && ` ${cweName(x)}`}</ExtLink>)}
        {c.published && <span>Terbit {c.published}</span>}
        {c.kev && <span>Masuk KEV {c.kev}</span>}
      </div>
      {c.vector && <code className="block font-mono text-[11px] break-all text-slate-500">{c.vector}</code>}
    </div>
  );
}

/** One CVE that may hit the stack; opens to show how to test for it. */
export function FindingCard({ f, fresh }: { f: Finding; fresh: boolean }) {
  const [open, setOpen] = useState(false);
  const c = f.cve;
  return (
    <article data-cve={c.cve} className={`rounded-xl border ${f.verdict === "yes" && c.kev ? "border-red-500/40 bg-red-950/15" : "border-slate-800 bg-slate-900/50"}`}>
      <button onClick={() => setOpen(!open)} aria-expanded={open} className="block w-full px-4 py-3 text-left">
        <span className="flex flex-wrap items-center gap-1.5 text-xs">
          {fresh && <span className={`${badge} bg-cyan-500 font-semibold text-slate-950`}>Baru</span>}
          <span className="mr-1 font-mono text-[13px] font-semibold text-slate-100">{c.cve}</span>
          {c.cvss != null && <span className={`${badge} font-mono font-semibold ${cvssClass(c.cvss)}`}>{c.cvss.toFixed(1)}</span>}
          {c.kev && <span className={`${badge} bg-red-600/80 font-semibold text-white`}>KEV</span>}
          {!!c.ransomware && <span className={`${badge} bg-red-500/20 font-medium text-red-200`} title="Dipakai kampanye ransomware (CISA)">Ransomware</span>}
          {!c.kev && c.ssvc?.startsWith("active") && <span className={`${badge} bg-red-500/20 font-medium text-red-200`}>Dieksploitasi aktif</span>}
          {c.msf.length > 0 && <span className={`${badge} bg-fuchsia-500/20 font-medium text-fuchsia-300`}>Metasploit</span>}
          {c.nuclei && <span className={`${badge} bg-sky-500/15 text-sky-300`}>nuclei</span>}
          {c.edb.length > 0 && <span className={`${badge} bg-orange-500/15 text-orange-300`}>Exploit-DB</span>}
          {isUnauthRemote(c.vector) && <span className={`${badge} bg-slate-800 text-slate-300`} title="Lewat jaringan, tanpa akun dan tanpa klik korban">Tanpa login</span>}
          {c.epss != null && c.epss >= 0.01 && (
            <span className={`${badge} bg-slate-800 text-slate-300`} title="Peluang dieksploitasi dalam 30 hari (EPSS)">EPSS {(c.epss * 100).toFixed(c.epss < 0.1 ? 1 : 0)}%</span>
          )}
          <ChevronDown className={`ml-auto size-4 text-slate-500 transition ${open ? "rotate-180" : ""}`} aria-hidden />
        </span>
        <span className="mt-1.5 line-clamp-2 block text-sm font-medium text-slate-200">{findingTitle(f)}</span>
        <span className="mt-1.5 block">
          <Verdict hit={f.hits[0]} brief />
          {f.hits.length > 1 && <span className="mt-0.5 block text-xs text-slate-500">dan {f.hits.length - 1} komponen lain</span>}
        </span>
      </button>
      {open && <Details f={f} />}
    </article>
  );
}
