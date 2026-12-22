// "Cek Stack": paste what a scan or the client says is running, get the CVEs that matter for it. The text is read in the
// browser; only product names go to the server, and the text itself only when the user saves it.
import { ArrowLeft, Bell, Download, FileUp, Loader2, Save, ShieldCheck, Trash2, TriangleAlert, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { StackComponents, type ComponentCount } from "../components/StackComponents";
import { FindingCard } from "../components/StackFindings";
import { FreshBadge } from "../components/Sidebar";
import { btn, btnPrimary, Command, CopyButton, PageTitle, Pill, Switch } from "../components/ui";
import { IS_DEMO } from "../demo";
import { EXAMPLE_STACK } from "../example";
import { relTime } from "../format";
import { nucleiCommand } from "../links";
import { productLabel } from "../products";
import { reportFileName, targetsOf, toCsv, toMarkdown } from "../report";
import type { Page } from "../route";
import { fileMark, parseStack } from "../stack";
import { buildComponents, hasWeapon, kbGap, limitUnknown, restoreComponents, type Component, type ComponentRow } from "../stackCheck";
import type { EngagementSummary } from "../types";
import { useProducts, useStackCheck } from "../useStackCheck";

/** Same limit as worker/engagements.ts; a longer text is not saved, its components are. */
const MAX_SAVED = 60_000;
const PAGE = 40;

interface Draft {
  name: string;
  text: string;
  /** Components of a saved stack without its text. */
  frozen: Component[] | null;
  manual: Component[];
  alert: boolean;
  /** CVEs that became relevant after this moment are new. */
  since: string | null;
  dirty: boolean;
}
const BLANK: Draft = { name: "", text: "", frozen: null, manual: [], alert: false, since: null, dirty: false };
/** Unsaved work survives a visit to another page, not a reload. */
const drafts = new Map<string, Draft>();

function download(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

const toSave = (rows: readonly ComponentRow[]): Component[] => rows.map(({ state: _s, suggestions: _g, ...c }) => c);

type Show = "armed" | "all" | "fresh";

interface Props {
  id: number | null;
  go: (page: Page, id?: string) => void;
  engagements: EngagementSummary[];
  /** Status of the knowledge base's last update; undefined until it is known. */
  kbStatus?: string;
  /** The saved stacks changed. */
  onChanged: () => void;
}

/** Every stack starts with its own state. */
export default function StackPage(props: Props) {
  return <Stack key={props.id ?? 0} {...props} />;
}

function Stack({ id, go, engagements, kbStatus, onChanged }: Props) {
  const key = String(id ?? "");
  const [draft, setDraft] = useState<Draft>(() => drafts.get(key) ?? BLANK);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");
  const { index, error: indexError, retry: retryIndex } = useProducts();
  const patch = useCallback((p: Partial<Draft>) => setDraft((d) => ({ ...d, ...p })), []);

  useEffect(() => {
    drafts.set(key, draft);
  }, [key, draft]);

  useEffect(() => {
    if (!id || draft.name) return; // new, or still here from an earlier visit
    let on = true;
    setLoading(true);
    api
      .engagement(id)
      .then((e) => {
        if (!on) return;
        setDraft({
          name: e.name, text: e.stack, frozen: e.stack ? null : e.components, manual: e.components.filter((c) => c.manual), alert: e.alert,
          since: e.checked_at, dirty: false,
        });
      })
      .catch(() => on && setMessage("Engagement ini tidak bisa dibuka. Mungkin sudah dihapus."))
      .finally(() => on && setLoading(false));
    return () => {
      on = false;
    };
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps -- once per stack

  // --- What is in the stack -------------------------------------------------------------------------------------------
  const [settled, setSettled] = useState(draft.text);
  useEffect(() => {
    // Reading a large scan takes a moment, so not on every key press.
    const t = setTimeout(() => setSettled(draft.text), draft.text.length > 20_000 ? 500 : 200);
    return () => clearTimeout(t);
  }, [draft.text]);
  const items = useMemo(() => parseStack(settled), [settled]);
  const rows: ComponentRow[] = useMemo(() => {
    if (!index) return [];
    return draft.frozen ? restoreComponents(draft.frozen, index) : buildComponents(items, index, draft.manual);
  }, [items, index, draft.manual, draft.frozen]);
  const { result, progress, busy, error, retry } = useStackCheck(rows, index);
  const gap = index && kbGap(kbStatus, index.rows.length);

  const correct = (c: Component) =>
    patch({ dirty: true, manual: [...draft.manual.filter((x) => x.id !== c.id), c], ...(draft.frozen ? { frozen: draft.frozen.map((x) => (x.id === c.id ? c : x)) } : {}) });

  // --- What to show -----------------------------------------------------------------------------------------------------
  const [show, setShow] = useState<Show>("armed");
  const [selected, setSelected] = useState<string | null>(null);
  const [sureOnly, setSureOnly] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const { findings } = result;
  const fresh = useMemo(() => new Set(draft.since ? findings.filter((f) => f.cve.changed_at > draft.since!).map((f) => f.cve.cve) : []), [findings, draft.since]);
  const counts = useMemo(() => {
    const out = new Map<Component, ComponentCount>(rows.map((r) => [r, { total: 0, armed: 0 }]));
    for (const f of findings) {
      for (const h of f.hits) {
        const n = out.get(h.component);
        if (!n) continue;
        n.total++;
        if (hasWeapon(f.cve)) n.armed++;
      }
    }
    return out;
  }, [findings, rows]);
  const picked = rows.find((r) => r.id === selected) ?? null;
  const scope = useMemo(
    () => findings.filter((f) => (!picked || f.hits.some((h) => h.component === picked)) && (!sureOnly || f.verdict === "yes")),
    [findings, picked, sureOnly],
  );
  const armed = scope.filter((f) => hasWeapon(f.cve));
  const listed = show === "fresh" ? scope.filter((f) => fresh.has(f.cve.cve)) : show === "armed" ? armed : scope;
  const { shown, hidden } = useMemo(() => limitUnknown(listed, picked ? Infinity : 15), [listed, picked]);
  useEffect(() => setLimit(PAGE), [show, selected, sureOnly, settled]);

  // New CVEs are shown once: from here on, "new" means after this visit.
  const checked = useRef(false);
  useEffect(() => {
    if (!id || !draft.since || busy || !rows.length || checked.current) return;
    checked.current = true;
    if (fresh.size) setShow("fresh");
    // The products on file grow with every fetch: the alerts should know the ones recognised today, not when it was saved.
    api.putEngagement(id, { checked: true, ...(draft.dirty ? {} : { components: toSave(rows) }) }).then(onChanged, () => undefined);
  }, [id, draft.since, draft.dirty, busy, rows, fresh.size, onChanged]);

  // --- Saving -------------------------------------------------------------------------------------------------------------
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const body = () => ({
    name: draft.name.trim(),
    stack: draft.frozen || draft.text.length > MAX_SAVED ? "" : draft.text,
    components: toSave(rows),
    alert: draft.alert,
  });
  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const { id: created } = await api.addEngagement(body());
      drafts.set(String(created), { ...draft, name: draft.name.trim(), since: new Date().toISOString(), dirty: false });
      drafts.delete("");
      onChanged();
      go("stack", String(created));
    } catch (err) {
      setMessage(String(err).includes("409") ? "Sudah ada 100 engagement tersimpan. Hapus yang lama dulu." : "Gagal menyimpan. Coba lagi.");
    }
  };
  const update = async () => {
    try {
      await api.putEngagement(id!, body());
      patch({ dirty: false });
      setMessage("");
      onChanged();
    } catch {
      setMessage("Gagal menyimpan. Coba lagi.");
    }
  };
  const remove = async () => {
    await api.delEngagement(id!).catch(() => undefined);
    drafts.delete(key);
    onChanged();
    go("stack");
  };
  const setAlert = (alert: boolean) => {
    patch({ alert });
    api.putEngagement(id!, { alert }).then(onChanged, () => {
      patch({ alert: !alert });
      setMessage("Gagal menyimpan. Coba lagi.");
    });
  };
  const startSaving = () => {
    if (!draft.name) patch({ name: `Engagement ${new Intl.DateTimeFormat("id-ID", { day: "numeric", month: "short" }).format(now)}` });
    setSaving(true);
  };

  // --- Input ----------------------------------------------------------------------------------------------------------------
  const [dragging, setDragging] = useState(false);
  const readFiles = async (files: FileList | null) => {
    const list = [...(files ?? [])];
    if (!list.length) return;
    const texts = await Promise.all(list.map((f) => f.text()));
    patch({ text: list.length > 1 ? list.map((f, i) => `${fileMark(f.name)}\n${texts[i]}`).join("\n") : texts[0], frozen: null, dirty: true });
  };
  const empty = !draft.text && !draft.frozen;
  const long = draft.text.length > MAX_SAVED;
  const now = new Date();
  const scopeText = [
    show === "armed" ? "CVE yang punya exploit, template deteksi, atau sudah dieksploitasi" : show === "fresh" ? "CVE baru sejak kunjungan terakhir" : "semua CVE yang mungkin kena",
    sureOnly && "hanya versi yang pasti kena",
    picked && `hanya komponen ${picked.name}`,
  ].filter(Boolean).join(", ");
  const report = () => toMarkdown({ name: draft.name || "tanpa nama", components: picked ? [picked] : rows, findings: listed, ruledOut: result.ruledOut, scope: scopeText, gap, now });
  const fileName = reportFileName(draft.name, now);
  const nuclei = nucleiCommand([...new Set(listed.filter((f) => f.cve.nuclei).map((f) => f.cve.cve))].slice(0, 200));
  const targets = targetsOf(listed);
  const unknown = (picked ? [picked] : rows).filter((r) => r.state === "unknown").length;

  return (
    <>
      {id && (
        <button onClick={() => go("stack")} className="mt-4 inline-flex items-center gap-1 text-sm text-slate-400 hover:text-slate-200 lg:mt-6 lg:-mb-4">
          <ArrowLeft className="size-4" /> Stack baru
        </button>
      )}
      <PageTitle
        title={id ? draft.name || "Engagement" : "Cek Stack"}
        actions={
          rows.length > 0 && (id ? (
            <>
              <Switch on={draft.alert} onChange={setAlert} label="Alert Telegram" />
              <button onClick={update} disabled={!draft.dirty} className={btnPrimary}>
                <Save className="size-4" /> {draft.dirty ? "Simpan perubahan" : "Tersimpan"}
              </button>
              {removing ? (
                <span className="inline-flex items-center gap-2 text-sm text-slate-300">
                  Hapus engagement ini?
                  <button onClick={remove} className="rounded-lg bg-red-600 px-3 py-2 text-sm font-medium text-white hover:bg-red-500">Hapus</button>
                  <button onClick={() => setRemoving(false)} className={btn}>Batal</button>
                </span>
              ) : (
                <button onClick={() => setRemoving(true)} className={btn} aria-label="Hapus engagement" title="Hapus engagement">
                  <Trash2 className="size-4" />
                </button>
              )}
            </>
          ) : (
            !saving && (
              <button onClick={startSaving} className={btnPrimary}>
                <Save className="size-4" /> Simpan sebagai engagement
              </button>
            )
          ))
        }
      >
        Tempel hasil scan atau daftar software klien, lalu lihat CVE mana yang kena dan cara mengetesnya. Teksnya dibaca di browser, tidak dikirim ke server kecuali kamu
        simpan.
      </PageTitle>

      {saving && !id && (
        <form onSubmit={create} className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl border border-cyan-500/30 bg-cyan-950/10 p-3">
          <input
            autoFocus
            value={draft.name}
            onChange={(e) => patch({ name: e.target.value })}
            maxLength={80}
            aria-label="Nama engagement"
            placeholder="Nama klien atau engagement"
            className="min-w-0 flex-1 basis-48 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm outline-none focus:border-cyan-500"
          />
          <Switch on={draft.alert} onChange={(alert) => patch({ alert })} label="Kabari lewat Telegram kalau ada CVE baru" />
          <div className="ml-auto flex gap-2">
            <button type="button" onClick={() => setSaving(false)} className={btn}>Batal</button>
            <button disabled={!draft.name.trim()} className={btnPrimary}>Simpan</button>
          </div>
          <p className="basis-full text-xs text-slate-500">
            {IS_DEMO
              ? "Di demo ini engagement hanya tersimpan di tab ini dan hilang saat halaman dimuat ulang."
              : long || draft.frozen
                ? "Teksnya lebih dari 60 ribu karakter, jadi yang disimpan hanya komponen yang terbaca."
                : "Yang disimpan: teks ini dan komponennya, di database Cloudflare D1 milikmu."}
          </p>
        </form>
      )}
      {message && <p role="alert" className="mb-4 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-300">{message}</p>}
      {gap && (
        <p role="note" className="mb-4 flex gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-100">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden /> {gap}
        </p>
      )}

      <div className="grid gap-6 xl:grid-cols-[400px_minmax(0,1fr)] xl:items-start">
        <div className="space-y-4">
          <section
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              void readFiles(e.dataTransfer.files);
            }}
            className={`rounded-xl border bg-slate-900/40 ${dragging ? "border-cyan-400" : "border-slate-800"}`}
          >
            {draft.frozen ? (
              <div className="p-4 text-sm text-slate-300">
                <p>Teks scan-nya terlalu panjang untuk disimpan, tapi {draft.frozen.length} komponennya lengkap di bawah.</p>
                <button onClick={() => patch({ frozen: null, text: "", dirty: true })} className={`mt-3 ${btn}`}>Ganti dengan teks baru</button>
              </div>
            ) : (
              <textarea
                value={draft.text}
                onChange={(e) => patch({ text: e.target.value, dirty: true })}
                spellCheck={false}
                aria-label="Hasil scan atau daftar software"
                placeholder={"Tempel di sini, misalnya:\n\nnmap -sV (teks, -oG, atau -oX)\nhttpx, WhatWeb, WPScan\nheader HTTP: Server: Apache/2.4.49\npackage.json atau composer.json\n\natau daftar biasa:\nApache 2.4.49, PHP 7.4.3\nFortiOS 7.0.5\nExchange 2019 CU12"}
                className={`block w-full resize-y rounded-t-xl bg-transparent p-3 font-mono text-xs leading-relaxed text-slate-200 outline-none placeholder:text-slate-600 ${empty ? "h-72" : "h-44"}`}
              />
            )}
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-slate-800 px-3 py-2 text-xs text-slate-400">
              <label className="inline-flex cursor-pointer items-center gap-1.5 hover:text-slate-100">
                <FileUp className="size-3.5" /> Buka file
                <input
                  type="file"
                  multiple
                  accept=".txt,.xml,.nmap,.gnmap,.json,.jsonl,.log,.csv"
                  onChange={(e) => {
                    void readFiles(e.target.files);
                    e.target.value = ""; // the same file can be opened again
                  }}
                  className="sr-only"
                />
              </label>
              {empty ? (
                <button onClick={() => patch({ text: EXAMPLE_STACK })} className="hover:text-slate-100">Coba dengan contoh</button>
              ) : (
                !draft.frozen && (
                  <button onClick={() => patch({ text: "", manual: [], dirty: true })} className="inline-flex items-center gap-1 hover:text-slate-100">
                    <X className="size-3.5" /> Kosongkan
                  </button>
                )
              )}
              {rows.length > 0 && <span className="ml-auto">{rows.length} komponen terbaca</span>}
            </div>
          </section>
          {indexError && (
            <p className="rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-300">
              Daftar produk gagal dimuat. <button onClick={retryIndex} className="underline">Coba lagi</button>
            </p>
          )}
          {IS_DEMO && index && (
            <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-100">
              Demo ini hanya memuat {index.rows.length} produk populer dengan CVE teratasnya, jadi produk lain akan tertulis tidak dikenali. Versi aslinya memuat
              lebih dari 16 ribu produk.
            </p>
          )}
          {!empty && settled === draft.text && index && !rows.length && (
            <p className="rounded-lg border border-slate-800 p-3 text-sm text-slate-400">
              Tidak ada software yang terbaca. Tulis satu per baris dengan versinya, misalnya <code className="text-slate-200">nginx 1.18.0</code>.
            </p>
          )}
          {rows.length > 0 && index && <StackComponents rows={rows} counts={counts} index={index} selected={selected} onSelect={setSelected} onCorrect={correct} />}
        </div>

        <div className="min-w-0">
          {empty && <Saved engagements={engagements} go={go} />}
          {(loading || (!index && !indexError && !empty)) && <Loader2 className="mx-auto my-16 size-6 animate-spin text-slate-500" aria-label="Memuat" />}
          {rows.length > 0 && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                {fresh.size > 0 && <Pill on={show === "fresh"} onClick={() => setShow("fresh")}>Baru ({fresh.size})</Pill>}
                <Pill on={show === "armed"} onClick={() => setShow("armed")} tone="border-red-500 bg-red-500/15 text-red-200">Bisa dieksploitasi ({armed.length})</Pill>
                <Pill on={show === "all"} onClick={() => setShow("all")}>Semua ({scope.length})</Pill>
                <Pill on={sureOnly} onClick={() => setSureOnly(!sureOnly)}>Hanya versi yang pasti kena</Pill>
                {picked && (
                  <button onClick={() => setSelected(null)} className="inline-flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700">
                    {picked.name} <X className="size-3" />
                  </button>
                )}
                {listed.length > 0 && (
                  <span className="ml-auto flex items-center gap-1.5 text-xs text-slate-300">
                    <CopyButton text={report} label="Salin laporan sebagai Markdown" className="rounded-lg border border-slate-700 px-2.5 py-1.5 hover:bg-slate-800">Salin Markdown</CopyButton>
                    <button onClick={() => download(`${fileName}.md`, "text/markdown", report())} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 hover:bg-slate-800">
                      <Download className="size-3.5" /> .md
                    </button>
                    <button onClick={() => download(`${fileName}.csv`, "text/csv", toCsv(listed))} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 hover:bg-slate-800">
                      <Download className="size-3.5" /> .csv
                    </button>
                  </span>
                )}
              </div>

              {busy && (
                <p role="status" className="mt-4 flex items-center gap-2 text-sm text-slate-400">
                  <Loader2 className="size-4 animate-spin" /> Mencocokkan versi dengan CVE, {Math.round(progress * 100)}%
                </p>
              )}
              {error && (
                <p className="mt-4 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-300">
                  Sebagian data CVE gagal dimuat, jadi daftar ini belum lengkap. <button onClick={retry} className="underline">Coba lagi</button>
                </p>
              )}

              {nuclei && listed.length > 1 && (
                <div className="mt-4 rounded-xl border border-slate-800 bg-slate-900/40 p-3">
                  <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-300">
                    Tes semua yang punya template sekaligus
                    {targets.length > 0 && (
                      <CopyButton text={`${targets.join("\n")}\n`} label="Salin isi targets.txt" className="text-xs text-cyan-300 hover:text-cyan-200">{`Salin ${targets.length} target untuk targets.txt`}</CopyButton>
                    )}
                  </div>
                  <Command text={nuclei} />
                </div>
              )}

              <div className="mt-4 space-y-3">
                {shown.slice(0, limit).map((f) => <FindingCard key={f.cve.cve} f={f} fresh={fresh.has(f.cve.cve)} />)}
              </div>
              {shown.length > limit && (
                <button onClick={() => setLimit(limit + 100)} className="mt-3 w-full rounded-lg border border-slate-800 py-2.5 text-sm text-slate-300 hover:bg-slate-900">
                  Tampilkan {Math.min(100, shown.length - limit)} lagi dari {shown.length}
                </button>
              )}
              {!busy && !error && !listed.length && (
                <div className="mt-4 rounded-xl border border-slate-800 px-4 py-10 text-center text-sm text-slate-400">
                  {gap || unknown ? <TriangleAlert className="mx-auto mb-2 size-6 text-amber-400" /> : <ShieldCheck className="mx-auto mb-2 size-6 text-emerald-400" />}
                  {show === "armed" && scope.length > 0
                    ? `Tidak ada yang punya exploit publik. ${scope.length} CVE lain ada di "Semua".`
                    : gap
                      ? "Belum ada CVE yang cocok di data yang sudah masuk."
                      : unknown
                        ? `Tidak ada CVE yang cocok, tapi ${unknown} komponen tidak dikenali. Cek namanya di daftar komponen.`
                        : "Tidak ada CVE di basis data yang cocok dengan versi ini."}
                </div>
              )}

              <ul className="mt-5 space-y-1.5 text-xs text-slate-500">
                {[...hidden].map(([c, n]) => (
                  <li key={c.id}>
                    <button onClick={() => setSelected(c.id)} className="text-left text-amber-200/80 hover:underline">
                      {n} CVE {c.name} lain disembunyikan karena versinya belum diketahui. Lihat semua, atau isi versinya di daftar komponen.
                    </button>
                  </li>
                ))}
                {result.ruledOut > 0 && <li>{result.ruledOut} CVE dilewati karena versinya tidak terdampak.</li>}
                {result.truncated.map((t) => (
                  <li key={t.product.join("|")}>{productLabel(t.product)}: dibandingkan dengan {t.compared} CVE teratas dari {t.total}.</li>
                ))}
                <li className="flex gap-1.5">
                  <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
                  Ini perbandingan nomor versi, bukan bukti. Verifikasi ke target, dan tes hanya sistem yang kamu punya izinnya.
                </li>
                <li>Isi basis data: CVE di CISA KEV, Metasploit, nuclei, dan Exploit-DB (sejak 2010), plus CVE berat yang bisa diserang lewat jaringan sejak 2024.</li>
              </ul>
            </>
          )}
        </div>
      </div>
    </>
  );
}

function Saved({ engagements, go }: { engagements: EngagementSummary[]; go: Props["go"] }) {
  if (!engagements.length) {
    return (
      <div className="rounded-xl border border-dashed border-slate-800 px-5 py-10 text-center text-sm text-slate-500">
        Belum ada engagement tersimpan. Kalau disimpan, stack klien dicek ulang tiap ada CVE atau exploit baru, dan kamu dikabari lewat Telegram.
      </div>
    );
  }
  return (
    <section>
      <h3 className="mb-3 text-sm font-semibold text-slate-300">Engagement tersimpan</h3>
      <ul className="grid gap-3 sm:grid-cols-2">
        {engagements.map((e) => (
          <li key={e.id}>
            <button onClick={() => go("stack", String(e.id))} className="block w-full rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-left transition hover:border-slate-600">
              <span className="flex items-center gap-2">
                <span className="truncate font-medium text-slate-100">{e.name}</span>
                {e.alert && <Bell className="size-3.5 shrink-0 text-slate-400" aria-label="alert Telegram aktif" />}
                <FreshBadge n={e.fresh} what="CVE baru" className="ml-auto" />
              </span>
              <span className="mt-1 block text-xs text-slate-500">
                {e.components} komponen, terakhir dibuka {relTime(e.checked_at)}
                {e.fresh > 0 && <span className="text-cyan-300"> · {e.fresh} CVE baru sejak itu</span>}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
