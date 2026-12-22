import { Activity, Send, Trash2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import { activeFilters, parseFilters, TAB_KEYS } from "../filters";
import { relTime, sourceLabel } from "../format";
import type { AlertSettings, FeedHealth, FeedStatus, HealthReport, SavedView, Stats, WatchTerm } from "../types";
import { NAV } from "./Sidebar";
import { btn, Switch } from "./ui";

const FEED_STATUS: Record<FeedStatus, { label: string; dot: string; hint: string }> = {
  ok: { label: "normal", dot: "bg-emerald-400", hint: "Entri terbaru masih dalam batas wajar" },
  stale: { label: "basi", dot: "bg-amber-400", hint: "Feed menjawab, tapi entri terbarunya sudah lama: kemungkinan berhenti update" },
  empty: { label: "kosong", dot: "bg-amber-400", hint: "Feed menjawab tanpa entri sama sekali" },
  error: { label: "gagal", dot: "bg-red-500", hint: "Fetch terakhir gagal" },
  unknown: { label: "belum ada data", dot: "bg-slate-500", hint: "Belum pernah berhasil diambil" },
};

function feedDetail(f: FeedHealth): string {
  if (f.status === "error") return f.error ?? "";
  const parts = [];
  if (f.entries != null) parts.push(`${f.entries} entri`);
  if (f.newest_at) parts.push(`terbaru ${relTime(f.newest_at)}`);
  parts.push(f.last_new_at ? `item baru ${relTime(f.last_new_at)}` : "belum pernah ada item baru");
  return parts.join(" · ");
}

/** Per-source last run plus per-feed health, so a feed that silently stopped publishing is visible. */
function SourceHealth({ open, stats }: { open: boolean; stats: Stats | null }) {
  const [health, setHealth] = useState<HealthReport | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!open) return;
    api.health().then(setHealth).catch((e) => setErr(String(e)));
  }, [open]);
  const sources = health?.sources ?? stats?.sources ?? [];
  const failing = new Set(health?.failing ?? []);
  const feeds = health?.feeds ?? [];
  const problems = feeds.filter((f) => f.status !== "ok").length;

  return (
    <section className="mb-7">
      <h3 className="mb-1 flex items-center gap-2 font-medium">
        <Activity className="size-4" /> Kesehatan sumber
      </h3>
      {health?.stalled && (
        <p className="mb-2 rounded-lg border border-red-500/40 bg-red-950/30 px-3 py-2 text-sm text-red-200">
          Tidak ada fetch dalam {health.stale_hours} jam terakhir. Cek workflow <i>fetch</i> di GitHub Actions.
        </p>
      )}
      <ul className="mb-4 space-y-1.5 text-sm">
        {sources.map((s) => {
          const ok = s.last_status === "ok" && !failing.has(s.source);
          const partial = s.last_status?.startsWith("partial");
          return (
            <li key={s.source} className="flex items-center gap-2">
              <span className={`size-2 shrink-0 rounded-full ${ok ? "bg-emerald-400" : partial ? "bg-amber-400" : "bg-red-500"}`} />
              <span className="font-medium">{sourceLabel(s.source)}</span>
              <span className="ml-auto text-xs text-slate-500" title={s.last_status}>
                {s.last_count} item · {relTime(s.last_run)}
              </span>
            </li>
          );
        })}
      </ul>
      {feeds.length > 0 && (
        <>
          <h4 className="mb-2 text-xs font-semibold tracking-wide text-slate-400 uppercase">
            Feed ({feeds.length}){problems > 0 && <span className="ml-1.5 normal-case text-amber-300">· {problems} perlu dicek</span>}
          </h4>
          <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800 text-sm" aria-label="Kesehatan feed">
            {feeds.map((f) => {
              const st = FEED_STATUS[f.status];
              return (
                <li key={`${f.source}:${f.feed}`} className="px-3 py-2" data-feed={f.feed} data-status={f.status}>
                  <div className="flex items-center gap-2">
                    <span className={`size-2 shrink-0 rounded-full ${st.dot}`} title={st.hint} />
                    <span className="font-medium">{sourceLabel(f.feed)}</span>
                    <span className={`ml-auto text-xs ${f.status === "ok" ? "text-slate-500" : "text-amber-300"}`} title={st.hint}>
                      {st.label}
                    </span>
                  </div>
                  <p className="mt-0.5 truncate pl-4 text-xs text-slate-500" title={feedDetail(f)}>
                    {feedDetail(f)}
                  </p>
                </li>
              );
            })}
          </ul>
          <p className="mt-2 text-xs text-slate-500">
            "Basi" = entri terbaru lebih tua dari batas feed itu (berita 3 hari, riset/PSIRT lebih longgar). Atur di{" "}
            <code>sources.yaml</code> lewat <code>stale_days</code>.
          </p>
        </>
      )}
      {err && <p className="text-xs text-red-400">{err}</p>}
    </section>
  );
}

const ESCALATION: { value: AlertSettings["escalation"]; label: string; hint: string }[] = [
  { value: "kev", label: "Masuk KEV dan watchlist", hint: "Semua CVE yang masuk CISA KEV, plus eskalasi apa pun yang cocok dengan watchlist" },
  { value: "watch", label: "Watchlist saja", hint: "Hanya CVE yang cocok dengan watchlist" },
  { value: "off", label: "Mati", hint: "Tidak ada alert eskalasi" },
];

/** What Telegram is used for besides the daily digest. */
function Alerts({ open }: { open: boolean }) {
  const [alerts, setAlerts] = useState<AlertSettings | null>(null);
  const [telegram, setTelegram] = useState(true);
  const [msg, setMsg] = useState("");
  useEffect(() => {
    if (!open) return;
    api.settings().then((s) => (setAlerts(s.alerts), setTelegram(s.telegram))).catch((e) => setMsg(String(e)));
  }, [open]);
  const save = (patch: Partial<AlertSettings>) => {
    if (!alerts) return;
    const next = { ...alerts, ...patch };
    setAlerts(next);
    api.saveSettings(next).catch(() => {
      setAlerts(alerts);
      setMsg("Gagal menyimpan. Coba lagi.");
    });
  };
  const sample = async () => {
    setMsg("Mengirim…");
    const r = await api.testAlert().catch((e) => ({ sent: false, reason: String(e) }));
    setMsg(r.sent ? "Contoh alert terkirim ✔" : `Tidak terkirim: ${r.reason}`);
  };

  return (
    <section className="mb-7">
      <h3 className="mb-1 font-medium">Alert Telegram</h3>
      <p className="mb-3 text-sm text-slate-400">Dicek tiap 2 jam. Antara 22.00 dan 06.00 WIB pesannya masuk tanpa suara.</p>
      {!telegram && (
        <p className="mb-3 rounded-lg border border-amber-500/40 bg-amber-950/20 px-3 py-2 text-sm text-amber-100">
          Bot Telegram belum dipasang, jadi belum ada yang terkirim. Isi secret <code>TELEGRAM_BOT_TOKEN</code> dan <code>TELEGRAM_CHAT_ID</code> di GitHub
          Actions, lalu jalankan ulang workflow <i>deploy</i>.
        </p>
      )}
      {alerts && (
        <>
          <fieldset className="space-y-1.5">
            <legend className="mb-1.5 text-sm text-slate-300">Eskalasi CVE</legend>
            {ESCALATION.map((o) => (
              <label key={o.value} className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800 px-3 py-2 text-sm has-checked:border-cyan-500/60 has-checked:bg-cyan-500/10">
                <input type="radio" name="escalation" checked={alerts.escalation === o.value} onChange={() => save({ escalation: o.value })} className="mt-1 accent-cyan-500" />
                <span>
                  <span className="block font-medium text-slate-200">{o.label}</span>
                  <span className="text-xs text-slate-500">{o.hint}</span>
                </span>
              </label>
            ))}
          </fieldset>
          <div className="mt-3">
            <Switch on={alerts.programs} onChange={(programs) => save({ programs })} label="Perubahan scope program bounty yang diikuti" />
          </div>
          <p className="mt-3 text-xs text-slate-500">Alert untuk filter tersimpan dan engagement dinyalakan di filter atau engagement-nya sendiri.</p>
          <button onClick={sample} className={`mt-3 ${btn}`}>
            <Send className="size-4" /> Kirim contoh alert
          </button>
        </>
      )}
      {msg && <p className="mt-2 text-sm text-slate-400">{msg}</p>}
    </section>
  );
}

/** "CVE & Advisory, "fortinet", Kritis" */
function describe(query: string): string {
  const f = parseFilters(query, TAB_KEYS);
  return [f.tab !== "all" && NAV.find((n) => n.key === f.tab)?.label, f.q && `"${f.q}"`, ...activeFilters(f, sourceLabel).map((c) => c.label)].filter(Boolean).join(", ");
}

function Views({ views, onViews }: { views: SavedView[]; onViews: () => Promise<unknown> }) {
  const [msg, setMsg] = useState("");
  const change = (work: Promise<unknown>) => work.then(onViews).then(() => setMsg(""), () => setMsg("Gagal menyimpan. Coba lagi."));
  return (
    <section className="mb-7">
      <h3 className="mb-1 font-medium">Filter tersimpan</h3>
      <p className="mb-3 text-sm text-slate-400">Pasang filter di feed, lalu klik "Simpan filter" di sebelah chip-nya.</p>
      <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800">
        {views.map((v) => (
          <li key={v.id} className="flex items-center gap-3 px-3 py-2 text-sm">
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{v.name}</span>
              <span className="block truncate text-xs text-slate-500">{describe(v.query)}</span>
            </span>
            <Switch on={v.alert} onChange={(alert) => change(api.putView(v.id, { alert }))} label="Alert" />
            <button onClick={() => change(api.delView(v.id))} className="rounded p-1 text-slate-500 hover:text-red-400" aria-label={`Hapus filter ${v.name}`}>
              <Trash2 className="size-4" />
            </button>
          </li>
        ))}
        {!views.length && <li className="px-3 py-2 text-sm text-slate-500">Belum ada.</li>}
      </ul>
      {msg && <p className="mt-2 text-sm text-red-300">{msg}</p>}
    </section>
  );
}

interface Props {
  open: boolean;
  onClose: () => void;
  stats: Stats | null;
  views: SavedView[];
  onViews: () => Promise<unknown>;
  onChanged: () => void;
}

export function SettingsSheet({ open, onClose, stats, views, onViews, onChanged }: Props) {
  const [terms, setTerms] = useState<WatchTerm[]>([]);
  const [term, setTerm] = useState("");
  const [kind, setKind] = useState("vendor");
  const [weight, setWeight] = useState(30);
  const [msg, setMsg] = useState("");

  const load = () => api.watchlist().then(setTerms).catch((e) => setMsg(String(e)));
  useEffect(() => {
    if (open) load();
  }, [open]);

  if (!open) return null;

  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    if (term.trim().length < 2) return;
    await api.addWatch(term.trim(), kind, weight);
    setTerm("");
    await load();
    onChanged();
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-sm" onClick={onClose}>
      <aside
        className="h-full w-full max-w-md overflow-y-auto border-l border-slate-800 bg-[#0d1526] p-5"
        onClick={(e) => e.stopPropagation()}
        aria-label="Pengaturan"
      >
        <div className="mb-5 flex items-center justify-between">
          <h2 className="text-lg font-semibold">Pengaturan</h2>
          <button onClick={onClose} className="rounded-md p-1.5 hover:bg-slate-800" aria-label="Tutup">
            <X className="size-5" />
          </button>
        </div>

        <section className="mb-7">
          <h3 className="mb-1 font-medium">Watchlist</h3>
          <p className="mb-3 text-sm text-slate-400">Item yang menyebut kata ini naik prioritasnya dan diberi tanda ★.</p>
          <form onSubmit={add} className="mb-3 flex flex-wrap gap-2">
            <input
              value={term}
              onChange={(e) => setTerm(e.target.value)}
              placeholder="mis. Fortinet, Laravel"
              maxLength={60}
              className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm outline-none focus:border-cyan-500"
            />
            <select value={kind} onChange={(e) => setKind(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-900 px-2 text-sm">
              <option value="vendor">Vendor</option>
              <option value="product">Produk</option>
              <option value="keyword">Kata kunci</option>
            </select>
            <select value={weight} onChange={(e) => setWeight(Number(e.target.value))} className="rounded-lg border border-slate-700 bg-slate-900 px-2 text-sm" aria-label="Bobot">
              {[10, 20, 30, 40, 60].map((w) => (
                <option key={w} value={w}>+{w}</option>
              ))}
            </select>
            <button className="rounded-lg bg-cyan-600 px-3 py-2 text-sm font-medium text-white hover:bg-cyan-500">Tambah</button>
          </form>
          <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800">
            {terms.map((t) => (
              <li key={t.id} className="flex items-center gap-2 px-3 py-2 text-sm">
                <span className="font-medium">{t.term}</span>
                <span className="text-xs text-slate-500">{t.kind} · +{t.weight}</span>
                <button
                  onClick={async () => {
                    await api.delWatch(t.id);
                    await load();
                    onChanged();
                  }}
                  className="ml-auto rounded p-1 text-slate-500 hover:text-red-400"
                  aria-label={`Hapus ${t.term}`}
                >
                  <Trash2 className="size-4" />
                </button>
              </li>
            ))}
            {!terms.length && <li className="px-3 py-2 text-sm text-slate-500">Belum ada.</li>}
          </ul>
        </section>

        <Views views={views} onViews={onViews} />
        <Alerts open={open} />

        <section className="mb-7">
          <h3 className="mb-1 font-medium">Digest harian</h3>
          <p className="mb-3 text-sm text-slate-400">Dikirim ke Telegram tiap 07.00 WIB.</p>
          <button
            onClick={async () => {
              const r = await api.testDigest();
              setMsg(r.sent ? "Digest terkirim ✔" : `Tidak terkirim: ${r.reason}`);
            }}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800"
          >
            <Send className="size-4" /> Kirim digest sekarang
          </button>
          {msg && <p className="mt-2 text-sm text-slate-400">{msg}</p>}
        </section>

        <SourceHealth open={open} stats={stats} />
      </aside>
    </div>
  );
}
