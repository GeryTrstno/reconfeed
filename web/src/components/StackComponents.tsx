import { Check, Pencil, Plus, X } from "lucide-react";
import { useMemo, useState } from "react";
import { productLabel, searchProducts, type ProductIndex, type ProductKey } from "../products";
import type { Component, ComponentRow } from "../stackCheck";
import { cleanVersion } from "../versions";

const same = (a: ProductKey, b: ProductKey) => a[0] === b[0] && a[1] === b[1];

/** Corrects what was recognised: the version, and the products of the knowledge base it is compared with. */
function Editor({ row, index, onSave, onClose }: { row: ComponentRow; index: ProductIndex; onSave: (c: Component) => void; onClose: () => void }) {
  const [version, setVersion] = useState(row.version ?? "");
  const [keys, setKeys] = useState<ProductKey[]>(row.keys);
  const [query, setQuery] = useState(row.keys.length ? "" : row.name);
  const hits = useMemo(() => searchProducts(query, index, 8).filter((r) => !keys.some((k) => same(k, [r[0], r[1]]))), [query, index, keys]);
  const save = (e: React.FormEvent) => {
    e.preventDefault();
    const v = cleanVersion(version);
    const { id, name, at, related } = row;
    onSave({ id, name, at, related, keys, version: v.version, distro: row.distro || v.distro, ...(v.version === row.version && row.alt ? { alt: row.alt } : {}), manual: true });
  };
  const input = "w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-sm outline-none focus:border-cyan-500";
  return (
    <form onSubmit={save} className="mt-2 space-y-3 rounded-lg border border-slate-700 bg-slate-950/40 p-3">
      <label className="block text-xs text-slate-400">
        Versi
        <input autoFocus={!row.version} value={version} onChange={(e) => setVersion(e.target.value)} placeholder="mis. 2.4.49" maxLength={60} className={`mt-1 ${input}`} />
      </label>
      <div className="text-xs text-slate-400">
        Dibandingkan dengan CVE milik
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {keys.map((k) => (
            <span key={k.join("|")} className="inline-flex items-center gap-1 rounded-md bg-cyan-500/15 py-0.5 pr-1 pl-2 text-cyan-100">
              {productLabel(k)}
              <button type="button" onClick={() => setKeys(keys.filter((x) => x !== k))} aria-label={`Hapus ${productLabel(k)}`} className="rounded p-0.5 hover:bg-cyan-500/30">
                <X className="size-3" />
              </button>
            </span>
          ))}
          {!keys.length && <span className="text-slate-500">Belum ada produk, jadi komponen ini tidak dicek.</span>}
        </div>
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Cari produk atau vendor" aria-label="Cari produk" className={`mt-2 ${input}`} />
        {hits.length > 0 && (
          <ul className="mt-1.5 divide-y divide-slate-800 overflow-hidden rounded-md border border-slate-800">
            {hits.map(([product, vendor, n]) => (
              <li key={`${product}|${vendor}`}>
                <button
                  type="button"
                  onClick={() => {
                    setKeys([...keys, [product, vendor]]);
                    setQuery("");
                  }}
                  className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left text-sm text-slate-200 hover:bg-slate-800"
                >
                  <Plus className="size-3.5 shrink-0 text-slate-500" />
                  <span className="truncate">{productLabel([product, vendor])}</span>
                  <span className="ml-auto shrink-0 text-xs text-slate-500">{n} CVE</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="flex justify-end gap-2">
        <button type="button" onClick={onClose} className="rounded-md px-2.5 py-1.5 text-sm text-slate-400 hover:text-slate-200">Batal</button>
        <button className="inline-flex items-center gap-1 rounded-md bg-cyan-600 px-2.5 py-1.5 text-sm font-medium text-white hover:bg-cyan-500">
          <Check className="size-3.5" /> Pakai
        </button>
      </div>
    </form>
  );
}

export interface ComponentCount {
  /** CVEs that may apply. */
  total: number;
  /** Those with an exploit, a detection template or exploitation in the wild. */
  armed: number;
}

interface Props {
  rows: ComponentRow[];
  counts: Map<Component, ComponentCount>;
  index: ProductIndex;
  /** Component whose findings are showing. */
  selected: string | null;
  onSelect: (id: string | null) => void;
  onCorrect: (c: Component) => void;
}

export function StackComponents({ rows, counts, index, selected, onSelect, onCorrect }: Props) {
  const [editing, setEditing] = useState<string | null>(null);
  const correct = (c: Component) => {
    setEditing(null);
    onCorrect(c);
  };
  const order = (r: ComponentRow) => (r.state === "unknown" ? 1 : r.state === "clean" ? 2 : 0);
  const sorted = [...rows].sort((a, b) => order(a) - order(b) || (counts.get(b)?.armed ?? 0) - (counts.get(a)?.armed ?? 0) || (counts.get(b)?.total ?? 0) - (counts.get(a)?.total ?? 0));

  return (
    <ul className="divide-y divide-slate-800/80 rounded-xl border border-slate-800 bg-slate-900/40">
      {sorted.map((r) => {
        const n = counts.get(r);
        const on = selected === r.id;
        return (
          <li key={r.id} className={`px-3 py-2.5 ${on ? "bg-cyan-500/10" : ""}`}>
            <div className="flex items-start gap-2">
              <button onClick={() => onSelect(on ? null : r.id)} disabled={r.state !== "ok"} aria-pressed={on} className="min-w-0 flex-1 text-left">
                <span className="flex flex-wrap items-baseline gap-x-2">
                  <span className="text-sm font-medium text-slate-100">{r.name}</span>
                  {r.version ? <code className="font-mono text-xs text-cyan-200">{r.version}</code> : r.state === "ok" && <span className="text-xs text-amber-300">tanpa versi</span>}
                  {r.distro && <span className="text-xs text-slate-500" title="Paket distro: tambalan keamanan dipasang tanpa ganti nomor versi">paket distro</span>}
                </span>
                {r.keys.length > 0 && (r.manual || r.keys[0][0] !== r.name.toLowerCase()) && (
                  <span className="mt-0.5 block truncate text-xs text-slate-500">
                    {productLabel(r.keys[0])}
                    {r.keys.length > 1 && ` +${r.keys.length - 1}`}
                  </span>
                )}
                {r.at.length > 0 && (
                  <span className="mt-0.5 block truncate font-mono text-[11px] text-slate-500" title={r.at.join("\n")}>
                    {r.at.slice(0, 2).join(", ")}
                    {r.at.length > 2 && ` +${r.at.length - 2}`}
                  </span>
                )}
              </button>
              {r.state === "ok" && n && (
                <span className="shrink-0 text-right text-xs">
                  {n.armed > 0 && <span className="block font-semibold text-red-300">{n.armed} exploit</span>}
                  <span className="block text-slate-500">{n.total ? `${n.total} CVE` : "tidak terdampak"}</span>
                </span>
              )}
              <button
                onClick={() => setEditing(editing === r.id ? null : r.id)}
                aria-label={`Koreksi ${r.name}`}
                title="Koreksi versi atau produk"
                className="shrink-0 rounded-md p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200"
              >
                <Pencil className="size-3.5" />
              </button>
            </div>
            {r.state === "clean" && <p className="mt-1 text-xs text-slate-500">Tidak ada CVE dengan exploit di basis data.</p>}
            {r.state === "unknown" && editing !== r.id && (
              <div className="mt-1 text-xs text-slate-400">
                Tidak ada di basis data. Bisa karena belum ada exploit publiknya, atau namanya ditulis lain.
                {r.suggestions.length > 0 && (
                  <span className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    Maksudnya
                    {r.suggestions.map(([product, vendor]) => (
                      <button
                        key={`${product}|${vendor}`}
                        onClick={() => {
                          const { state: _s, suggestions: _g, ...c } = r;
                          correct({ ...c, keys: [[product, vendor]], manual: true });
                        }}
                        className="rounded-md border border-slate-700 px-1.5 py-0.5 text-slate-200 hover:border-cyan-500"
                      >
                        {productLabel([product, vendor])}
                      </button>
                    ))}
                  </span>
                )}
              </div>
            )}
            {editing === r.id && <Editor row={r} index={index} onSave={correct} onClose={() => setEditing(null)} />}
          </li>
        );
      })}
    </ul>
  );
}
