import { useState } from "react";
import { btn, btnPrimary, Switch } from "./ui";

/** Gives the current filter combination a name, with an optional Telegram alert for new matches. */
export function SaveView({ suggestion, onSave, onClose }: { suggestion: string; onSave: (name: string, alert: boolean) => Promise<void>; onClose: () => void }) {
  const [name, setName] = useState(suggestion);
  const [alert, setAlert] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await onSave(name.trim(), alert);
    } catch (err) {
      setError(String(err).includes("409") ? "Sudah ada 30 filter tersimpan. Hapus satu dulu di Pengaturan." : "Gagal menyimpan. Coba lagi.");
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl border border-cyan-500/30 bg-cyan-950/10 p-3">
      <input
        autoFocus
        value={name}
        onChange={(e) => setName(e.target.value)}
        maxLength={40}
        aria-label="Nama filter"
        placeholder="Nama filter"
        className="min-w-0 flex-1 basis-48 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm outline-none focus:border-cyan-500"
      />
      <Switch on={alert} onChange={setAlert} label="Kabari lewat Telegram kalau ada yang baru" />
      <div className="ml-auto flex gap-2">
        <button type="button" onClick={onClose} className={btn}>Batal</button>
        <button disabled={busy || !name.trim()} className={btnPrimary}>Simpan</button>
      </div>
      {error && <p className="basis-full text-sm text-red-300">{error}</p>}
    </form>
  );
}
