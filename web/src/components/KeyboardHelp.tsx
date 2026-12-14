import { X } from "lucide-react";

export const SHORTCUTS: [string, string][] = [
  ["j / k", "Item berikutnya / sebelumnya"],
  ["Enter atau o", "Buka panel detail"],
  ["v", "Buka sumber di tab baru"],
  ["m", "Tandai dibaca / belum"],
  ["b", "Bookmark"],
  ["/", "Cari"],
  ["r", "Muat ulang"],
  ["Esc", "Tutup panel"],
  ["?", "Tampilkan bantuan ini"],
];

export function KeyboardHelp({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm" onClick={onClose}>
      <div role="dialog" aria-label="Shortcut keyboard" className="w-full max-w-sm rounded-xl border border-slate-800 bg-[#0d1526] p-5" onClick={(e) => e.stopPropagation()}>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="font-semibold">Shortcut keyboard</h2>
          <button onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-800" aria-label="Tutup">
            <X className="size-4" />
          </button>
        </div>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
          {SHORTCUTS.map(([k, d]) => (
            <div key={k} className="contents">
              <dt>
                <kbd className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-xs text-slate-200">{k}</kbd>
              </dt>
              <dd className="text-slate-300">{d}</dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  );
}
