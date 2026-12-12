import { Check, Copy, ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { SetupInfo } from "../api";

function CopyRow({ name, value }: { name: string; value?: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
      <p className="mb-1 font-mono text-xs text-slate-400">{name}</p>
      <div className="flex items-center gap-2">
        <code className="min-w-0 flex-1 font-mono text-sm break-all text-cyan-200">{value ?? "tidak terdeteksi"}</code>
        {value && (
          <button
            onClick={async () => {
              await navigator.clipboard.writeText(value);
              setDone(true);
              setTimeout(() => setDone(false), 1500);
            }}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
            aria-label={`Salin ${name}`}
          >
            {done ? <Check className="size-4 text-emerald-400" /> : <Copy className="size-4" />}
          </button>
        )}
      </div>
    </div>
  );
}

export function SetupScreen({ info }: { info: SetupInfo }) {
  return (
    <div className="mx-auto max-w-lg py-16">
      <div className="mb-5 flex items-center gap-3">
        <span className="grid size-10 place-items-center rounded-xl bg-cyan-500/15">
          <ShieldCheck className="size-5 text-cyan-300" />
        </span>
        <div>
          <h2 className="text-lg font-semibold">Satu langkah lagi</h2>
          <p className="text-sm text-slate-400">Cloudflare Access sudah aktif. API belum menampilkan data sampai dua nilai ini diisi.</p>
        </div>
      </div>
      <div className="space-y-3">
        <CopyRow name="ACCESS_TEAM_DOMAIN" value={info.detected.team_domain} />
        <CopyRow name="ACCESS_AUD" value={info.detected.aud} />
      </div>
      <ol className="mt-5 list-decimal space-y-1 pl-5 text-sm text-slate-400">
        <li>Simpan keduanya sebagai repository variable di GitHub (Settings → Secrets and variables → Actions → Variables).</li>
        <li>Jalankan ulang workflow deploy, lalu muat ulang halaman ini.</li>
      </ol>
      <p className="mt-4 text-xs text-slate-500">
        {info.verified ? "Token Access sudah diverifikasi dengan sertifikat tim." : "Nilai dibaca dari token Access pada permintaan ini."} Keduanya bukan
        rahasia; data tetap terkunci sampai konfigurasi lengkap.
      </p>
    </div>
  );
}
