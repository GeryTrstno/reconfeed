import { FlaskConical } from "lucide-react";
import { useEffect, useState } from "react";
import { snapshotTime } from "../demo";
import { wib } from "../format";

const REPO = "https://github.com/GeryTrstno/reconfeed";

/** Shown only in the public demo build: what this page is and how fresh its data is. */
export function DemoBanner() {
  const [at, setAt] = useState<string | null>(null);
  useEffect(() => {
    snapshotTime().then(setAt).catch(() => undefined);
  }, []);
  return (
    <div className="border-b border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-100 sm:px-5 lg:px-8">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-x-2 gap-y-1">
        <FlaskConical className="size-3.5 shrink-0 text-amber-300" />
        <span className="font-semibold">Demo publik (read-only)</span>
        <span className="text-amber-200/80">
          Snapshot {at ? wib(at) : "…"} dari feed publik. Tanda baca, bookmark, engagement, dan filter yang kamu simpan hanya ada di tab ini.
        </span>
        <a href={REPO} target="_blank" rel="noopener noreferrer" className="font-medium text-amber-300 underline-offset-2 hover:underline">
          Kode di GitHub
        </a>
      </div>
    </div>
  );
}
