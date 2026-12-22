// Escalations of a CVE (item_event): labels shared by the feed, the detail panel and Telegram.
export type EventKind = "kev" | "active" | "metasploit" | "exploit" | "nuclei" | "epss" | "critical" | "poc";

export interface ItemEvent {
  kind: EventKind;
  at: string;
  detail: string | null;
}

/** Most telling first; also the order for the badge when several happened in the same run. */
export const EVENT_KINDS: readonly EventKind[] = ["kev", "active", "metasploit", "exploit", "nuclei", "epss", "critical", "poc"];

const LABEL: Record<EventKind, string> = {
  kev: "Masuk CISA KEV",
  active: "Eksploitasi aktif",
  metasploit: "Modul Metasploit terbit",
  exploit: "Exploit publik terbit",
  nuclei: "Template nuclei terbit",
  epss: "EPSS melonjak",
  critical: "Skor naik jadi kritis",
  poc: "PoC publik muncul",
};
export const eventLabel = (kind: string): string => LABEL[kind as EventKind] ?? kind;

/** "3.2% jadi 41%", "Tenggat patch CISA 5 Jan 2027". */
export function eventDetail(e: Pick<ItemEvent, "kind" | "detail">): string | null {
  if (!e.detail) return null;
  if (e.kind === "epss") {
    const [from, to] = e.detail.split(">").map(Number);
    return Number.isFinite(from) && Number.isFinite(to) ? `${+from.toFixed(1)}% jadi ${+to.toFixed(1)}%` : null;
  }
  if (e.kind === "critical") return `CVSS ${e.detail}`;
  if (e.kind === "kev" && /^\d{4}-\d{2}-\d{2}/.test(e.detail)) {
    const day = new Intl.DateTimeFormat("id-ID", { dateStyle: "medium", timeZone: "UTC" }).format(new Date(`${e.detail.slice(0, 10)}T00:00:00Z`));
    return `Tenggat patch dari CISA: ${day}`;
  }
  return null;
}

/** The event to put on the card: the newest run, and the most telling kind in it. */
export function headlineEvent(events: readonly ItemEvent[]): ItemEvent | null {
  if (!events.length) return null;
  const latest = Math.max(...events.map((e) => Date.parse(e.at)));
  const run = events.filter((e) => latest - Date.parse(e.at) < 6 * 3600_000);
  return [...run].sort((a, b) => EVENT_KINDS.indexOf(a.kind) - EVENT_KINDS.indexOf(b.kind))[0];
}
