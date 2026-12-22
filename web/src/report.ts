// "Cek Stack" as Markdown for a pentest report and as CSV for a spreadsheet. Pure functions.
import { cweName } from "./cwe";
import { wib } from "./format";
import { edbUrl, nvdUrl } from "./links";
import { productLabel } from "./products";
import { hasWeapon, verdictText, type ComponentRow, type Finding, type Hit } from "./stackCheck";
import { rangeLabel } from "./versions";

/** CVE names and scanner banners are other people's text: keep them from turning into Markdown, HTML or table cells. */
const md = (text: string): string => text.replace(/\s+/g, " ").trim().replace(/[\\`|<>[\]]/g, "\\$&");

const place = (at: readonly string[], max = 10) => (at.length ? at.slice(0, max).join(", ") + (at.length > max ? ` (+${at.length - max} lagi)` : "") : "");
const versioned = (h: Hit) => `${h.component.name}${h.component.version ? ` ${h.component.version}` : ""}`;
export const findingTitle = (f: Finding) => f.cve.name || f.cve.title || f.cve.cve;

const pct = (x: number) => `${(x * 100).toFixed(x < 0.1 ? 1 : 0)}%`;

function exploitLine(f: Finding): string {
  const { cve, msf, nuclei, edb } = f.cve;
  return [
    ...msf.map((m) => `Metasploit \`${m.path}\``),
    nuclei && `nuclei \`${cve}\``,
    ...edb.map((e) => `[EDB-${e.id}](${edbUrl(e.id)})`),
  ].filter(Boolean).join(", ");
}

function threatLine({ cve: c }: Finding): string {
  return [
    c.kev && `CISA KEV sejak ${c.kev}`,
    c.ransomware ? "dipakai kampanye ransomware" : "",
    !c.kev && c.ssvc?.startsWith("active") && "dieksploitasi aktif menurut CISA (SSVC)",
    c.epss != null && c.epss >= 0.01 && `EPSS ${pct(c.epss)}`,
  ].filter(Boolean).join(", ");
}

function detail(f: Finding, n: number): string {
  const c = f.cve;
  const lines = [`### ${n}. ${c.cve}: ${md(findingTitle(f))}`, ""];
  const add = (label: string, value: string | null | undefined | false) => value && lines.push(`- **${label}**: ${value}`);
  for (const h of f.hits) {
    const text = [md(versioned(h)), h.component.at.length ? `di ${md(place(h.component.at))}` : "", `(${verdictText(h).label.toLowerCase()}${h.range ? `, rentan: ${md(rangeLabel(h.range))}` : ""})`];
    add("Komponen", text.filter(Boolean).join(" "));
  }
  add("Perbaikan", [...new Set(f.hits.map((h) => h.fix && `${md(h.related ? productLabel(h.product) : h.component.name)} ${md(h.fix)}`).filter(Boolean))].join(", "));
  add("CVSS", c.cvss != null && `${c.cvss.toFixed(1)}${c.vector ? ` (\`${md(c.vector)}\`)` : ""}`);
  add("Ancaman", threatLine(f));
  add("Exploit", exploitLine(f));
  add("Kelas bug", c.cwes.map((x) => `${x}${cweName(x) ? ` ${cweName(x)}` : ""}`).join(", "));
  add("Referensi", nvdUrl(c.cve));
  return lines.join("\n");
}

export interface ReportInput {
  name: string;
  components: readonly ComponentRow[];
  findings: readonly Finding[];
  /** CVEs that were left out because the version is not affected. */
  ruledOut: number;
  /** What the list was narrowed to on the screen. */
  scope: string;
  /** What is missing from the knowledge base (kbGap). */
  gap?: string | null;
  now: Date;
}

const MAX_DETAILS = 100;

export function toMarkdown({ name, components, findings, ruledOut, scope, gap, now }: ReportInput): string {
  const sure = findings.filter((f) => f.verdict === "yes" || f.verdict === "maybe");
  const open = findings.filter((f) => f.verdict === "unknown");
  const armed = findings.filter((f) => hasWeapon(f.cve)).length;
  const of = (c: ComponentRow) => findings.filter((f) => f.hits.some((h) => h.component === c));
  const out = [
    `# Cek Stack: ${md(name)}`,
    "",
    `Dibuat ${wib(now.toISOString())} WIB dengan ReconFeed.`,
    "",
    `- Isi: ${scope}`,
    `- ${components.length} komponen, ${findings.length} CVE, ${armed} di antaranya punya exploit, template deteksi, atau sudah dieksploitasi`,
    `- ${ruledOut} CVE lain dilewati karena versinya tidak terdampak`,
    "",
    "## Komponen",
    "",
    "| Komponen | Versi | Lokasi | CVE | Punya exploit |",
    "|---|---|---|---:|---:|",
    ...components.map((c) => {
      const own = of(c);
      const count = c.state === "unknown" ? "tidak dikenal" : String(own.length);
      return `| ${md(c.name)} | ${md(c.version ?? "?")} | ${md(place(c.at, 5)) || "-"} | ${count} | ${own.filter((f) => hasWeapon(f.cve)).length} |`;
    }),
  ];
  if (sure.length) out.push("", "## Temuan", "", sure.slice(0, MAX_DETAILS).map((f, i) => detail(f, i + 1)).join("\n\n"));
  if (sure.length > MAX_DETAILS) out.push("", `${sure.length - MAX_DETAILS} temuan lain tidak ditulis di sini. Pakai CSV untuk daftar lengkapnya.`);
  if (open.length) {
    out.push(
      "", "## Perlu dicek manual", "",
      "Versinya belum diketahui atau catatan CVE tidak menyebut versi yang bisa dibandingkan.", "",
      "| CVE | Judul | Komponen | CVSS | Exploit |", "|---|---|---|---:|---|",
      ...open.slice(0, MAX_DETAILS).map((f) =>
        `| [${f.cve.cve}](${nvdUrl(f.cve.cve)}) | ${md(findingTitle(f))} | ${md(versioned(f.hits[0]))} | ${f.cve.cvss?.toFixed(1) ?? "-"} | ${exploitLine(f) || "-"} |`),
    );
    if (open.length > MAX_DETAILS) out.push("", `${open.length - MAX_DETAILS} CVE lain tidak ditulis di sini. Pakai CSV untuk daftar lengkapnya.`);
  }
  out.push(
    "", "## Catatan", "",
    ...(gap ? [`- ${gap}`] : []),
    "- Hasil ini membandingkan nomor versi, bukan bukti kerentanan. Verifikasi dulu ke target sebelum ditulis sebagai temuan.",
    "- Paket dari distro Linux sering sudah ditambal tanpa ganti nomor versi, jadi cek changelog paketnya.",
    "- CVE tanpa exploit publik hanya ikut kalau berat, bisa diserang lewat jaringan, dan terbit sejak 2024.",
    "",
  );
  return out.join("\n");
}

/** A spreadsheet runs cells that start with these as formulas. */
const cell = (value: string | number | null | undefined): string => {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  const safe = /^[=+\-@\t]/.test(text) ? `'${text}` : text;
  return /[",;\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
};

const CSV_HEAD = ["cve", "judul", "komponen", "versi", "lokasi", "status", "versi_rentan", "perbaikan", "cvss", "vektor", "epss", "kev", "ransomware", "ssvc", "metasploit", "nuclei", "exploitdb", "cwe", "url"];

/** One row per CVE and component. */
export function toCsv(findings: readonly Finding[]): string {
  const rows = findings.flatMap((f) =>
    f.hits.map((h) => [
      f.cve.cve, findingTitle(f), h.component.name, h.component.version, h.component.at.join(" "), verdictText(h).label, h.range && rangeLabel(h.range), h.fix,
      f.cve.cvss, f.cve.vector, f.cve.epss, f.cve.kev, f.cve.ransomware ? "ya" : "", f.cve.ssvc, f.cve.msf.map((m) => m.path).join(" "), f.cve.nuclei ? f.cve.cve : "",
      f.cve.edb.map((e) => e.id).join(" "), f.cve.cwes.join(" "), nvdUrl(f.cve.cve),
    ]));
  // The byte order mark makes Excel read it as UTF-8.
  return `\uFEFF${[CSV_HEAD, ...rows].map((r) => r.map(cell).join(",")).join("\r\n")}\r\n`;
}

/** "Klien A / Des" -> "cek-stack-klien-a-des-2026-12-22" */
export function reportFileName(name: string, now: Date): string {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40);
  return `cek-stack-${slug ? `${slug}-` : ""}${new Intl.DateTimeFormat("sv-SE", { timeZone: "Asia/Jakarta", dateStyle: "short" }).format(now)}`;
}

// --- Targets ----------------------------------------------------------------------------------------------------------
// Host names in a scan come from DNS records that the other side controls; only plain host:port goes into a command.
const HOST_RE = /^(?:[A-Za-z0-9][\w.-]{0,200}|\[[0-9A-Fa-f:]{2,45}\])(?::\d{1,5})?$/;
export const targetsOf = (findings: readonly Finding[]): string[] =>
  [...new Set(findings.flatMap((f) => f.hits.flatMap((h) => h.component.at)))].filter((a) => HOST_RE.test(a));
