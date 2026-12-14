// Watchlist matching rule, shared by the Worker (terms added from the UI) and the demo build. Same rule
// as fetcher/reconfeed/watch.py: whole word, case-insensitive, over "title summary tags".

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function termPattern(term: string): RegExp {
  return new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRe(term.trim())}(?![\\p{L}\\p{N}_])`, "iu");
}

export function watchText(title: string, summary: string | null, tags: string[]): string {
  return `${title} ${summary ?? ""} ${tags.join(" ")}`;
}
