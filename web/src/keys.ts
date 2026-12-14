// Pure mapping from a keydown to an app action, so it can be unit-tested without a DOM.
export type KeyAction = "next" | "prev" | "detail" | "visit" | "read" | "bookmark" | "search" | "refresh" | "help";

const MAP: Record<string, KeyAction> = {
  j: "next", k: "prev", Enter: "detail", o: "detail", v: "visit", m: "read", b: "bookmark", "/": "search", r: "refresh", "?": "help",
};

export function keyAction(e: { key: string; ctrlKey?: boolean; metaKey?: boolean; altKey?: boolean; target?: unknown }): KeyAction | null {
  if (e.ctrlKey || e.metaKey || e.altKey) return null;
  const t = e.target as { tagName?: string; isContentEditable?: boolean } | null | undefined;
  if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName ?? ""))) return null;
  return MAP[e.key] ?? null;
}

export function moveCursor(cur: number, action: "next" | "prev", length: number): number {
  if (!length) return -1;
  if (action === "next") return Math.min(cur + 1, length - 1);
  return cur <= 0 ? 0 : cur - 1;
}
