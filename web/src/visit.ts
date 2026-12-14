// "New since your last visit": pure comparison (unit-tested). Storage lives in visitStore.ts.

export function isNewSince(fetchedAt: string | null | undefined, since: number | null): boolean {
  if (!since || !fetchedAt) return false;
  const t = Date.parse(fetchedAt);
  return Number.isFinite(t) && t > since;
}
