// Rows of v_items as the API returns them.
const json = (v: unknown, empty: string) => JSON.parse((v as string) || empty);

export function parseItem(row: Record<string, unknown>): Record<string, unknown> & { id: string } {
  return {
    ...row,
    id: row.id as string,
    tags: json(row.tags, "[]"),
    extra: json(row.extra, "{}"),
    watch_hits: json(row.watch_hits, "[]"),
    events: json(row.events, "[]"),
    in_kev: !!row.in_kev,
    has_exploit: !!row.has_exploit,
    is_critical: !!row.is_critical,
    is_followed: !!row.is_followed,
  };
}
