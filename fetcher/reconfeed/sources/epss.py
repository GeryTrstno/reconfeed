"""FIRST EPSS scores — probability that a CVE is exploited in the next 30 days."""
from __future__ import annotations

import json

from ..http import PoliteClient

API = "https://api.first.org/data/v1/epss"
BATCH = 100


def scores(client: PoliteClient, cve_ids: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    ids = sorted(set(cve_ids))
    for i in range(0, len(ids), BATCH):
        resp = client.get(API, params={"cve": ",".join(ids[i:i + BATCH])}, min_interval=1.0)
        resp.raise_for_status()
        for row in resp.json().get("data", []):
            out[row["cve"]] = float(row["epss"])
    return out


UPDATE_CHUNK = 500


def refresh_stored(store, client: PoliteClient, days: int = 30, min_delta: float = 0.005) -> int:
    """EPSS is re-scored daily. Refresh stored CVEs that still matter (published in the last `days`
    days, or in KEV) and write back only scores that moved by at least `min_delta`."""
    rows = store.execute(
        """SELECT id, epss FROM items WHERE category = 'cve' AND id LIKE 'cve:CVE-%'
           AND (coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?) OR in_kev = 1)""",
        [f"-{days} days"],
    )
    current = {r["id"][4:]: r["epss"] for r in rows}
    fresh = scores(client, list(current))
    changed = {f"cve:{c}": v for c, v in fresh.items()
               if current.get(c) is None or abs(v - current[c]) >= min_delta}
    pairs = list(changed.items())
    for i in range(0, len(pairs), UPDATE_CHUNK):
        payload = json.dumps(dict(pairs[i:i + UPDATE_CHUNK]))
        store.execute(
            """UPDATE items SET epss = (SELECT j.value FROM json_each(?1) j WHERE j.key = items.id)
               WHERE id IN (SELECT key FROM json_each(?1))""",
            [payload],
        )
    return len(changed)
