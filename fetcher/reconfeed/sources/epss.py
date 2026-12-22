"""FIRST EPSS scores — probability that a CVE is exploited in the next 30 days.

New items are scored through the API; the daily file with all scores (https://www.first.org/epss/data_stats)
serves the daily refresh and the knowledge base, which together need tens of thousands of them."""
from __future__ import annotations

import csv
import gzip
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path

from ..http import PoliteClient

log = logging.getLogger(__name__)
API = "https://api.first.org/data/v1/epss"
DAILY = "https://epss.empiricalsecurity.com/epss_scores-{day:%Y-%m-%d}.csv.gz"
BATCH = 100


def parse_daily(data: bytes) -> dict[str, float]:
    """`#model_version…` comment, `cve,epss,percentile` header, one line per CVE."""
    lines = (ln for ln in gzip.decompress(data).decode().splitlines() if not ln.startswith("#"))
    return {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}


def daily(client: PoliteClient, cache_dir: Path, now: datetime) -> dict[str, float]:
    """All scores of today's file (yesterday's until today's is out), downloaded once a day. {} on failure."""
    for back in (0, 1):
        day = now - timedelta(days=back)
        path = cache_dir / f"epss-{day:%Y-%m-%d}.csv.gz"
        try:
            if path.exists():
                return parse_daily(path.read_bytes())
            resp = client.get(DAILY.format(day=day))
            if resp.status_code != 200:
                continue
            scores_ = parse_daily(resp.content)
        except Exception as exc:  # noqa: BLE001 - optional data; the API stays the fallback
            log.warning("epss daily file for %s not usable: %s", f"{day:%Y-%m-%d}", exc)
            continue
        cache_dir.mkdir(parents=True, exist_ok=True)
        for old in cache_dir.glob("epss-*.csv.gz"):
            old.unlink()
        path.write_bytes(resp.content)
        log.info("epss: %d scores of %s", len(scores_), f"{day:%Y-%m-%d}")
        return scores_
    return {}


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


def refresh_stored(store, client: PoliteClient, days: int = 30, min_delta: float = 0.005,
                   known: dict[str, float] | None = None) -> int:
    """EPSS is re-scored daily. Refresh stored CVEs that still matter (published in the last `days`
    days, or in KEV) and write back only scores that moved by at least `min_delta`. `known` holds the daily
    file's scores; without it they are asked from the API."""
    rows = store.execute(
        """SELECT id, epss FROM items WHERE category = 'cve' AND id LIKE 'cve:CVE-%'
           AND (coalesce(published_at, fetched_at) >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?) OR in_kev = 1)""",
        [f"-{days} days"],
    )
    current = {r["id"][4:]: r["epss"] for r in rows}
    fresh = {c: known[c] for c in current if c in known} if known else scores(client, list(current))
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
