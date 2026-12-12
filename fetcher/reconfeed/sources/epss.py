"""FIRST EPSS scores — probability that a CVE is exploited in the next 30 days."""
from __future__ import annotations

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
