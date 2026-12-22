"""Weekly trends for the "Tren" page, computed here twice a day and stored as one JSON document.

The numbers come from the exploit knowledge base (kb.py), not from the feed: its rules for what counts have
been the same since 2024, so this week can be compared with the weeks before it. The feed itself only goes
back to the day the dashboard went live. A "week" is a 7-day window ending today, so the current one is
always complete.
"""
from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from .models import iso

KEY = "trends"                  # row in alert_state
WEEKS = 26                      # history of the charts
BASELINE = 8                    # weeks the current one is compared with
MIN_COUNT = 3                   # below this a "rise" is an accident
TOP = 12
NEWS_TAGS_IGNORED = {"indonesia", "research", "web", "critical", "kev", "exploit-available"}


def _rising(weeks: dict[str, list[int]], extra: dict[str, dict] | None = None) -> list[dict]:
    """Names by how unusual their current week is (distance from the baseline in standard deviations of a
    Poisson count), so 40 -> 60 ranks above 1 -> 4."""
    rows = []
    for name, counts in weeks.items():
        now, base = counts[0], counts[1:BASELINE + 1]
        avg = sum(base) / BASELINE
        if now >= MIN_COUNT:
            rows.append({"name": name, "now": now, "avg": round(avg, 1), "weeks": counts[BASELINE::-1],
                         "score": round((now - avg) / math.sqrt(avg + 1), 2), **(extra or {}).get(name, {})})
    return sorted(rows, key=lambda r: (-r["score"], -r["now"], r["name"]))


def compute(store, now: datetime) -> dict:
    today = now.date()

    def window(day: str | None) -> int | None:
        try:
            age = (today - datetime.fromisoformat(day or "").date()).days
        except ValueError:
            return None
        return max(age, 0) // 7 if age < WEEKS * 7 else None

    since = f"{today - timedelta(days=WEEKS * 7):%Y-%m-%d}"
    rows = store.execute(
        """SELECT cve, published, kev, ransomware, cwes, sig_hash <> '' AS exploit,
             json_extract(products, '$[0].v') AS v, json_extract(products, '$[0].p') AS p
           FROM kb_cve WHERE published >= ?1 OR kev >= ?1""", [since])
    severe, exploited, kev = [0] * WEEKS, [0] * WEEKS, [0] * WEEKS
    classes: dict[str, list[int]] = defaultdict(lambda: [0] * WEEKS)
    products: dict[str, list[int]] = defaultdict(lambda: [0] * WEEKS)
    vendors: dict[str, list[int]] = defaultdict(lambda: [0] * WEEKS)
    kev_vendors: Counter[str] = Counter()
    for r in rows:
        if (w := window(r["kev"])) is not None:
            kev[w] += 1
            if w < 13:
                kev_vendors[r["v"] or r["p"] or "?"] += 1
        if (w := window(r["published"])) is None:
            continue
        severe[w] += 1
        exploited[w] += r["exploit"]
        for cwe in json.loads(r["cwes"]):
            classes[cwe][w] += 1
        if r["p"]:
            products[f"{r['v']}|{r['p']}"][w] += 1
            vendors[r["v"] or r["p"]][w] += 1

    recent_kev = store.execute(
        """SELECT cve, name, title, kev, ransomware, cvss, products FROM kb_cve WHERE kev >= ?
           ORDER BY kev DESC, cvss DESC LIMIT 40""", [f"{today - timedelta(days=13):%Y-%m-%d}"])
    tools = store.execute(
        """SELECT cve, name, title, cvss, msf, nuclei, edb, kev, changed_at FROM kb_cve
           WHERE changed_at >= ? AND changed_at >= '2026-12-01' AND sig_hash <> ''
             AND (msf <> '[]' OR nuclei IS NOT NULL OR edb <> '[]')
           ORDER BY changed_at DESC, cvss DESC LIMIT 40""", [iso(now - timedelta(days=7))])
    events = store.execute("SELECT kind, count(*) AS n FROM item_event WHERE at >= ? GROUP BY kind ORDER BY n DESC",
                           [iso(now - timedelta(days=7))])
    topics = store.execute(
        """SELECT j.value AS tag, sum(coalesce(i.published_at, i.fetched_at) >= ?1) AS now,
             sum(coalesce(i.published_at, i.fetched_at) < ?1) AS prev
           FROM items i, json_each(i.tags) j
           WHERE i.category = 'news' AND coalesce(i.published_at, i.fetched_at) >= ?2
           GROUP BY j.value HAVING now >= 3 ORDER BY now DESC LIMIT 40""",
        [iso(now - timedelta(days=7)), iso(now - timedelta(days=14))])

    def short(r: dict) -> dict:
        return {"cve": r["cve"], "title": r["name"] or r["title"], "cvss": r["cvss"]}

    def oldest_first(counts: list[int]) -> list[int]:
        return counts[::-1]

    return {
        "generated_at": iso(now),
        # Last day of every window, oldest first.
        "weeks": [f"{today - timedelta(days=7 * i):%Y-%m-%d}" for i in range(WEEKS)][::-1],
        "baseline": BASELINE,
        "severe": oldest_first(severe), "exploited": oldest_first(exploited), "kev": oldest_first(kev),
        "classes": _rising(classes)[:TOP],
        "products": _rising(products)[:TOP],
        "vendors": sorted(_rising(vendors), key=lambda r: (-r["now"], r["name"]))[:TOP],
        "kev_vendors": [{"name": n, "n": c} for n, c in kev_vendors.most_common(TOP)],
        "new_kev": [{**short(r), "date": r["kev"], "ransomware": bool(r["ransomware"])} for r in recent_kev],
        "new_tools": [{**short(r), "at": r["changed_at"], "kev": bool(r["kev"]), "msf": r["msf"] != "[]",
                       "nuclei": bool(r["nuclei"]), "edb": r["edb"] != "[]"} for r in tools],
        "events": {r["kind"]: r["n"] for r in events},
        "topics": [r for r in topics if r["tag"] not in NEWS_TAGS_IGNORED][:16],
    }
