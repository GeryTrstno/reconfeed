"""Snapshot for the public read-only demo (GitHub Pages).

Exports recent items from the store as one JSON file that the web app reads in demo mode. Personal state
never leaves the private dashboard: no read/bookmark marks and no user-added watchlist terms (the demo uses
the default watchlist from sources.yaml). Summaries are kept only where they are public advisories (CVE)
or text we generated ourselves (bug bounty changes); news, business, job and event items link out instead.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path

from .models import iso
from .store import Store

log = logging.getLogger(__name__)

COLS = ("id, category, source, title, url, summary, lang, published_at, fetched_at, tags, severity, cvss, "
        "epss, in_kev, has_exploit, event_start, event_end, extra")
SORT = "coalesce(published_at, fetched_at)"
PAGE = 250
SUMMARY_KEEP = {"cve", "bounty"}
SUMMARY_MAX = 500

# (label, where, params, order, cap). CVEs: the notable ones of the last 30 days first, then the newest.
QUERIES: list[tuple[str, str, list, str, int]] = [
    ("cve-notable", f"category = 'cve' AND {SORT} >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 days') "
     "AND (in_kev = 1 OR cvss >= 9 OR has_exploit = 1 OR epss >= 0.1)", [], f"{SORT} DESC", 500),
    ("cve-recent", f"category = 'cve' AND {SORT} >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-14 days')",
     [], f"{SORT} DESC", 500),
    *[(cat, f"category = ? AND {SORT} >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 days')", [cat],
       f"{SORT} DESC", cap) for cat, cap in (("news", 250), ("biz", 100), ("bounty", 120), ("job", 100))],
    ("event", "category = 'event' AND coalesce(event_end, event_start) >= strftime('%Y-%m-%dT%H:%M:%SZ','now')",
     [], "event_start ASC", 80),
]


def _rows(store: Store, where: str, params: list, order: str, cap: int) -> list[dict]:
    out: list[dict] = []
    while len(out) < cap:
        n = min(PAGE, cap - len(out))
        page = store.execute(f"SELECT {COLS} FROM items WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
                             [*params, n, len(out)])
        out += page
        if len(page) < n:
            break
    return out


def _clean(row: dict) -> dict:
    item = dict(row)
    item["tags"] = json.loads(item.get("tags") or "[]")
    item["extra"] = json.loads(item.get("extra") or "{}")
    item["in_kev"] = bool(item.get("in_kev"))
    item["has_exploit"] = bool(item.get("has_exploit"))
    summary = item.get("summary")
    if item["category"] not in SUMMARY_KEEP or not summary:
        item["summary"] = None
    elif len(summary) > SUMMARY_MAX:
        item["summary"] = summary[: SUMMARY_MAX - 1].rstrip() + "…"
    return item


def snapshot(store: Store, watchlist: list[dict], now: datetime) -> dict:
    items: dict[str, dict] = {}
    for _label, where, params, order, cap in QUERIES:
        for row in _rows(store, where, params, order, cap):
            items.setdefault(row["id"], _clean(row))
    # Story clusters: members carry their lead's id so the demo folds them like the API does.
    try:
        for r in store.execute("SELECT item_id, cluster_id FROM item_cluster WHERE item_id <> cluster_id"):
            if r["item_id"] in items and r["cluster_id"] in items:
                items[r["item_id"]]["cluster_lead"] = r["cluster_id"]
    except Exception as exc:  # noqa: BLE001 - table missing on a database that predates clustering
        log.warning("demo snapshot without story clusters: %s", exc)
    sources = store.execute("SELECT source, last_run, last_success, last_status, last_count FROM fetch_state "
                            "ORDER BY source")
    terms = [{"id": i + 1, "term": w["term"], "kind": w.get("kind", "keyword"), "weight": int(w.get("weight", 30))}
             for i, w in enumerate(watchlist)]
    return {"generated_at": iso(now), "items": list(items.values()), "watchlist": terms, "sources": sources}


def export(store: Store, watchlist: list[dict], now: datetime, out: Path) -> dict:
    snap = snapshot(store, watchlist, now)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(snap, ensure_ascii=False, separators=(",", ":")))
    return snap
