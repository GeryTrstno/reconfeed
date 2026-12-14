"""Watchlist matching, materialized into the item_watch table.

A term matches as a whole word, case-insensitively, in "title summary tags" (so `Go` no longer matches
`Google`, while `FortiOS` matches `FortiOS 7.4`). The same rule is implemented in
web/worker/watch.ts for terms added from the UI; keep the two in sync.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Iterable

from .models import Item

log = logging.getLogger(__name__)
INSERT_CHUNK = 500
PAGE = 1000


def pattern(term: str) -> re.Pattern:
    return re.compile(r"(?<!\w)" + re.escape(term.strip()) + r"(?!\w)", re.IGNORECASE)


def haystack(title: str, summary: str | None, tags: Iterable[str]) -> str:
    return f"{title} {summary or ''} {' '.join(tags)}"


def match(terms: list[tuple[int, re.Pattern]], text: str) -> list[int]:
    return [wid for wid, rx in terms if rx.search(text)]


def load_terms(store) -> list[tuple[int, str]]:
    return [(r["id"], r["term"]) for r in store.execute("SELECT id, term FROM watchlist ORDER BY id")]


def signature(terms: list[tuple[int, str]]) -> str:
    return "v1:" + hashlib.sha1(json.dumps(terms).encode(), usedforsecurity=False).hexdigest()[:16]


def _insert(store, hits: dict[int, list[str]]) -> int:
    n = 0
    for wid, ids in hits.items():
        for i in range(0, len(ids), INSERT_CHUNK):
            chunk = ids[i:i + INSERT_CHUNK]
            store.execute(
                """INSERT OR IGNORE INTO item_watch (item_id, watch_id)
                   SELECT value, ? FROM json_each(?) WHERE value IN (SELECT id FROM items)""",
                [wid, json.dumps(chunk)],
            )
            n += len(chunk)
    return n


def index_items(store, items: list[Item], terms: list[tuple[int, str]] | None = None) -> int:
    """Match freshly upserted items against the watchlist."""
    terms = load_terms(store) if terms is None else terms
    compiled = [(wid, pattern(t)) for wid, t in terms]
    hits: dict[int, list[str]] = {}
    for it in items:
        for wid in match(compiled, haystack(it.title, it.summary, it.tags)):
            hits.setdefault(wid, []).append(it.id)
    return _insert(store, hits)


def rebuild_if_changed(store) -> bool:
    """Re-match every stored item when the watchlist changed since the last rebuild (or the
    table is new). Terms added in the UI are already matched by the Worker; this also catches
    edits made directly in the database and the first run after this feature shipped."""
    terms = load_terms(store)
    sig = signature(terms)
    prev = store.execute("SELECT value FROM alert_state WHERE key = 'watch_index'")
    if prev and prev[0]["value"] == sig:
        return False
    compiled = [(wid, pattern(t)) for wid, t in terms]
    store.execute("DELETE FROM item_watch WHERE watch_id NOT IN (SELECT id FROM watchlist)")
    hits: dict[int, list[str]] = {}
    last = ""
    while True:
        rows = store.execute(
            "SELECT id, title, summary, tags FROM items WHERE id > ? ORDER BY id LIMIT ?", [last, PAGE])
        for r in rows:
            for wid in match(compiled, haystack(r["title"], r["summary"], json.loads(r["tags"] or "[]"))):
                hits.setdefault(wid, []).append(r["id"])
        if len(rows) < PAGE:
            break
        last = rows[-1]["id"]
    # Drop matches that no longer hold under the whole-word rule, then insert the current ones.
    for wid, _ in terms:
        store.execute("DELETE FROM item_watch WHERE watch_id = ? AND item_id NOT IN (SELECT value FROM json_each(?))",
                      [wid, json.dumps(hits.get(wid, []))])
    n = _insert(store, hits)
    store.execute(
        """INSERT INTO alert_state (key, value, updated_at)
           VALUES ('watch_index', ?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""", [sig])
    log.info("watchlist index rebuilt: %d terms, %d matches", len(terms), n)
    return True
