"""Storage backends. SQLite for local dev/tests, Cloudflare D1 (HTTP API) for production.

Both share db/schema.sql and the same SQL, so behaviour is identical.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterable, Sequence
from pathlib import Path

import httpx

from .models import COLUMNS, Item

log = logging.getLogger(__name__)
SCHEMA = Path(__file__).resolve().parents[2] / "db" / "schema.sql"
D1_MAX_PARAMS = 100

# Which source "wins" the title for a merged CVE record (higher = preferred).
_RANK = "CASE {t}.source WHEN 'ghsa' THEN 3 WHEN 'cisa-kev' THEN 2 WHEN 'nvd' THEN 1 ELSE 0 END"
_WINS = f"{_RANK.format(t='excluded')} >= {_RANK.format(t='items')}"
_HIGHER = "excluded.cvss > coalesce(items.cvss, -1)"
# Column -> its merged value when a stored item arrives again. Every expression is stable: merging the same
# data twice gives the same row, and two sources describing one CVE do not take turns overwriting each other.
_MERGE = {
    "title": f"CASE WHEN {_WINS} THEN excluded.title ELSE items.title END",
    "source": f"CASE WHEN {_WINS} THEN excluded.source ELSE items.source END",
    "url": "coalesce(items.url, excluded.url)",
    "summary": f"CASE WHEN {_WINS} THEN coalesce(excluded.summary, items.summary) "
               "ELSE coalesce(items.summary, excluded.summary) END",
    "published_at": "coalesce(items.published_at, excluded.published_at)",
    "tags": """(SELECT json_group_array(value) FROM (
            SELECT value FROM json_each(items.tags) UNION SELECT value FROM json_each(excluded.tags)))""",
    # The severity word belongs to the score that is kept.
    "severity": f"CASE WHEN {_HIGHER} THEN coalesce(excluded.severity, items.severity) "
                "ELSE coalesce(items.severity, excluded.severity) END",
    "cvss": f"CASE WHEN {_HIGHER} THEN excluded.cvss ELSE items.cvss END",
    # Scores are recalculated daily; anything smaller than this is noise (sources/epss.py uses the same step).
    "epss": "CASE WHEN abs(excluded.epss - items.epss) < 0.005 THEN items.epss "
            "ELSE coalesce(excluded.epss, items.epss) END",
    "in_kev": "max(items.in_kev, excluded.in_kev)",
    "has_exploit": "max(items.has_exploit, excluded.has_exploit)",
    "event_start": "coalesce(excluded.event_start, items.event_start)",
    "event_end": "coalesce(excluded.event_end, items.event_end)",
    "extra": "json_patch(items.extra, excluded.extra)",
}
# Rows that would not change are skipped by the WHERE clause. Most of a run is re-delivered data (overlapping
# time windows, whole-day GHSA queries), and D1's free tier allows 100k row writes a day.
# `updated_at` is the source's own timestamp: written along with a real change, not a reason to write.
_UPSERT_SET = ",\n  ".join([*(f"{c} = {e}" for c, e in _MERGE.items()),
                            "updated_at = coalesce(excluded.updated_at, items.updated_at)"])
_UPSERT_CHANGED = "\n  OR ".join(f"items.{c} IS NOT {e}" for c, e in _MERGE.items())


def _upsert_sql(n_rows: int) -> str:
    row = "(" + ",".join("?" * len(COLUMNS)) + ")"
    sql = f"INSERT INTO items ({','.join(COLUMNS)}) VALUES {','.join([row] * n_rows)} "
    sql += f"ON CONFLICT(id) DO UPDATE SET {_UPSERT_SET}\nWHERE {_UPSERT_CHANGED}"
    return sql


class Store:
    """rows_read / rows_written: what this run has cost so far, in D1's billing units."""

    rows_read = 0
    rows_written = 0
    write_limit: int | None = None              # row writes per UTC day (None: no limit)

    def execute(self, sql: str, params: Sequence = ()) -> list[dict]:
        raise NotImplementedError

    def executescript(self, sql: str) -> None:
        raise NotImplementedError

    def init_schema(self) -> None:
        self.executescript(SCHEMA.read_text())

    def upsert(self, items: Iterable[Item]) -> int:
        items = list(items)
        per_stmt = max(1, D1_MAX_PARAMS // len(COLUMNS))
        for i in range(0, len(items), per_stmt):
            chunk = items[i:i + per_stmt]
            params = [v for it in chunk for v in it.row()]
            self.execute(_upsert_sql(len(chunk)), params)
        return len(items)

    def flag_exploits(self, cve_ids: Iterable[str]) -> None:
        ids = [f"cve:{c}" for c in sorted(set(cve_ids))]
        for i in range(0, len(ids), D1_MAX_PARAMS):
            chunk = ids[i:i + D1_MAX_PARAMS]
            self.execute(f"UPDATE items SET has_exploit = 1 WHERE has_exploit = 0 "
                         f"AND id IN ({','.join('?' * len(chunk))})", chunk)

    def flag_signal(self, cve_ids: Iterable[str], tag: str, exploit: bool = False) -> None:
        """Add `tag` (and optionally the exploit flag) to CVEs already stored in earlier runs."""
        ids = [f"cve:{c}" for c in sorted(set(cve_ids))]
        per = D1_MAX_PARAMS - 2
        set_exploit, or_exploit = (", has_exploit = 1", " OR has_exploit = 0") if exploit else ("", "")
        for i in range(0, len(ids), per):
            chunk = ids[i:i + per]
            self.execute(
                f"""UPDATE items SET tags = (SELECT json_group_array(value) FROM (
                      SELECT value FROM json_each(items.tags) UNION SELECT ?)){set_exploit}
                    WHERE (NOT EXISTS (SELECT 1 FROM json_each(items.tags) WHERE value = ?){or_exploit})
                      AND id IN ({','.join('?' * len(chunk))})""",
                [tag, tag, *chunk],
            )

    def get_state(self, source: str) -> dict:
        rows = self.execute("SELECT * FROM fetch_state WHERE source = ?", [source])
        if not rows:
            return {}
        row = rows[0]
        extra = json.loads(row["etag"]) if (row.get("etag") or "").startswith("{") else {"etag": row.get("etag")}
        return {**row, "state": extra}

    def save_state(self, source: str, *, run: str, success: str | None, status: str, count: int,
                   state: dict) -> None:
        self.execute(
            """INSERT INTO fetch_state (source, last_run, last_success, last_status, last_count, etag)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(source) DO UPDATE SET last_run = excluded.last_run,
                 last_success = coalesce(excluded.last_success, fetch_state.last_success),
                 last_status = excluded.last_status, last_count = excluded.last_count,
                 etag = excluded.etag""",
            [source, run, success, status[:500], count, json.dumps(state, default=str)],
        )

    def get_kv(self, name: str) -> str | None:
        rows = self.execute("SELECT value FROM alert_state WHERE key = ?", [name])
        return rows[0]["value"] if rows else None

    def set_kv(self, name: str, value: str) -> None:
        self.execute(
            """INSERT INTO alert_state (key, value, updated_at)
               VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
               ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
            [name, value])

    def write_counter(self) -> dict | None:
        """What save_writes() stored last: {"day", "rows", "whole"}. None before the first run that counts."""
        try:
            return json.loads(self.get_kv("d1_writes") or "null")
        except ValueError:
            return None

    def save_writes(self, day: str) -> int:
        """Add this run's row writes to the total of the UTC day. `whole` tells that the day was counted from its
        first run on; the day the counter starts has writes nobody counted (earlier runs, the schema update)."""
        last = self.write_counter()
        same_day = bool(last) and last["day"] == day
        total = (last["rows"] if same_day else 0) + self.rows_written
        whole = bool(last) and (not same_day or last.get("whole", False))
        self.set_kv("d1_writes", json.dumps({"day": day, "rows": total, "whole": whole}))
        return total

    def save_feed_health(self, source: str, checked_at: str, feeds: list[dict]) -> None:
        """Upsert per-feed health rows. entries/newest_at of None (304 / transient failure) keep the old values."""
        cols = 10
        per = max(1, D1_MAX_PARAMS // cols)
        for i in range(0, len(feeds), per):
            chunk = feeds[i:i + per]
            params = []
            for f in chunk:
                params += [source, f["feed"], f.get("category"), checked_at, f.get("entries"), f.get("newest_at"),
                           checked_at if f.get("new") else None, int(f.get("new") or 0),
                           int(f.get("stale_days") or 3), f.get("error")]
            self.execute(
                f"""INSERT INTO feed_health (source, feed, category, checked_at, entries, newest_at, last_new_at,
                      last_count, stale_days, error)
                    VALUES {",".join(["(" + ",".join("?" * cols) + ")"] * len(chunk))}
                    ON CONFLICT(source, feed) DO UPDATE SET category = excluded.category,
                      checked_at = excluded.checked_at,
                      entries = coalesce(excluded.entries, feed_health.entries),
                      newest_at = CASE WHEN excluded.entries IS NULL THEN feed_health.newest_at
                                       ELSE excluded.newest_at END,
                      last_new_at = coalesce(excluded.last_new_at, feed_health.last_new_at),
                      last_count = excluded.last_count, stale_days = excluded.stale_days,
                      error = excluded.error""",
                params,
            )

    def seed_watchlist(self, entries: list[dict]) -> None:
        for e in entries:
            self.execute("INSERT OR IGNORE INTO watchlist (term, kind, weight) VALUES (?, ?, ?)",
                         [e["term"], e.get("kind", "keyword"), int(e.get("weight", 30))])

    def prune(self, news_days: int = 180, cve_days: int = 365, job_days: int = 60) -> None:
        """Retention: drop old, non-bookmarked items to stay well inside D1 free limits."""
        self.execute(
            """DELETE FROM items WHERE id NOT IN (SELECT item_id FROM item_state WHERE bookmarked_at IS NOT NULL)
               AND ((category IN ('news','biz','bounty') AND fetched_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?))
                 OR (category = 'cve' AND fetched_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?))
                 OR (category = 'job' AND fetched_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?))
                 OR (category = 'event' AND event_end < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-30 days')))""",
            [f"-{news_days} days", f"-{cve_days} days", f"-{job_days} days"],
        )


class SQLiteStore(Store):
    def __init__(self, path: str | Path = ":memory:"):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")

    def execute(self, sql: str, params: Sequence = ()) -> list[dict]:
        cur = self.conn.execute(sql, list(params))
        rows = [dict(r) for r in cur.fetchall()]
        self.conn.commit()
        return rows

    def executescript(self, sql: str) -> None:
        self.conn.executescript(sql)


class D1Store(Store):
    """Cloudflare D1 over the REST API (used from GitHub Actions)."""

    write_limit = 100_000                       # free tier

    def __init__(self, account_id: str, database_id: str, api_token: str, client: httpx.Client | None = None):
        self.url = (f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
                    f"/d1/database/{database_id}/query")
        self.client = client or httpx.Client(timeout=60, headers={"Authorization": f"Bearer {api_token}"})

    def execute(self, sql: str, params: Sequence = ()) -> list[dict]:
        resp = self.client.post(self.url, json={"sql": sql, "params": list(params)})
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        if resp.status_code >= 400 or not data.get("success", False):
            raise RuntimeError(f"D1 query failed ({resp.status_code}): {data.get('errors') or resp.text[:300]}")
        results = data.get("result") or [{}]
        for r in results:
            meta = r.get("meta") or {}
            self.rows_read += int(meta.get("rows_read") or 0)
            self.rows_written += int(meta.get("rows_written") or 0)
        return results[-1].get("results") or []

    def executescript(self, sql: str) -> None:
        raise RuntimeError("Apply the schema with: npx wrangler d1 execute reconfeed --remote --file db/schema.sql")
