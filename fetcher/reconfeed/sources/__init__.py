"""Each source exposes `fetch(ctx) -> list[Item]`. Registry maps a name to that function."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from ..http import PoliteClient
from ..models import Item


@dataclass
class Context:
    client: PoliteClient
    since: datetime                       # last successful run (with overlap)
    now: datetime
    config: dict = field(default_factory=dict)
    secrets: dict = field(default_factory=dict)
    state: dict = field(default_factory=dict)  # per-source state (etag, last_modified), mutable
    # What a source read but does not turn into items (the whole KEV catalogue, re-analysed CVEs, the
    # Exploit-DB index). Shared by all sources of one run, never saved; the knowledge base (kb.py) uses it.
    shared: dict = field(default_factory=dict)


Fetcher = Callable[[Context], list[Item]]

# How old a feed's newest entry may get before the feed counts as stale ("basi"), by category. A feed can
# override it with `stale_days` (research blogs post monthly, PSIRTs on Patch Tuesday).
STALE_DAYS = {"news": 3, "biz": 3, "cve": 21, "bounty": 7, "job": 14}


def report_feed(ctx: Context, feed: str, category: str, *, entries: int | None, newest: datetime | None,
                new: int, error: str | None = None, stale_days: int | None = None) -> None:
    """Record one feed's health for this run (saved to `feed_health` by the CLI).

    `entries` is how many usable entries the feed returned before the since-filter and `newest` the newest
    entry's time: a feed that always yields 0 new items is then told apart from a quiet one. Pass
    entries=None/newest=None for "not modified" (304) so the previous values are kept.
    """
    ctx.state.setdefault("_feeds", []).append({
        "feed": feed, "category": category, "entries": entries,
        "newest_at": newest.strftime("%Y-%m-%dT%H:%M:%SZ") if newest else None,
        "new": new, "error": (error or None) and error[:200],
        "stale_days": int(stale_days or STALE_DAYS.get(category, 7)),
    })


def registry() -> dict[str, Fetcher]:
    from . import bounty, ctftime, exploitdb, ghsa, jobs, kev, nvd, rss, signals

    return {
        "nvd": nvd.fetch,
        "kev": kev.fetch,
        "ghsa": ghsa.fetch,
        "exploitdb": exploitdb.fetch,
        "rss": rss.fetch,
        "ctftime": ctftime.fetch,
        "bounty": bounty.fetch,
        "jobs": jobs.fetch,
        "signals": signals.fetch,
    }
