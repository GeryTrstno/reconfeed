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


Fetcher = Callable[[Context], list[Item]]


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
