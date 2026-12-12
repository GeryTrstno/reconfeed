"""RSS/Atom feeds (security news, Indonesian tech media, research blogs)."""
from __future__ import annotations

import calendar
import logging
from datetime import UTC, datetime, timedelta

import feedparser

from ..models import Item, canonical_url, clean_text, iso, short_hash
from . import Context

log = logging.getLogger(__name__)


def _entry_time(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed"):
        if entry.get(key):
            return datetime.fromtimestamp(calendar.timegm(entry[key]), tz=UTC)
    return None


def parse_feed(content: bytes, feed: dict, since: datetime | None = None) -> list[Item]:
    parsed = feedparser.parse(content)
    items = []
    for e in parsed.entries:
        link = e.get("link")
        title = clean_text(e.get("title"), 300)
        if not link or not title:
            continue
        ts = _entry_time(e)
        if since and ts and ts < since:
            continue
        url = canonical_url(link)
        items.append(Item(
            id=f"news:{short_hash(url)}", category=feed.get("category", "news"), source=feed["name"],
            title=title, url=link, summary=clean_text(e.get("summary") or e.get("description"), 400),
            lang=feed.get("lang", "en"), published_at=iso(ts),
            tags=list(feed.get("tags", [])) + [t.get("term", "").lower() for t in e.get("tags", [])
                                                 if t.get("term")][:5],
        ))
    return items


def fetch(ctx: Context) -> list[Item]:
    since = ctx.since - timedelta(days=1)
    out: list[Item] = []
    errors = []
    for feed in ctx.config.get("feeds", []):
        if not feed.get("enabled", True):
            continue
        st = ctx.state.setdefault(feed["name"], {})
        headers = {}
        if st.get("etag"):
            headers["If-None-Match"] = st["etag"]
        if st.get("last_modified"):
            headers["If-Modified-Since"] = st["last_modified"]
        try:
            resp = ctx.client.get(feed["url"], headers=headers, check_robots=True)
            if resp.status_code == 304:
                continue
            resp.raise_for_status()
            items = parse_feed(resp.content, feed, since)
        except Exception as exc:  # one broken feed must not stop the rest
            log.warning("rss %s failed: %s", feed["name"], exc)
            errors.append(f"{feed['name']}: {exc}")
            st["error"] = str(exc)[:200]
            continue
        st.update(etag=resp.headers.get("ETag"), last_modified=resp.headers.get("Last-Modified"), error=None)
        log.info("rss %s: %d items", feed["name"], len(items))
        out += items
    ctx.state["_errors"] = errors
    return out
