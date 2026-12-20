"""RSS/Atom feeds (security news, Indonesian tech media, research blogs)."""
from __future__ import annotations

import calendar
import logging
import re
from datetime import UTC, datetime, timedelta

import feedparser
import httpx

from ..models import Item, canonical_url, clean_text, iso, short_hash
from . import Context, report_feed

log = logging.getLogger(__name__)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
# Transient network errors (TLS handshake/read timeouts, resets) are only reported once a feed has
# failed this many runs in a row. detik.com hosts time out a TLS handshake now and then from GitHub's
# runners (3 of 14 runs, Dec 2026) and recover on the next one; without this every such run is "partial".
FAIL_GRACE = 3
CVSS_RE = re.compile(r"CVSS(?:v?3(?:\.\d)?)?\s*(?:Base\s*)?Score\s*:?\s*(\d{1,2}(?:\.\d)?)", re.I)


def _severity(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _psirt_fields(text: str) -> dict:
    """Vendor advisories (feed option `psirt: true`): pull the CVSS score and CVE ids out of the text."""
    out: dict = {}
    if m := CVSS_RE.search(text):
        score = float(m.group(1))
        if 0 <= score <= 10:
            out.update(cvss=score, severity=_severity(score))
    cves = sorted({c.upper() for c in CVE_RE.findall(text)})
    if cves:
        out["extra"] = {"cves": cves[:20]}
    return out


def _entry_time(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed"):
        if entry.get(key):
            return datetime.fromtimestamp(calendar.timegm(entry[key]), tz=UTC)
    return None


def parse_feed(content: bytes, feed: dict, since: datetime | None = None) -> list[Item]:
    return parse_feed_stats(content, feed, since)[0]


def parse_feed_stats(content: bytes, feed: dict, since: datetime | None = None
                     ) -> tuple[list[Item], int, datetime | None]:
    """Items newer than `since`, plus the number of usable entries and the newest entry's time."""
    parsed = feedparser.parse(content)
    items = []
    entries = 0
    newest: datetime | None = None
    for e in parsed.entries:
        link = e.get("link")
        title = clean_text(e.get("title"), 300)
        if not link or not title:
            continue
        entries += 1
        ts = _entry_time(e)
        if ts and (newest is None or ts > newest):
            newest = ts
        if since and ts and ts < since:
            continue
        url = canonical_url(link)
        raw_summary = e.get("summary") or e.get("description")
        extra_fields = {}
        if feed.get("psirt"):
            extra_fields = _psirt_fields(clean_text(f"{e.get('title', '')} {raw_summary or ''}", 4000) or "")
        if prefix := feed.get("title_prefix"):
            title = f"{prefix}: {title}"
        items.append(Item(
            id=f"news:{short_hash(url)}", category=feed.get("category", "news"), source=feed["name"],
            title=title, url=link, summary=clean_text(raw_summary, 400),
            lang=feed.get("lang", "en"), published_at=iso(ts),
            tags=list(feed.get("tags", [])) + [t.get("term", "").lower() for t in e.get("tags", [])
                                                 if t.get("term")][:5],
            **extra_fields,
        ))
    return items, entries, newest


def fetch(ctx: Context) -> list[Item]:
    since = ctx.since - timedelta(days=1)
    out: list[Item] = []
    errors = []
    for feed in ctx.config.get("feeds", []):
        if not feed.get("enabled", True):
            continue
        st = ctx.state.setdefault(feed["name"], {})
        cat, stale = feed.get("category", "news"), feed.get("stale_days")
        headers = {}
        if st.get("etag"):
            headers["If-None-Match"] = st["etag"]
        if st.get("last_modified"):
            headers["If-Modified-Since"] = st["last_modified"]
        try:
            resp = ctx.client.get(feed["url"], headers=headers, check_robots=True)
            if resp.status_code == 304:
                st.update(error=None, fails=0)
                report_feed(ctx, feed["name"], cat, entries=None, newest=None, new=0, stale_days=stale)
                continue
            resp.raise_for_status()
            items, entries, newest = parse_feed_stats(resp.content, feed, since)
        except Exception as exc:  # one broken feed must not stop the rest
            fails = st["fails"] = st.get("fails", 0) + 1
            st["error"] = str(exc)[:200]
            if isinstance(exc, httpx.TransportError) and fails < FAIL_GRACE:
                log.warning("rss %s failed (%d/%d in a row, transient): %s", feed["name"], fails, FAIL_GRACE, exc)
                report_feed(ctx, feed["name"], cat, entries=None, newest=None, new=0, stale_days=stale)
                continue
            log.warning("rss %s failed: %s", feed["name"], exc)
            errors.append(f"{feed['name']}: {exc}")
            report_feed(ctx, feed["name"], cat, entries=None, newest=None, new=0, error=str(exc), stale_days=stale)
            continue
        st.update(etag=resp.headers.get("ETag"), last_modified=resp.headers.get("Last-Modified"), error=None,
                  fails=0)
        log.info("rss %s: %d items (feed has %d entries, newest %s)", feed["name"], len(items), entries,
                 iso(newest) or "undated")
        report_feed(ctx, feed["name"], cat, entries=entries, newest=newest, new=len(items), stale_days=stale)
        out += items
    ctx.state["_errors"] = errors
    return out
