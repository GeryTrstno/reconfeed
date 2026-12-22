from __future__ import annotations

import hashlib
import html as _html
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

COLUMNS = (
    "id", "category", "source", "title", "url", "summary", "lang", "published_at", "updated_at",
    "fetched_at", "tags", "severity", "cvss", "epss", "in_kev", "has_exploit", "event_start",
    "event_end", "extra",
)

# Which source "wins" the title of a merged CVE record (keep in sync with store._RANK).
SOURCE_RANK = {"ghsa": 3, "cisa-kev": 2, "nvd": 1}

_TRACKING = re.compile(r"^(utm_|fbclid$|gclid$|mc_|ref$|ref_src$)")
_TAGS_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_SPACE_PUNCT_RE = re.compile(r"\s+([.,;:!?])")


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def canonical_url(url: str) -> str:
    """Lowercase host, drop fragment and tracking params, so the same article dedups."""
    parts = urlsplit(url.strip())
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if not _TRACKING.match(k)]
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower() or "https", parts.netloc.lower(), path, urlencode(query), ""))


def safe_url(url: str | None) -> str | None:
    """Only keep http(s) links. Blocks javascript:/data:/etc. from a feed ending up in an
    <a href> the user clicks (stored XSS), since item URLs come from external sources."""
    if not url:
        return None
    url = url.strip()
    scheme = urlsplit(url).scheme.lower()
    return url if scheme in ("http", "https") else None


def short_hash(text: str) -> str:
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()[:16]


def clean_text(html: str | None, limit: int = 500) -> str | None:
    """HTML fragment -> plain text: drop tags, then decode entities (HN sends `&#x2F;`, `&amp;`, `&#x27;`).
    The result is rendered as text by React, so decoded `<`/`>` stay inert."""
    if not html:
        return None
    text = _html.unescape(_TAGS_RE.sub(" ", html))
    text = _SPACE_PUNCT_RE.sub(r"\1", _WS_RE.sub(" ", text)).strip()
    if len(text) <= limit:
        return text or None
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(".,;: ") + "…"


def compact_json(value) -> str:
    """JSON the way SQLite's own functions write it. The upsert compares what it would store with what is
    there and skips identical rows, so formatting must not differ between Python and json_patch()."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def drop_none(value):
    """`null` in a JSON merge patch means "delete this key": a source that does not know a value must leave it
    out instead of erasing what another source stored."""
    if isinstance(value, dict):
        return {k: drop_none(v) for k, v in value.items() if v is not None}
    return value


def merge_extra(first: dict, second: dict) -> dict:
    """`first` wins per key; nested objects (kev, ssvc) are combined the same way."""
    out = {**second, **first}
    for k in first.keys() & second.keys():
        if isinstance(first[k], dict) and isinstance(second[k], dict):
            out[k] = merge_extra(first[k], second[k])
        elif first[k] is None:
            out[k] = second[k]
    return out


@dataclass
class Item:
    id: str
    category: str
    source: str
    title: str
    url: str | None = None
    summary: str | None = None
    lang: str = "en"
    published_at: str | None = None
    updated_at: str | None = None
    fetched_at: str = field(default_factory=lambda: iso(utcnow()))
    tags: list[str] = field(default_factory=list)
    severity: str | None = None
    cvss: float | None = None
    epss: float | None = None
    in_kev: bool = False
    has_exploit: bool = False
    event_start: str | None = None
    event_end: str | None = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Every source funnels through here, so URL-scheme validation is enforced once.
        self.url = safe_url(self.url)

    def merge(self, other: Item) -> Item:
        """Combine two records of the same id (e.g. NVD + GHSA + KEV for one CVE)."""
        if SOURCE_RANK.get(other.source, 0) > SOURCE_RANK.get(self.source, 0):
            self.title, self.source = other.title, other.source
        for name in ("url", "summary", "published_at", "updated_at", "severity", "cvss", "epss",
                     "event_start", "event_end"):
            if getattr(self, name) is None and getattr(other, name) is not None:
                setattr(self, name, getattr(other, name))
        if other.cvss is not None and (self.cvss is None or other.cvss > self.cvss):
            self.cvss, self.severity = other.cvss, other.severity or self.severity
        self.in_kev = self.in_kev or other.in_kev
        self.has_exploit = self.has_exploit or other.has_exploit
        self.tags = sorted(set(self.tags) | set(other.tags))
        self.extra = merge_extra(self.extra, other.extra)
        return self

    def row(self) -> tuple:
        return (
            self.id, self.category, self.source, self.title[:500], self.url, self.summary, self.lang,
            self.published_at, self.updated_at, self.fetched_at, compact_json(sorted(set(self.tags))),
            self.severity, self.cvss, self.epss, int(self.in_kev), int(self.has_exploit),
            self.event_start, self.event_end, compact_json(drop_none(self.extra)),
        )


def merge_items(items: list[Item]) -> list[Item]:
    by_id: dict[str, Item] = {}
    for it in items:
        if it.id in by_id:
            by_id[it.id].merge(it)
        else:
            by_id[it.id] = it
    return list(by_id.values())
