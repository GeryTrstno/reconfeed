"""Cross-outlet story clustering for news and business items.

The same story (a FortiOS zero-day, a rupiah slide) shows up on several outlets within hours. Each run,
new news/biz items are compared with the last few days of items from *other* sources in the same category;
a close enough title joins the other item's cluster. The list then shows one card per story with
"+N sumber" (web/worker/query.ts hides cluster members, the card lists them).

Similarity is an IDF-weighted overlap of title tokens: shared rare words ("FortiOS", "Ivanti", "BI-Rate")
count for much more than shared common ones ("patches", "saham"), so two different "Microsoft patches …"
stories do not merge while two write-ups of the same zero-day do. Tokens are cut to a 5-character stem so
"exploited"/"exploitation" or "saham"/"sahamnya" still meet. A shared CVE id counts as a very rare token.
Stored in `item_cluster` (item_id -> cluster_id, the id of the first item of the story).
"""
from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from .models import Item, parse_iso
from .store import D1_MAX_PARAMS, Store

CATEGORIES = ("news", "biz")
WINDOW = timedelta(days=4)       # how far back to look for the same story
MAX_GAP = timedelta(hours=72)    # two write-ups of one story are published within this
THRESHOLD = 0.5                  # weighted overlap needed to merge
MIN_SHARED = 2                   # and at least this many shared tokens
STEM = 5

CVE_RE = re.compile(r"cve-\d{4}-\d{4,}", re.I)
TOKEN_RE = re.compile(r"[0-9a-zà-ÿ][0-9a-zà-ÿ.+-]*", re.I)
STOP = set("""
a an the of for to in on at by with from and or but is are was were be been as its it this that these those
into over after before about new how why what who your you we our their more most than up out not no all
says said report reports update updates via amid just now week today year
yang dan di ke dari untuk dengan pada ini itu adalah akan juga dalam tak tidak bisa jadi oleh atau karena
para ada usai jelang hari ini kini makin lagi soal begini cara baru resmi
""".split())


def tokens(title: str) -> set[str]:
    text = title.lower()
    out = {c.lower() for c in CVE_RE.findall(text)}
    text = CVE_RE.sub(" ", text)
    for t in TOKEN_RE.findall(text):
        t = t.strip(".+-")
        if len(t) < 3 and not t.isdigit() or t in STOP:
            continue
        if t.isdigit() and len(t) < 3:
            continue
        out.add(t if t.isdigit() else t[:STEM])
    return out


@dataclass
class Doc:
    id: str
    source: str
    category: str
    at: datetime | None
    toks: set[str]
    cluster: str | None = None


def _idf(docs: Iterable[Doc]) -> dict[str, float]:
    docs = list(docs)
    df: dict[str, int] = {}
    for d in docs:
        for t in d.toks:
            df[t] = df.get(t, 0) + 1
    # A floor on N keeps small pools (a quiet category, the first run) from over-penalising shared words.
    n = max(len(docs), 50)
    return {t: math.log(1 + n / c) for t, c in df.items()}


def similarity(a: set[str], b: set[str], idf: dict[str, float]) -> float:
    shared = a & b
    if len(shared) < MIN_SHARED:
        return 0.0
    # CVE ids are effectively unique to one story; unseen tokens get the rarest weight.
    top = max(idf.values(), default=1.0)
    w = lambda t: top * 1.5 if t.startswith("cve-") else idf.get(t, top)  # noqa: E731
    denom = min(sum(map(w, a)), sum(map(w, b)))
    return sum(map(w, shared)) / denom if denom else 0.0


def assign(new: list[Doc], window: list[Doc]) -> dict[str, str]:
    """item_id -> cluster_id for new items that match a window item. Mutates `cluster` on matched docs."""
    pool = {d.id: d for d in window}
    for d in new:
        pool.setdefault(d.id, d)
    idf = _idf(pool.values())
    out: dict[str, str] = {}
    # Oldest first, so a story's first write-up becomes its cluster id.
    for d in sorted(new, key=lambda x: (x.at.isoformat() if x.at else "~", x.id)):
        if pool[d.id].cluster:
            continue
        matches = []
        for o in pool.values():
            if o.id == d.id or o.source == d.source or o.category != d.category:
                continue
            if d.at and o.at and abs(d.at - o.at) > MAX_GAP:
                continue
            s = similarity(d.toks, o.toks, idf)
            if s >= THRESHOLD:
                matches.append((o.cluster is not None, s, o))
        if not matches:
            continue
        # Join an existing story before starting a new one with an unclustered item.
        best = max(matches, key=lambda m: (m[0], m[1]))[2]
        cid = best.cluster or min((best, d), key=lambda x: (x.at.isoformat() if x.at else "~", x.id)).id
        for x in (best, pool[d.id]):
            if not x.cluster:
                x.cluster = cid
                out[x.id] = cid
    return out


def _doc(row: dict) -> Doc:
    return Doc(row["id"], row["source"], row["category"], parse_iso(row.get("at")), tokens(row["title"]),
               row.get("cluster_id"))


def cluster_items(store: Store, items: Iterable[Item], now: datetime) -> int:
    """Cluster this run's news/biz items against the stored window. Returns the number of rows written."""
    fresh = {it.id for it in items if it.category in CATEGORIES}
    if not fresh:
        return 0
    since = (now - WINDOW).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = store.execute(
        """SELECT i.id, i.source, i.category, i.title, coalesce(i.published_at, i.fetched_at) AS at, c.cluster_id
           FROM items i LEFT JOIN item_cluster c ON c.item_id = i.id
           WHERE i.category IN ('news', 'biz') AND coalesce(i.published_at, i.fetched_at) >= ?""",
        [since],
    )
    docs = [_doc(r) for r in rows]
    new = [d for d in docs if d.id in fresh and not d.cluster]
    links = assign(new, docs)
    pairs = list(links.items())
    per = D1_MAX_PARAMS // 2
    for i in range(0, len(pairs), per):
        chunk = pairs[i:i + per]
        store.execute(
            f"INSERT OR IGNORE INTO item_cluster (item_id, cluster_id) VALUES {','.join(['(?, ?)'] * len(chunk))}",
            [v for p in chunk for v in p],
        )
    return len(pairs)
