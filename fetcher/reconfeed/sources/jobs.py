"""Security job listings from public job APIs, filtered to security roles.

  * Remote OK   https://remoteok.com/api           (terms: link back to the job on Remote OK, name it as source)
  * Remotive    https://remotive.com/api/remote-jobs (terms: link back, name Remotive; only a few calls a day)
  * Himalayas  https://himalayas.app/jobs/api/search (terms: link back to the job on Himalayas)
  * HN "Ask HN: Who is hiring?" monthly thread via the official HN Algolia API

Remote OK's `tags=` filter stopped working in Dec 2026 (it answers with only the legal notice), so the
plain feed of the latest listings is read and filtered here. Remotive's public API shrank to a dozen
listings without security roles and is disabled in sources.yaml.

Every listing links to the original posting; nothing is re-published elsewhere.
"""
from __future__ import annotations

import html
import logging
import re
from datetime import UTC, datetime, timedelta

from ..models import Item, clean_text, iso, parse_iso
from . import Context, report_feed

log = logging.getLogger(__name__)

REMOTEOK = "https://remoteok.com/api"
REMOTIVE = "https://remotive.com/api/remote-jobs"
HIMALAYAS = "https://himalayas.app/jobs/api/search"
HN_SEARCH = "https://hn.algolia.com/api/v1/search_by_date"

# Role keywords -> tag. Order matters only for readability; every match adds its tag.
ROLE_TAGS: list[tuple[str, re.Pattern]] = [
    ("pentest", re.compile(r"\bpen(etration)?[ -]?test", re.I)),
    ("red-team", re.compile(r"\bred[ -]?team|\boffensive security|\badversary emulation", re.I)),
    ("appsec", re.compile(r"\bapp(lication)?[ -]?sec(urity)?\b|\bproduct security|\bsecure code", re.I)),
    ("devsecops", re.compile(r"\bdevsecops\b|\bsecurity engineer.*(cloud|platform|infra)|\bcloud security", re.I)),
    ("soc", re.compile(r"\bsoc\b|\bsecurity operations|\bsecurity analyst|\bthreat (hunt|detect)|\bdetection eng",
                       re.I)),
    ("dfir", re.compile(r"\bdfir\b|\bincident response|\bforensic", re.I)),
    ("vuln-research", re.compile(r"\bvulnerability (research|management)|\bexploit dev|\breverse engineer|\bmalware",
                                 re.I)),
    ("grc", re.compile(r"\bgrc\b|\bcompliance|\bsecurity (risk|governance)|\biso ?27001|\bsoc ?2\b", re.I)),
]
SECURITY_RE = re.compile(
    r"\b(security|secops|devsecops|appsec|infosec|cyber|pen(etration)?[ -]?test|red[ -]?team|offensive|"
    r"vulnerab|bug bounty|soc analyst|threat|incident response|dfir|malware|reverse engineer)", re.I)


def role_tags(*texts: str | None) -> list[str]:
    blob = " ".join(t for t in texts if t)
    return [tag for tag, rx in ROLE_TAGS if rx.search(blob)]


def is_security(title: str, tags: list[str] | None = None) -> bool:
    return bool(SECURITY_RE.search(title)) or any(SECURITY_RE.search(t) for t in tags or [])


def _salary(lo, hi, text: str | None = None) -> str | None:
    if lo and hi:
        return f"${int(lo):,}–${int(hi):,}"
    if lo or hi:
        return f"${int(lo or hi):,}"
    return (text or "").strip()[:60] or None


def _job(src: str, jid, title: str, company: str | None, url: str | None, published: datetime | None,
         location: str | None, salary: str | None, description: str | None, tags: list[str], extra: dict) -> Item:
    # Job board APIs return titles/companies with HTML entities ("R&amp;D"); store plain text.
    title = html.unescape(title)
    company = html.unescape(company) if company else company
    location = html.unescape(location) if location else location
    head = " · ".join(x for x in (company, location, salary) if x)
    body = clean_text(description, 300)
    return Item(
        id=f"job:{src}:{jid}", category="job", source=src,
        title=f"{title.strip()} — {company.strip()}" if company else title.strip(),
        url=url, published_at=iso(published),
        summary=f"{head}. {body}" if head and body else head or body,
        tags=sorted({"remote", *role_tags(title, " ".join(tags)), *tags}),
        extra={"company": company, "location": location, "salary": salary, **extra},
    )


def _count(stats: dict | None, ts: datetime | None) -> None:
    """Feed-health stats: security listings seen before the since-filter, and the newest one's time."""
    if stats is None:
        return
    stats["entries"] = stats.get("entries", 0) + 1
    if ts and (stats.get("newest") is None or ts > stats["newest"]):
        stats["newest"] = ts


def parse_remoteok(data: list[dict], since: datetime, stats: dict | None = None) -> list[Item]:
    out = []
    for j in data:
        if "position" not in j:  # the first element is the legal notice
            continue
        tags = [str(t).lower() for t in j.get("tags") or []]
        if not is_security(j["position"], tags):
            continue
        ts = parse_iso(j.get("date")) or (datetime.fromtimestamp(j["epoch"], tz=UTC) if j.get("epoch") else None)
        _count(stats, ts)
        if ts and ts < since:
            continue
        out.append(_job(
            "remoteok", j["id"], j["position"], j.get("company"), j.get("url"), ts, j.get("location") or None,
            _salary(j.get("salary_min"), j.get("salary_max")), j.get("description"),
            [t for t in tags if t in {"security", "pentest", "appsec", "devsecops", "cloud"}],
            {"apply_url": j.get("apply_url"), "via": "Remote OK"},
        ))
    return out


def parse_remotive(data: dict, since: datetime, stats: dict | None = None) -> list[Item]:
    out = []
    for j in data.get("jobs") or []:
        if not is_security(j.get("title", ""), j.get("tags")):
            continue
        ts = parse_iso(j.get("publication_date"))
        _count(stats, ts)
        if ts and ts < since:
            continue
        out.append(_job(
            "remotive", j["id"], j["title"], j.get("company_name"), j.get("url"), ts,
            j.get("candidate_required_location") or None, _salary(None, None, j.get("salary")), j.get("description"),
            [], {"job_type": j.get("job_type"), "via": "Remotive"},
        ))
    return out


def _epoch(v) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(v), tz=UTC) if v not in (None, "") else None
    except (TypeError, ValueError, OSError):
        return parse_iso(str(v))


def parse_himalayas(data: dict, since: datetime, stats: dict | None = None) -> list[Item]:
    out = []
    for j in data.get("jobs") or []:
        title = j.get("title") or ""
        cats = [str(c).replace("-", " ") for c in j.get("categories") or []]
        if not title or not is_security(title):  # search hits on "security" in descriptions too
            continue
        ts = _epoch(j.get("pubDate"))
        _count(stats, ts)
        if ts and ts < since:
            continue
        locs = [str(x) for x in j.get("locationRestrictions") or []]
        location = "Worldwide" if not locs else ", ".join(locs[:3]) + (f" +{len(locs) - 3}" if len(locs) > 3 else "")
        jid = (j.get("guid") or j.get("applicationLink") or title).rstrip("/").rsplit("/", 1)[-1][:80]
        out.append(_job(
            "himalayas", f"{j.get('companySlug') or 'x'}:{jid}", title, j.get("companyName"),
            j.get("guid") or j.get("applicationLink"), ts, location,
            _salary(j.get("minSalary"), j.get("maxSalary")), j.get("description"), [],
            {"seniority": (j.get("seniority") or [None])[0], "categories": cats[:5], "via": "Himalayas"},
        ))
    return out


def _split_first(html: str) -> tuple[str, str, str]:
    """Split an HN comment into (first line, separator, rest)."""
    m = re.search(r"<p>|\n", html)
    return (html[:m.start()], m.group(0), html[m.end():]) if m else (html, "", "")


def parse_hn(story_id: str, hits: list[dict], since: datetime, stats: dict | None = None) -> list[Item]:
    """Top-level comments of the hiring thread; the first line is usually `Company | Role | Location | ...`."""
    out = []
    for h in hits:
        if str(h.get("parent_id")) != str(story_id):
            continue
        text = h.get("comment_text") or ""
        head, _, rest = _split_first(text)
        first = clean_text(head, 200) or ""
        # Only the headline decides: comment bodies mention "security" in passing (SOC 2, "security-minded").
        if not first or not is_security(first):
            continue
        ts = parse_iso(h.get("created_at"))
        _count(stats, ts)
        if ts and ts < since:
            continue
        parts = [p.strip() for p in first.split("|")]
        company, title = (parts[0], " | ".join(parts[1:3]) or "Lowongan") if len(parts) > 1 else (None, first)
        remote = bool(re.search(r"\bremote\b", first, re.I))
        item = _job("hn-hiring", h["objectID"], title, company,
                    f"https://news.ycombinator.com/item?id={h['objectID']}", ts, None, None, rest, [],
                    {"thread": story_id, "via": "Hacker News"})
        if not remote:
            item.tags = [t for t in item.tags if t != "remote"]
        out.append(item)
    return out


def _due(ctx: Context, key: str, hours: float) -> bool:
    last = parse_iso((ctx.state.get(key) or {}).get("last_fetch"))
    return last is None or ctx.now - last >= timedelta(hours=hours)


def fetch(ctx: Context) -> list[Item]:
    since = ctx.since - timedelta(days=7)
    cfg = ctx.config.get("jobs") or {}
    out: list[Item] = []
    errors: list[str] = []

    def run(key: str, hours: float, fn) -> None:
        if not cfg.get(key, {}).get("enabled", True) or not _due(ctx, key, hours):
            return
        stats: dict = {}
        stale = cfg.get(key, {}).get("stale_days")
        try:
            items = fn(stats)
            ctx.state[key] = {"last_fetch": iso(ctx.now)}
            log.info("jobs %s: %d items (%d security listings, newest %s)", key, len(items),
                     stats.get("entries", 0), iso(stats.get("newest")) or "-")
            report_feed(ctx, key, "job", entries=stats.get("entries", 0), newest=stats.get("newest"),
                        new=len(items), stale_days=stale)
            out.extend(items)
        except Exception as exc:
            log.warning("jobs %s failed: %s", key, exc)
            errors.append(f"{key}: {exc}")
            report_feed(ctx, key, "job", entries=None, newest=None, new=0, error=str(exc), stale_days=stale)

    def remoteok(stats):
        resp = ctx.client.get(REMOTEOK, min_interval=5)
        resp.raise_for_status()
        return parse_remoteok(resp.json(), since, stats)

    def remotive(stats):
        resp = ctx.client.get(REMOTIVE, params={"search": "security", "limit": 100}, min_interval=5)
        resp.raise_for_status()
        return parse_remotive(resp.json(), since, stats)

    def himalayas(stats):
        items: list[Item] = []
        for page in (1, 2):  # 20 per page, newest first
            resp = ctx.client.get(HIMALAYAS, params={"q": "security", "page": page}, min_interval=3)
            resp.raise_for_status()
            items += parse_himalayas(resp.json(), since, stats)
        return items

    def hn(stats):
        resp = ctx.client.get(HN_SEARCH, params={"tags": "story,author_whoishiring", "hitsPerPage": 10})
        resp.raise_for_status()
        story = next((s for s in resp.json().get("hits", [])
                      if (s.get("title") or "").lower().startswith("ask hn: who is hiring")), None)
        if not story:
            return []
        resp = ctx.client.get(HN_SEARCH, params={"tags": f"comment,story_{story['objectID']}", "hitsPerPage": 1000})
        resp.raise_for_status()
        # The thread runs for a month; keep all of it, not just since the last run.
        return parse_hn(story["objectID"], resp.json().get("hits", []), ctx.now - timedelta(days=35), stats)

    run("remoteok", cfg.get("remoteok", {}).get("every_hours", 2), remoteok)
    run("remotive", cfg.get("remotive", {}).get("every_hours", 8), remotive)  # Remotive asks for few calls/day
    run("himalayas", cfg.get("himalayas", {}).get("every_hours", 6), himalayas)
    run("hn", cfg.get("hn", {}).get("every_hours", 6), hn)
    ctx.state["_errors"] = errors
    return out
