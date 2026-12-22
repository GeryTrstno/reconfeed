"""NVD CVE API 2.0 — https://nvd.nist.gov/developers/vulnerabilities"""
from __future__ import annotations

import logging
import re
from datetime import timedelta

from .. import affected
from ..models import Item, clean_text, iso, parse_iso
from . import Context

log = logging.getLogger(__name__)
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=119)  # API allows at most 120 days per query


def _nvd_ts(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


_UNSET_METRIC = re.compile(r"/[A-Z]+:X(?=/|$)")   # CVSS 4 vectors list some 20 metrics nobody filled in
_KERNEL_INTRO = "In the Linux kernel, the following vulnerability has been resolved:"
_SENTENCE = re.compile(r"(?:(?<=[a-z0-9)\]`'\"])|(?<=[A-Z]{2}))\.\s+(?=[A-Z`\"'(])")
_SAYS_WHAT = re.compile(r"vulnerab|allow|attacker|overflow|inject|bypass|flaw|issue|unauth|improper|missing|leak|"
                        r"disclos|execut|escalat|out.of.bounds|after.free|denial|affect|corrupt|travers|arbitrary|"
                        r"crafted|without|fails? to|does not|do not|not (?:properly|correctly)|deseriali|forge|spoof",
                        re.I)
_BLURB = re.compile(r"(.{2,50}?),? (?:is|are|provides|offers|generates) ")


def headline(desc: str, limit: int = 160) -> str:
    """The sentence of a CVE description that says what is wrong. Many records open with a product blurb
    ("LibreNMS is a network monitoring system."), which makes a useless title; the product name is kept."""
    if desc.lstrip().startswith(_KERNEL_INTRO):                # commit message: the first line is the subject
        subject = desc.strip()[len(_KERNEL_INTRO):].strip().split("\n\n")[0]
        return clean_text(f"Linux kernel: {subject}", limit) or ""
    sentences = _SENTENCE.split(" ".join(desc.split()))
    best = sentences[0]
    if not _SAYS_WHAT.search(best):
        later = next((x for x in sentences[1:4] if _SAYS_WHAT.search(x)), None)
        if later:
            product = _BLURB.match(best)
            named = product and product[1].lower() not in later.lower()
            best = f"{product[1]}: {later}" if named else later
    return clean_text(best.rstrip("."), limit) or ""


def best_cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0] if entries else None)
        if primary:
            data = primary.get("cvssData", {})
            sev = data.get("baseSeverity") or primary.get("baseSeverity")
            vector = _UNSET_METRIC.sub("", data.get("vectorString") or "") or None
            return data.get("baseScore"), (sev or "").lower() or None, vector
    return None, None, None


def ssvc(metrics: dict) -> dict | None:
    """CISA's SSVC assessment (NVD carries it since June 2026) as {e, a, i, t}: exploitation none/poc/active,
    automatable yes/no, technical impact partial/total, and when it was assessed."""
    for key in sorted((k for k in metrics if k.startswith("ssvc")), reverse=True):
        for entry in metrics[key] or []:
            data = entry.get("ssvcData") or {}
            opts = {k: str(v).lower() for o in data.get("options") or [] for k, v in o.items()}
            if opts.get("exploitation"):
                return {"e": opts["exploitation"], "a": opts.get("automatable"), "i": opts.get("technicalImpact"),
                        "t": iso_nvd(data.get("timestamp"))}
    return None


def cwes(cve: dict) -> list[str]:
    return sorted({d["value"] for w in cve.get("weaknesses") or [] for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})


def description(cve: dict) -> str:
    return next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")


def parse(vuln: dict) -> Item | None:
    cve = vuln["cve"]
    if cve.get("vulnStatus") == "Rejected":
        return None
    desc = description(cve)
    metrics = cve.get("metrics") or {}
    score, severity, vector = best_cvss(metrics)
    weaknesses = cwes(cve)
    products = affected.trim(affected.of_nvd(cve))
    kev = {"date_added": cve["cisaExploitAdd"], "due_date": cve.get("cisaActionDue"),
           "action": cve.get("cisaRequiredAction"), "name": cve.get("cisaVulnerabilityName"),
           } if cve.get("cisaExploitAdd") else None
    return Item(
        id=f"cve:{cve['id']}", category="cve", source="nvd", title=f"{cve['id']}: {headline(desc) or cve['id']}",
        url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}", summary=clean_text(desc, 600),
        published_at=iso_nvd(cve.get("published")), updated_at=iso_nvd(cve.get("lastModified")),
        severity=severity, cvss=score, in_kev=bool(kev),
        tags=[c.lower() for c in weaknesses],
        extra={"cve": cve["id"], "vector": vector, "cwes": weaknesses,
               "products": sorted({n for e in products for n in (e["v"], e["p"]) if n}),
               "affected": products, "ssvc": ssvc(metrics), "kev": kev,
               "status": cve.get("vulnStatus"),
               "refs": [r["url"] for r in (cve.get("references") or [])[:8]]},
    )


def iso_nvd(value: str | None) -> str | None:
    return iso(parse_iso(value)) if value else None


def fetch(ctx: Context) -> list[Item]:
    api_key = ctx.secrets.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    interval = 0.7 if api_key else 6.5  # 50 req/30s with key, 5 req/30s without
    start = max(ctx.since, ctx.now - MAX_WINDOW)
    max_age = timedelta(days=ctx.config.get("nvd_max_age_days", 30))
    oldest = iso(ctx.now - max_age)
    items: list[Item] = []
    records: dict[str, dict] = ctx.shared.setdefault("nvd", {})
    skipped = 0
    index, total = 0, None
    while total is None or index < total:
        resp = ctx.client.get(API, headers=headers, min_interval=interval, params={
            "lastModStartDate": _nvd_ts(start), "lastModEndDate": _nvd_ts(ctx.now),
            "resultsPerPage": PAGE, "startIndex": index, "noRejected": "",
        })
        resp.raise_for_status()
        data = resp.json()
        total = data.get("totalResults", 0)
        for v in data.get("vulnerabilities", []):
            if (it := parse(v)) is None:
                continue
            records[v["cve"]["id"]] = v["cve"]
            if not it.in_kev and it.published_at and it.published_at < oldest:
                skipped += 1  # old CVE that was merely re-analysed: not news, saves D1 writes
                continue
            items.append(it)
        index += data.get("resultsPerPage") or PAGE
        log.info("nvd: %d/%d", min(index, total), total)
    log.info("nvd: kept %d, skipped %d re-analysed CVEs older than %s", len(items), skipped, max_age)
    return items
