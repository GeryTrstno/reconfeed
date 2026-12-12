"""NVD CVE API 2.0 — https://nvd.nist.gov/developers/vulnerabilities"""
from __future__ import annotations

import logging
from datetime import timedelta

from ..models import Item, clean_text, iso
from . import Context

log = logging.getLogger(__name__)
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=119)  # API allows at most 120 days per query


def _nvd_ts(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _best_cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0] if entries else None)
        if primary:
            data = primary.get("cvssData", {})
            sev = data.get("baseSeverity") or primary.get("baseSeverity")
            return data.get("baseScore"), (sev or "").lower() or None, data.get("vectorString")
    return None, None, None


def _vendors(cve: dict) -> list[str]:
    out = set()
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = m.get("criteria", "").split(":")
                if len(parts) > 4:
                    out.add(parts[3].replace("_", " "))
                    out.add(parts[4].replace("_", " "))
    return sorted(out)[:12]


def parse(vuln: dict) -> Item | None:
    cve = vuln["cve"]
    if cve.get("vulnStatus") == "Rejected":
        return None
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, severity, vector = _best_cvss(cve.get("metrics") or {})
    cwes = sorted({d["value"] for w in cve.get("weaknesses") or [] for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    products = _vendors(cve)
    title = desc.split(". ")[0][:160] if desc else cve["id"]
    return Item(
        id=f"cve:{cve['id']}", category="cve", source="nvd", title=f"{cve['id']}: {title}",
        url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}", summary=clean_text(desc, 600),
        published_at=iso_nvd(cve.get("published")), updated_at=iso_nvd(cve.get("lastModified")),
        severity=severity, cvss=score, in_kev=bool(cve.get("cisaExploitAdd")),
        tags=[c.lower() for c in cwes],
        extra={"cve": cve["id"], "vector": vector, "cwes": cwes, "products": products,
               "status": cve.get("vulnStatus"),
               "refs": [r["url"] for r in (cve.get("references") or [])[:8]]},
    )


def iso_nvd(value: str | None) -> str | None:
    from ..models import parse_iso
    return iso(parse_iso(value)) if value else None


def fetch(ctx: Context) -> list[Item]:
    api_key = ctx.secrets.get("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    interval = 0.7 if api_key else 6.5  # 50 req/30s with key, 5 req/30s without
    start = max(ctx.since, ctx.now - MAX_WINDOW)
    max_age = timedelta(days=ctx.config.get("nvd_max_age_days", 30))
    oldest = iso(ctx.now - max_age)
    items: list[Item] = []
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
            if not it.in_kev and it.published_at and it.published_at < oldest:
                skipped += 1  # old CVE that was merely re-analysed: not news, saves D1 writes
                continue
            items.append(it)
        index += data.get("resultsPerPage") or PAGE
        log.info("nvd: %d/%d", min(index, total), total)
    log.info("nvd: kept %d, skipped %d re-analysed CVEs older than %s", len(items), skipped, max_age)
    return items
