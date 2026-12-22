"""GitHub Security Advisories (reviewed) — REST /advisories."""
from __future__ import annotations

from .. import affected
from ..models import Item, clean_text, iso, parse_iso
from . import Context

API = "https://api.github.com/advisories"
MAX_PAGES = 10


def _score(adv: dict) -> float | None:
    sev = adv.get("cvss_severities") or {}
    for key in ("cvss_v4", "cvss_v3"):
        if (sev.get(key) or {}).get("score"):
            return sev[key]["score"]
    return (adv.get("cvss") or {}).get("score") or None


def parse(adv: dict) -> Item:
    cve = adv.get("cve_id")
    ecosystems = sorted({(v.get("package") or {}).get("ecosystem", "").lower()
                         for v in adv.get("vulnerabilities") or []} - {""})
    packages = sorted({(v.get("package") or {}).get("name", "")
                       for v in adv.get("vulnerabilities") or []} - {""})[:10]
    epss = (adv.get("epss") or [{}])
    epss_val = epss[0].get("percentage") if isinstance(epss, list) and epss else None
    ident = cve or adv["ghsa_id"]
    return Item(
        id=f"cve:{cve}" if cve else f"ghsa:{adv['ghsa_id']}", category="cve", source="ghsa",
        title=f"{ident}: {adv.get('summary', '').strip()}"[:300], url=adv.get("html_url"),
        summary=clean_text(adv.get("description"), 600),
        published_at=iso(parse_iso(adv.get("published_at"))),
        updated_at=iso(parse_iso(adv.get("updated_at"))),
        severity=(adv.get("severity") or "").lower() or None, cvss=_score(adv), epss=epss_val,
        tags=ecosystems + [c["cwe_id"].lower() for c in adv.get("cwes") or [] if c.get("cwe_id")],
        # Under its own key: NVD's `affected` for the same CVE names the upstream product, not the package.
        extra={"ghsa": adv["ghsa_id"], "cve": cve, "packages": packages, "ecosystems": ecosystems,
               "pkg": affected.trim(affected.from_ghsa(adv.get("vulnerabilities"))) or None},
    )


def fetch(ctx: Context) -> list[Item]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token := ctx.secrets.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    params = {"type": "reviewed", "per_page": 100, "sort": "updated", "direction": "desc",
              "updated": f">={ctx.since:%Y-%m-%d}"}
    url, items = API, []
    for _ in range(MAX_PAGES):
        resp = ctx.client.get(url, params=params, headers=headers, min_interval=0.5)
        resp.raise_for_status()
        items += [parse(a) for a in resp.json()]
        nxt = resp.links.get("next", {}).get("url")
        if not nxt:
            break
        url, params = nxt, None
    return items
