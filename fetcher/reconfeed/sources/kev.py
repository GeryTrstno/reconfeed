"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

from datetime import timedelta

from ..models import Item, iso, parse_iso
from . import Context

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse(entry: dict) -> Item:
    cve = entry["cveID"]
    added = iso(parse_iso(entry.get("dateAdded")))
    tags = ["kev"]
    if entry.get("knownRansomwareCampaignUse", "").lower() == "known":
        tags.append("ransomware")
    return Item(
        id=f"cve:{cve}", category="cve", source="cisa-kev",
        title=f"{cve}: {entry.get('vulnerabilityName') or entry.get('product')}",
        url=f"https://nvd.nist.gov/vuln/detail/{cve}", summary=entry.get("shortDescription"),
        published_at=added, in_kev=True, tags=tags,
        extra={"cve": cve, "kev": {"vendor": entry.get("vendorProject"), "product": entry.get("product"),
               "date_added": entry.get("dateAdded"), "due_date": entry.get("dueDate"),
               "action": entry.get("requiredAction"), "name": entry.get("vulnerabilityName")}},
    )


def fetch(ctx: Context) -> list[Item]:
    resp = ctx.client.get(FEED)
    resp.raise_for_status()
    # Only emit recently added entries; older ones are flagged via NVD's cisaExploitAdd field.
    cutoff = ctx.since - timedelta(days=2)
    out = []
    catalogue = resp.json().get("vulnerabilities", [])
    ctx.shared["kev"] = {e["cveID"]: e for e in catalogue}
    for entry in catalogue:
        added = parse_iso(entry.get("dateAdded"))
        if added and added >= cutoff:
            out.append(parse(entry))
    return out
