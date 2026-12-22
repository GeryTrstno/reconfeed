"""Snapshot for the public read-only demo (GitHub Pages).

Exports recent items from the store as JSON files that the web app reads in demo mode (web/src/demo.ts):
demo.json holds the feed; demo-kb.json, demo-programs.json and demo-trends.json are loaded when their page is
opened. Personal state never leaves the private dashboard: no read/bookmark marks, saved filters, engagements
or followed programs, and no user-added watchlist terms (the demo uses the default watchlist from
sources.yaml). Summaries are kept only where they are public advisories (CVE) or text we generated ourselves
(bug bounty changes); news, business, job and event items link out instead.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path

from .models import iso
from .store import Store

log = logging.getLogger(__name__)

COLS = ("id, category, source, title, url, summary, lang, published_at, fetched_at, tags, severity, cvss, "
        "epss, in_kev, has_exploit, event_start, event_end, extra")
SORT = "coalesce(published_at, fetched_at)"
PAGE = 250
SUMMARY_KEEP = {"cve", "bounty"}
SUMMARY_MAX = 500
# "critical" events exist only for CVEs that match the private watchlist, so they would give it away.
PUBLIC_EVENT = "kind <> 'critical'"
PROGRAM_TARGETS = 100           # per program; a few list thousands
KB_CVES = 40                    # per product, the most useful ones
# What "Cek Stack" knows in the demo, by vendor. Names as in kb_product.
KB_PRODUCTS: dict[str, tuple[str, ...]] = {
    "apache": ("http server", "tomcat", "struts", "log4j", "activemq", "solr"),
    "f5": ("nginx", "big ip access policy manager", "big ip local traffic manager"),
    "microsoft": ("internet information services", "exchange server", "sharepoint server"),
    "openbsd": ("openssh",), "openssl": ("openssl",), "php": ("php",), "mysql": ("mysql",),
    "mariadb": ("mariadb",), "oracle": ("mysql", "mysql server", "weblogic server"),
    "postgresql": ("postgresql",), "redis": ("redis",), "mongodb": ("mongodb",),
    "elastic": ("elasticsearch", "kibana"), "elasticsearch": ("elasticsearch",), "wordpress": ("wordpress",),
    "drupal": ("drupal",), "joomla": ("joomla",), "elementor": ("website builder", "pro"),
    "laravel": ("framework", "laravel", "livewire"), "facade": ("ignition",),
    "adobe": ("magento", "commerce", "coldfusion"), "gitlab": ("gitlab",), "jenkins": ("jenkins",),
    "jetbrains": ("teamcity",),
    "atlassian": ("confluence server", "confluence data center", "jira server", "jira data center"),
    "fortinet": ("fortios",), "paloaltonetworks": ("pan os",),
    "ivanti": ("connect secure", "endpoint manager mobile"),
    "citrix": ("netscaler application delivery controller", "netscaler gateway"),
    "cisco": ("adaptive security appliance software", "ios xe"), "sonicwall": ("sonicos",),
    "mikrotik": ("routeros",), "vmware": ("vcenter server", "esxi", "spring framework"),
    "progress": ("moveit transfer",), "grafana": ("grafana",), "synacor": ("zimbra collaboration suite",),
    "roundcube": ("webmail",), "phpmyadmin": ("phpmyadmin",), "webmin": ("webmin",), "samba": ("samba",),
    "exim": ("exim",), "proftpd": ("proftpd",), "vsftpd project": ("vsftpd",), "zabbix": ("zabbix",),
    "vercel": ("next.js",), "facebook": ("react",), "nodejs": ("node.js",), "djangoproject": ("django",),
    "rubyonrails": ("rails",),
}

# (label, where, params, order, cap). CVEs: the notable ones of the last 30 days first, then the newest.
QUERIES: list[tuple[str, str, list, str, int]] = [
    ("cve-notable", f"category = 'cve' AND {SORT} >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 days') "
     "AND (in_kev = 1 OR cvss >= 9 OR has_exploit = 1 OR epss >= 0.1)", [], f"{SORT} DESC", 500),
    # Older CVEs that are back in the feed because they entered KEV or got an exploit.
    ("cve-escalated", "category = 'cve' AND id IN (SELECT item_id FROM item_event WHERE "
     f"{PUBLIC_EVENT} AND at >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 days'))", [], f"{SORT} DESC", 250),
    ("cve-recent", f"category = 'cve' AND {SORT} >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-14 days')",
     [], f"{SORT} DESC", 500),
    *[(cat, f"category = ? AND {SORT} >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-30 days')", [cat],
       f"{SORT} DESC", cap) for cat, cap in (("news", 250), ("biz", 100), ("bounty", 120), ("job", 100))],
    ("event", "category = 'event' AND coalesce(event_end, event_start) >= strftime('%Y-%m-%dT%H:%M:%SZ','now')",
     [], "event_start ASC", 80),
]


def _rows(store: Store, where: str, params: list, order: str, cap: int) -> list[dict]:
    out: list[dict] = []
    while len(out) < cap:
        n = min(PAGE, cap - len(out))
        page = store.execute(f"SELECT {COLS} FROM items WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
                             [*params, n, len(out)])
        out += page
        if len(page) < n:
            break
    return out


def _clean(row: dict) -> dict:
    item = dict(row)
    item["tags"] = json.loads(item.get("tags") or "[]")
    item["extra"] = json.loads(item.get("extra") or "{}")
    item["in_kev"] = bool(item.get("in_kev"))
    item["has_exploit"] = bool(item.get("has_exploit"))
    summary = item.get("summary")
    if item["category"] not in SUMMARY_KEEP or not summary:
        item["summary"] = None
    elif len(summary) > SUMMARY_MAX:
        item["summary"] = summary[: SUMMARY_MAX - 1].rstrip() + "…"
    return item


def snapshot(store: Store, watchlist: list[dict], now: datetime) -> dict:
    items: dict[str, dict] = {}
    for _label, where, params, order, cap in QUERIES:
        for row in _rows(store, where, params, order, cap):
            items.setdefault(row["id"], _clean(row))
    # Story clusters: members carry their lead's id so the demo folds them like the API does.
    try:
        for r in store.execute("SELECT item_id, cluster_id FROM item_cluster WHERE item_id <> cluster_id"):
            if r["item_id"] in items and r["cluster_id"] in items:
                items[r["item_id"]]["cluster_lead"] = r["cluster_id"]
    except Exception as exc:  # noqa: BLE001 - table missing on a database that predates clustering
        log.warning("demo snapshot without story clusters: %s", exc)
    events = store.execute(f"SELECT item_id, kind, at, detail FROM item_event WHERE {PUBLIC_EVENT} ORDER BY at")
    for r in events:
        if r["item_id"] in items:
            items[r["item_id"]].setdefault("events", []).append({k: r[k] for k in ("kind", "at", "detail")})
    sources = store.execute("SELECT source, last_run, last_success, last_status, last_count FROM fetch_state "
                            "ORDER BY source")
    terms = [{"id": i + 1, "term": w["term"], "kind": w.get("kind", "keyword"), "weight": int(w.get("weight", 30))}
             for i, w in enumerate(watchlist)]
    return {"generated_at": iso(now), "items": list(items.values()), "watchlist": terms, "sources": sources}


def knowledge_base(store: Store) -> list[dict]:
    """The answer of /api/kb/match (web/worker/kb.ts) for each of KB_PRODUCTS that is on file."""
    plain = ("cve", "name", "title", "published", "cvss", "vector", "ssvc", "epss", "kev", "ransomware", "nuclei",
             "changed_at")
    encoded = ("cwes", "msf", "edb")
    cols = ", ".join(f"k.{c}" for c in (*plain, *encoded, "products"))
    # Same order as IMPORTANCE in web/worker/kb.ts.
    usefulness = """(k.kev IS NOT NULL) * 60 + (k.msf <> '[]') * 40 + (k.nuclei IS NOT NULL) * 25
      + (k.edb <> '[]') * 8 + coalesce(k.ssvc LIKE 'active%', 0) * 30 + coalesce(k.epss, 0) * 40
      + coalesce(k.cvss, 0) * 3"""
    out = []
    for vendor, products in KB_PRODUCTS.items():
        for product in products:
            rows = store.execute(
                f"""SELECT {cols}, count(*) OVER () AS total
                    FROM kb_product p CROSS JOIN kb_cve k ON k.cve = p.cve
                    WHERE p.product = ? AND p.vendor = ?
                    ORDER BY {usefulness} DESC LIMIT {KB_CVES}""", [product, vendor])
            cves = []
            for r in rows:
                own = (e for e in json.loads(r["products"]) if (e["p"], e["v"]) == (product, vendor))
                ranges = {k: v for k, v in next(own, {"r": ["*"]}).items() if k not in ("p", "v")}
                cves.append({**{c: r[c] for c in plain}, **{c: json.loads(r[c]) for c in encoded}, "affected": ranges})
            if cves:
                out.append({"product": product, "vendor": vendor, "total": rows[0]["total"], "cves": cves})
    return out


def programs(store: Store) -> list[dict]:
    """The bug bounty catalogue as /api/programs lists it, with the targets of each program as `list`."""
    out: list[dict] = []
    while True:
        page = store.execute(
            f"""SELECT id, platform, name, url, bounty, min_bounty AS min, max_bounty AS max, currency, assets,
                  wildcards, targets_count AS targets, first_seen, changed_at,
                  (SELECT json_group_array(json(value))
                   FROM (SELECT value FROM json_each(b.targets) LIMIT {PROGRAM_TARGETS})) AS list
                FROM bounty_program b WHERE active = 1
                ORDER BY coalesce(changed_at, first_seen) DESC, name COLLATE NOCASE, id
                LIMIT {PAGE} OFFSET ?""", [len(out)])
        out += [{**r, "assets": json.loads(r["assets"]), "list": json.loads(r["list"])} for r in page]
        if len(page) < PAGE:
            return out


def weekly_trends(store: Store) -> dict | None:
    value = json.loads(store.get_kv("trends") or "null")
    if value:
        value["events"].pop("critical", None)
    return value


def export(store: Store, watchlist: list[dict], now: datetime, out: Path) -> dict:
    """Writes the snapshot to `out` (demo.json) and the data of the other pages next to it (demo-kb.json, ...)."""
    snap = snapshot(store, watchlist, now)
    out.parent.mkdir(parents=True, exist_ok=True)
    files = {"": snap, "-kb": knowledge_base(store), "-programs": programs(store), "-trends": weekly_trends(store)}
    for suffix, data in files.items():
        out.with_stem(out.stem + suffix).write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    return snap
