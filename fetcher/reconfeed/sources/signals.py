"""Weaponization signals for CVEs: Metasploit modules and ProjectDiscovery nuclei templates.

Both projects publish a machine-readable index in their official GitHub repositories, so this reads
two raw files (with ETag caching) instead of scraping:
  - rapid7/metasploit-framework  db/modules_metadata_base.json  (module references -> CVE ids)
  - projectdiscovery/nuclei-templates  cves.json  (one JSON object per line, ID = CVE id)

A Metasploit exploit module means a ready-made exploit (sets has_exploit); auxiliary modules (scanners,
admin actions) only add the `metasploit` tag. A nuclei template
means a ready-made detection check (tag `nuclei-template`), useful when scoping a VAPT engagement.
"""
from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path

from . import Context

log = logging.getLogger(__name__)
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MSF_TYPES = {"exploit", "auxiliary"}


def _stability(mod: dict) -> str | None:
    """The module author's note on what running it does to the target, which matters on a client's production
    system: "safe" (crash-safe), "crash" (can take a service or the host down), None when not documented."""
    notes = (mod.get("notes") or {}).get("Stability") or []
    if any(str(n).startswith("crash-") and n != "crash-safe" for n in notes):
        return "crash"
    return "safe" if "crash-safe" in notes else None


def parse_metasploit(text: str) -> dict[str, list[dict]]:
    """CVE id -> [{name, path, type, rank, check, stability}] for exploit and auxiliary modules."""
    out: dict[str, list[dict]] = {}
    for mod in json.loads(text).values():
        if mod.get("type") not in MSF_TYPES:
            continue
        cves = {r.upper() for r in mod.get("references") or [] if CVE_RE.match(r.upper())}
        for cve in cves:
            out.setdefault(cve, []).append({"name": mod.get("name"), "path": mod.get("fullname"),
                                            "type": mod.get("type"), "rank": mod.get("rank"),
                                            "check": bool(mod.get("check")), "stability": _stability(mod)})
    return out


def _nuclei_rows(text: str) -> Iterator[tuple[str, dict]]:
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        cve = str(row.get("ID", "")).upper()
        if CVE_RE.match(cve) and row.get("file_path"):
            yield cve, row


def parse_nuclei(text: str) -> dict[str, str]:
    """CVE id -> template path in the nuclei-templates repository."""
    return {cve: row["file_path"] for cve, row in _nuclei_rows(text)}


def nuclei_names(text: str) -> dict[str, str]:
    """CVE id -> template name ("Apache Struts2 S2-053 - Remote Code Execution"): short, readable titles."""
    return {cve: str((row.get("Info") or {}).get("Name") or "").strip() for cve, row in _nuclei_rows(text)}


def _load(ctx: Context, key: str, url: str) -> tuple[str, bool]:
    """Return (text, changed). Uses the cached copy on 304 Not Modified."""
    cache = Path(ctx.config.get("cache_dir", ".cache")) / f"signals-{key}"
    st = ctx.state.setdefault(key, {})
    headers = {"If-None-Match": st["etag"]} if cache.exists() and st.get("etag") else {}
    resp = ctx.client.get(url, headers=headers)
    if resp.status_code == 304:
        return cache.read_text(encoding="utf-8"), False
    resp.raise_for_status()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(resp.text, encoding="utf-8")
    st["etag"] = resp.headers.get("ETag")
    return resp.text, True


class Signals:
    def __init__(self, metasploit: dict[str, list[dict]], nuclei: dict[str, str],
                 new_metasploit: set[str], new_nuclei: set[str], names: dict[str, str] | None = None):
        self.metasploit = metasploit
        self.nuclei = nuclei
        self.nuclei_names = names or {}
        # CVEs that gained a signal since the previous run: only these need flagging in the database.
        self.new_metasploit = new_metasploit
        self.new_nuclei = new_nuclei

    @property
    def new_metasploit_exploits(self) -> set[str]:
        return {c for c in self.new_metasploit if any(m.get("type") == "exploit" for m in self.metasploit[c])}

    def apply(self, item) -> None:
        cve = item.id[4:] if item.id.startswith("cve:") else None
        if not cve:
            return
        if mods := self.metasploit.get(cve):
            item.tags = sorted(set(item.tags) | {"metasploit"})
            if any(m.get("type") == "exploit" for m in mods):
                item.has_exploit = True
                item.tags = sorted(set(item.tags) | {"exploit-available"})
            item.extra["metasploit"] = sorted(mods, key=lambda m: m.get("type") != "exploit")[:5]
        if path := self.nuclei.get(cve):
            item.tags = sorted(set(item.tags) | {"nuclei-template"})
            item.extra["nuclei"] = path


def load(ctx: Context) -> Signals:
    """Fetch both indexes. The set of CVEs seen last time is kept in a cache file so a run only
    flags newly added CVEs (the first run flags all of them)."""
    msf_text, _ = _load(ctx, "metasploit", MSF_URL)
    nuclei_text, _ = _load(ctx, "nuclei", NUCLEI_URL)
    msf, nuclei = parse_metasploit(msf_text), parse_nuclei(nuclei_text)
    seen_file = Path(ctx.config.get("cache_dir", ".cache")) / "signals-seen.json"
    try:
        seen = json.loads(seen_file.read_text())
    except (OSError, ValueError):
        seen = {}
    new_msf = set(msf) - set(seen.get("metasploit", []))
    new_nuclei = set(nuclei) - set(seen.get("nuclei", []))
    seen_file.parent.mkdir(parents=True, exist_ok=True)
    seen_file.write_text(json.dumps({"metasploit": sorted(msf), "nuclei": sorted(nuclei)}))
    log.info("signals: %d CVEs with Metasploit modules (%d new), %d with nuclei templates (%d new)",
             len(msf), len(new_msf), len(nuclei), len(new_nuclei))
    return Signals(msf, nuclei, new_msf, new_nuclei, nuclei_names(nuclei_text))


def fetch(ctx: Context) -> list:
    """Signals enrich other items; they produce no items of their own (see cli.run)."""
    load(ctx)
    return []
