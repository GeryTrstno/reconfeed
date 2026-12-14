"""Bug bounty programs: new public programs and in-scope changes on HackerOne, Bugcrowd, Intigriti and
YesWeHack, from arkadiyt/bounty-targets-data (refreshed by its author every ~30 minutes, MIT licensed).

The fetcher does not emit the whole catalogue (~900 programs, ~50k targets). It diffs against the
previous run and emits:
  * `bounty:<platform>:<key>`          a program that was not there last time
  * `bounty:<platform>:<key>:<hash>`   a program whose in-scope target list changed

Change detection uses a compact {program: scope-hash} map kept in fetch_state, so it survives a lost
cache. The full previous target lists (for "+ added / - removed" details) live in the Actions cache
directory; without them a change is still reported, just without the target diff.
The very first run only records a baseline and emits nothing, so the feed is not flooded.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Item, iso
from . import Context

log = logging.getLogger(__name__)

BASE = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"
PLATFORMS = {
    "hackerone": "HackerOne",
    "bugcrowd": "Bugcrowd",
    "intigriti": "Intigriti",
    "yeswehack": "YesWeHack",
}
MAX_LISTED = 20  # targets listed per item in `extra`

_WEB = {"url", "wildcard", "website", "web-application", "api", "application"}
_MOBILE = {"google_play_app_id", "apple_store_app_id", "other_apk", "other_ipa", "testflight", "android", "ios",
           "mobile-application", "mobile-application-android", "mobile-application-ios", "windows_app_store_app_id"}
_NETWORK = {"cidr", "ip_address", "network", "iprange"}
_HW = {"hardware", "iot", "device"}


def asset_tag(kind: str | None) -> str | None:
    k = (kind or "").lower()
    if k in _WEB:
        return "web"
    if k in _MOBILE:
        return "mobile"
    if k in _NETWORK:
        return "network"
    if k in _HW:
        return "hardware"
    if k == "source_code":
        return "source-code"
    if k == "smart_contract":
        return "web3"
    if k == "ai_model":
        return "ai"
    return None


@dataclass
class Program:
    platform: str
    key: str
    name: str
    url: str | None
    targets: list[str]
    asset_tags: set[str] = field(default_factory=set)
    bounty: bool = True
    max_bounty: float | None = None
    min_bounty: float | None = None
    currency: str = "USD"

    def __post_init__(self) -> None:
        # Keys end up in item ids, which the API only accepts as [\w.:-]
        self.key = re.sub(r"[^\w.-]+", "-", self.key).strip("-")[:80] or "unknown"

    @property
    def pid(self) -> str:
        return f"{self.platform}:{self.key}"

    def scope_hash(self) -> str:
        return hashlib.sha1("\n".join(sorted(set(self.targets))).encode(), usedforsecurity=False).hexdigest()[:10]


def _targets(prog: dict, ident: str, kind: str) -> tuple[list[str], set[str]]:
    ins = (prog.get("targets") or {}).get("in_scope") or []
    names = [str(t.get(ident) or "").strip()[:200] for t in ins]
    tags = {asset_tag(t.get(kind)) for t in ins} - {None}
    return [n for n in names if n], tags  # type: ignore[return-value]


def normalise(platform: str, data: list[dict]) -> list[Program]:
    out: list[Program] = []
    for p in data:
        if platform == "hackerone":
            if p.get("submission_state") != "open":
                continue
            targets, tags = _targets(p, "asset_identifier", "asset_type")
            out.append(Program(platform, p["handle"], p.get("name") or p["handle"], p.get("url"), targets, tags,
                               bounty=bool(p.get("offers_bounties"))))
        elif platform == "bugcrowd":
            url = p.get("url") or ""
            key = url.rstrip("/").rsplit("/", 1)[-1] or p.get("name", "")
            targets, tags = _targets(p, "target", "type")
            payout = p.get("max_payout")
            out.append(Program(platform, key, (p.get("name") or key).strip(), url or None, targets, tags,
                               bounty=bool(payout), max_bounty=payout or None))
        elif platform == "intigriti":
            if p.get("status") != "open" or p.get("confidentiality_level") != "public":
                continue
            targets, tags = _targets(p, "endpoint", "type")
            mx, mn = p.get("max_bounty") or {}, p.get("min_bounty") or {}
            out.append(Program(platform, f"{p.get('company_handle')}/{p.get('handle')}", p.get("name") or p["handle"],
                               p.get("url"), targets, tags, bounty=bool(mx.get("value")),
                               max_bounty=mx.get("value") or None, min_bounty=mn.get("value") or None,
                               currency=mx.get("currency") or "USD"))
        elif platform == "yeswehack":
            if p.get("disabled") or not p.get("public", True):
                continue
            targets, tags = _targets(p, "target", "type")
            out.append(Program(platform, p["id"], p.get("name") or p["id"],
                               f"https://yeswehack.com/programs/{p['id']}", targets, tags,
                               bounty=bool(p.get("max_bounty")), max_bounty=p.get("max_bounty") or None,
                               min_bounty=p.get("min_bounty") or None, currency="EUR"))
    return out


def _money(p: Program) -> str:
    sym = {"USD": "$", "EUR": "€"}.get(p.currency, f"{p.currency} ")
    if p.max_bounty:
        return f"bounty hingga {sym}{p.max_bounty:,.0f}"
    return "bounty" if p.bounty else "VDP (tanpa bounty)"


def _base_tags(p: Program) -> list[str]:
    return ["bug-bounty" if p.bounty else "vdp", p.platform, *sorted(p.asset_tags)]


def _extra(p: Program, **more) -> dict:
    return {"platform": p.platform, "program": p.name, "max_bounty": p.max_bounty, "min_bounty": p.min_bounty,
            "currency": p.currency, "bounty": p.bounty, "targets_in_scope": len(set(p.targets)), **more}


def new_program_item(p: Program, now: str) -> Item:
    sample = sorted(set(p.targets))[:MAX_LISTED]
    preview = ", ".join(sample[:5]) + ("…" if len(sample) > 5 else "")
    return Item(
        id=f"bounty:{p.pid}", category="bounty", source=p.platform, title=p.name,
        url=p.url, published_at=now,
        summary=f"{PLATFORMS[p.platform]} · {_money(p)} · {len(set(p.targets))} target in-scope"
                + (f": {preview}" if preview else ""),
        tags=["new-program", *_base_tags(p)],
        extra=_extra(p, kind="new", targets=sample),
    )


def scope_change_item(p: Program, now: str, old: set[str] | None) -> Item:
    new = set(p.targets)
    added = sorted(new - old) if old is not None else []
    removed = sorted(old - new) if old is not None else []
    if old is None:
        title = f"{p.name}: scope berubah"
        summary = f"{PLATFORMS[p.platform]} · {_money(p)} · sekarang {len(new)} target in-scope"
    else:
        title = f"{p.name}: scope " + " / ".join(x for x in (f"+{len(added)}" if added else "",
                                                             f"−{len(removed)}" if removed else "") if x)
        parts = []
        if added:
            parts.append("Ditambah: " + ", ".join(added[:5]) + ("…" if len(added) > 5 else ""))
        if removed:
            parts.append("Dihapus: " + ", ".join(removed[:5]) + ("…" if len(removed) > 5 else ""))
        summary = f"{PLATFORMS[p.platform]} · {_money(p)}. " + ". ".join(parts)
    return Item(
        id=f"bounty:{p.pid}:{p.scope_hash()}", category="bounty", source=p.platform, title=title, url=p.url,
        published_at=now, summary=summary,
        tags=["scope-update", *_base_tags(p)] + (["scope-added"] if added else []),
        extra=_extra(p, kind="scope", added=added[:MAX_LISTED], removed=removed[:MAX_LISTED],
                     added_count=len(added), removed_count=len(removed)),
    )


def diff(programs: list[Program], hashes: dict[str, str], snapshot: dict[str, list[str]], now: str,
         ) -> tuple[list[Item], dict[str, str], dict[str, list[str]]]:
    """Compare this run with the previous one. Returns (items, new hash map, new snapshot)."""
    items: list[Item] = []
    new_hashes: dict[str, str] = {}
    new_snapshot: dict[str, list[str]] = {}
    baseline = not hashes
    for p in programs:
        h = p.scope_hash()
        new_hashes[p.pid] = h
        new_snapshot[p.pid] = sorted(set(p.targets))
        if baseline:
            continue
        if p.pid not in hashes:
            items.append(new_program_item(p, now))
        elif hashes[p.pid] != h:
            old = snapshot.get(p.pid)
            items.append(scope_change_item(p, now, set(old) if old is not None else None))
    return items, new_hashes, new_snapshot


def _snapshot_path(ctx: Context) -> Path:
    return Path(ctx.config.get("cache_dir", ".cache")) / "bounty-scopes.json.gz"


def load_snapshot(path: Path) -> dict[str, list[str]]:
    try:
        with gzip.open(path, "rt") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def fetch(ctx: Context) -> list[Item]:
    now = iso(ctx.now)
    hashes: dict[str, str] = ctx.state.get("scopes") or {}
    path = _snapshot_path(ctx)
    snapshot = load_snapshot(path)
    platforms = ctx.config.get("bounty_platforms") or list(PLATFORMS)
    programs: list[Program] = []
    errors: list[str] = []
    fetched: set[str] = set()
    for platform in platforms:
        try:
            resp = ctx.client.get(f"{BASE}/{platform}_data.json")
            resp.raise_for_status()
            programs += normalise(platform, resp.json())
            fetched.add(platform)
        except Exception as exc:  # one platform failing must not reset the others' baseline
            log.warning("bounty %s failed: %s", platform, exc)
            errors.append(f"{platform}: {exc}")
    # Only diff platforms we actually fetched; carry the others' state forward untouched.
    prev = {k: v for k, v in hashes.items() if k.split(":", 1)[0] in fetched}
    items, new_hashes, new_snapshot = diff(programs, prev, snapshot, now)
    # A platform seen for the first time (e.g. newly enabled) is a baseline of its own.
    known = {k.split(":", 1)[0] for k in hashes}
    items = [it for it in items if it.source in known]
    for k, v in hashes.items():
        if k.split(":", 1)[0] not in fetched:
            new_hashes[k] = v
            if k in snapshot:
                new_snapshot[k] = snapshot[k]
    ctx.state["scopes"] = new_hashes
    ctx.state["_errors"] = errors
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(path, "wt") as fh:
            json.dump(new_snapshot, fh, separators=(",", ":"))
    except OSError as exc:
        log.warning("could not write bounty snapshot: %s", exc)
    log.info("bounty: %d programs, %d changes", len(programs), len(items))
    return items
