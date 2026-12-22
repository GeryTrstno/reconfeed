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

The whole catalogue still goes somewhere: `sync` keeps the `bounty_program` table (the "Program Bounty" page)
up to date, writing only programs that changed.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Item, compact_json, iso, safe_url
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
    kinds: dict[str, str] = field(default_factory=dict)  # target -> asset tag

    def __post_init__(self) -> None:
        # Keys end up in item ids, which the API only accepts as [\w.:-]
        self.key = re.sub(r"[^\w.-]+", "-", self.key).strip("-")[:80] or "unknown"

    @property
    def pid(self) -> str:
        return f"{self.platform}:{self.key}"

    def scope_hash(self) -> str:
        return hashlib.sha1("\n".join(sorted(set(self.targets))).encode(), usedforsecurity=False).hexdigest()[:10]


def _targets(prog: dict, ident: str, kind: str) -> tuple[list[str], set[str], dict[str, str]]:
    names: list[str] = []
    kinds: dict[str, str] = {}
    for t in (prog.get("targets") or {}).get("in_scope") or []:
        name = str(t.get(ident) or "").strip()[:200]
        if not name:
            continue
        names.append(name)
        if tag := asset_tag(t.get(kind)):
            kinds[name] = tag
    return names, set(kinds.values()), kinds


def is_wildcard(target: str) -> bool:
    return target.startswith("*.") or "://*." in target


def normalise(platform: str, data: list[dict]) -> list[Program]:
    out: list[Program] = []
    for p in data:
        if platform == "hackerone":
            if p.get("submission_state") != "open":
                continue
            targets, tags, kinds = _targets(p, "asset_identifier", "asset_type")
            out.append(Program(platform, p["handle"], p.get("name") or p["handle"], p.get("url"), targets, tags,
                               bounty=bool(p.get("offers_bounties")), kinds=kinds))
        elif platform == "bugcrowd":
            url = p.get("url") or ""
            key = url.rstrip("/").rsplit("/", 1)[-1] or p.get("name", "")
            targets, tags, kinds = _targets(p, "target", "type")
            payout = p.get("max_payout")
            out.append(Program(platform, key, (p.get("name") or key).strip(), url or None, targets, tags,
                               bounty=bool(payout), max_bounty=payout or None, kinds=kinds))
        elif platform == "intigriti":
            if p.get("status") != "open" or p.get("confidentiality_level") != "public":
                continue
            targets, tags, kinds = _targets(p, "endpoint", "type")
            mx, mn = p.get("max_bounty") or {}, p.get("min_bounty") or {}
            out.append(Program(platform, f"{p.get('company_handle')}/{p.get('handle')}", p.get("name") or p["handle"],
                               p.get("url"), targets, tags, bounty=bool(mx.get("value")),
                               max_bounty=mx.get("value") or None, min_bounty=mn.get("value") or None,
                               currency=mx.get("currency") or "USD", kinds=kinds))
        elif platform == "yeswehack":
            if p.get("disabled") or not p.get("public", True):
                continue
            targets, tags, kinds = _targets(p, "target", "type")
            out.append(Program(platform, p["id"], p.get("name") or p["id"],
                               f"https://yeswehack.com/programs/{p['id']}", targets, tags,
                               bounty=bool(p.get("max_bounty")), max_bounty=p.get("max_bounty") or None,
                               min_bounty=p.get("min_bounty") or None, currency="EUR", kinds=kinds))
    return out


def _money(p: Program) -> str:
    sym = {"USD": "$", "EUR": "€"}.get(p.currency, f"{p.currency} ")
    if p.max_bounty:
        return f"bounty hingga {sym}{p.max_bounty:,.0f}"
    return "bounty" if p.bounty else "VDP (tanpa bounty)"


def _base_tags(p: Program) -> list[str]:
    return ["bug-bounty" if p.bounty else "vdp", p.platform, *sorted(p.asset_tags)]


def _extra(p: Program, **more) -> dict:
    return {"pid": p.pid, "platform": p.platform, "program": p.name, "max_bounty": p.max_bounty,
            "min_bounty": p.min_bounty, "currency": p.currency, "bounty": p.bounty,
            "targets_in_scope": len(set(p.targets)), **more}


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
    # New wildcards and mobile apps are the changes worth dropping other work for: list them first.
    wildcards = [t for t in added if is_wildcard(t)]
    mobile = [t for t in added if p.kinds.get(t) == "mobile"]
    added = [*wildcards, *mobile, *(t for t in added if t not in wildcards and t not in mobile)]
    return Item(
        id=f"bounty:{p.pid}:{p.scope_hash()}", category="bounty", source=p.platform, title=title, url=p.url,
        published_at=now, summary=summary,
        tags=["scope-update", *_base_tags(p), *(["scope-added"] if added else []),
              *(["wildcard-added"] if wildcards else []), *(["mobile-added"] if mobile else [])],
        extra=_extra(p, kind="scope", added=added[:MAX_LISTED], removed=removed[:MAX_LISTED],
                     added_count=len(added), removed_count=len(removed),
                     wildcards_added=len(wildcards) or None, mobile_added=len(mobile) or None),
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
    ctx.shared["programs"], ctx.shared["platforms"] = programs, fetched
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


# --- Catalogue table --------------------------------------------------------------------------------------------
_COLS = ("id", "platform", "name", "url", "bounty", "min_bounty", "max_bounty", "currency", "assets", "wildcards",
         "targets_count", "targets", "hash")


def _row(p: Program) -> dict:
    targets = sorted(set(p.targets), key=lambda t: (not is_wildcard(t), t))
    row = {"id": p.pid, "platform": p.platform, "name": p.name, "url": safe_url(p.url), "bounty": int(p.bounty),
           "min_bounty": p.min_bounty, "max_bounty": p.max_bounty, "currency": p.currency,
           "assets": sorted(p.asset_tags), "wildcards": sum(map(is_wildcard, targets)), "targets_count": len(targets),
           "targets": [[t, p.kinds.get(t)] for t in targets]}
    digest = hashlib.sha1(compact_json(row).encode(), usedforsecurity=False).hexdigest()[:12]
    return {**row, "hash": digest}


def sync(store, programs: list[Program], platforms: set[str], now: str) -> str:
    """Write new and changed programs to `bounty_program`; programs that disappeared become inactive."""
    stored = {r["id"]: r for r in store.execute("SELECT id, platform, hash, active FROM bounty_program")}
    rows = {p.pid: _row(p) for p in programs}
    changed = [r for r in rows.values()
               if r["id"] not in stored or stored[r["id"]]["hash"] != r["hash"] or not stored[r["id"]]["active"]]
    batch: list[dict] = []
    size = 0
    for row in changed:
        row_size = len(compact_json(row))
        if batch and size + row_size > 500_000:                # one JSON parameter; D1 allows 2 MB
            _write(store, batch, now, baseline=not stored)
            batch, size = [], 0
        batch.append(row)
        size += row_size
    if batch:
        _write(store, batch, now, baseline=not stored)
    gone = [i for i, r in stored.items() if r["active"] and r["platform"] in platforms and i not in rows]
    if gone:
        store.execute("UPDATE bounty_program SET active = 0, changed_at = ? "
                      "WHERE id IN (SELECT value FROM json_each(?))", [now, compact_json(gone)])
    return f"{len(rows)} programs, {len(changed)} written, {len(gone)} closed"


def _write(store, rows: list[dict], now: str, baseline: bool) -> None:
    values = ", ".join(f"json_extract(j.value, '$.{c}')" for c in _COLS)
    updates = ", ".join(f"{c} = excluded.{c}" for c in _COLS[1:])
    # changed_at stays empty for the initial catalogue, so "recently changed" is not the whole list.
    store.execute(
        f"""INSERT INTO bounty_program ({", ".join(_COLS)}, first_seen, changed_at, active)
            SELECT {values}, ?1, ?2, 1 FROM json_each(?3) j WHERE true
            ON CONFLICT(id) DO UPDATE SET {updates}, active = 1, changed_at = ?1""",
        [now, None if baseline else now, compact_json(rows)])
