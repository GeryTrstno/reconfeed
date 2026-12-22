"""Exploit knowledge base behind "Cek Stack": which exploitable CVEs hit a given product and version.

Coverage:
  * every CVE with a CISA KEV entry, a Metasploit module, a nuclei template or (since `exploitdb_since`) an
    Exploit-DB entry;
  * CVEs since `notable_since` with CVSS >= 7 that are exploitable over the network without a victim's help
    (AV:N, UI:N), or that CISA marks as actively exploited, in products the first group already covers.

A row has two halves with a hash each, so a run only writes what changed: the NVD record (text, CVSS, SSVC,
affected versions) and the exploit signals. NVD records come from this run's NVD query, from single lookups
when a handful is missing, and for the initial load from Fraunhofer FKIE's mirror of the NVD feeds (one file
per year; asking the API for 40,000 CVEs one by one would take a day).

The initial load is spread over a few days: D1's free tier allows 100,000 row writes a day, which the feed
itself needs too. The most dangerous CVEs (KEV, Metasploit, nuclei) go in first. Changes that NVD reports to a
run without writes to spare wait in the cache for the next one: NVD does not report them again.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import lzma
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from . import affected
from .models import clean_text, compact_json, iso
from .sources import nvd

log = logging.getLogger(__name__)

MIRROR = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{year}.json.xz"
FIRST_YEAR = 1999
FORMAT = 1                      # bump when nvd_part() or affected.py change what they produce: rows are rebuilt
BATCH = 200                     # rows per statement (one JSON parameter)
LOOKUPS = 60                    # single NVD API lookups per run; more missing than this and the mirror is used
RECENT = timedelta(days=14)     # older CVEs entering the knowledge base are not news


# --- Rows ----------------------------------------------------------------------------------------------------
def _hash(value) -> str:
    return hashlib.sha1(compact_json(value).encode(), usedforsecurity=False).hexdigest()[:12]


def nvd_part(cve: dict) -> dict:
    """The columns that come from the NVD record."""
    metrics = cve.get("metrics") or {}
    score, _, vector = nvd.best_cvss(metrics)
    ssvc = nvd.ssvc(metrics)
    part = {
        "title": nvd.headline(nvd.description(cve), 180) or cve["id"],
        "published": (cve.get("published") or "")[:10] or None,
        "cvss": score, "vector": vector,
        "ssvc": "/".join(ssvc.get(k) or "-" for k in ("e", "a", "i")) if ssvc else None,
        "cwes": nvd.cwes(cve)[:4],
        "products": affected.of_nvd(cve),
    }
    return {**part, "nvd_hash": _hash([FORMAT, part])}


@dataclass
class Signals:
    """Exploit signals of one run, keyed by CVE id."""

    kev: dict[str, dict] = field(default_factory=dict)              # CISA catalogue entries
    metasploit: dict[str, list[dict]] = field(default_factory=dict)
    nuclei: dict[str, str] = field(default_factory=dict)
    nuclei_names: dict[str, str] = field(default_factory=dict)
    exploitdb: dict[str, list[dict]] = field(default_factory=dict)
    exploitdb_since: int = 2010

    def wanted(self) -> set[str]:
        edb = {c for c in self.exploitdb if int(c[4:8]) >= self.exploitdb_since}
        return self.kev.keys() | self.metasploit.keys() | self.nuclei.keys() | edb

    def rank(self, cve: str) -> tuple:
        """Load order: exploited in the wild, then ready-made tooling, then plain exploit code; newest first."""
        edb = self.exploitdb.get(cve) or []
        return (cve not in self.kev, cve not in self.metasploit and cve not in self.nuclei,
                not any(e["type"] in ("remote", "webapps") for e in edb), -int(cve[4:8]), cve)

    def part(self, cve: str) -> dict:
        kev = self.kev.get(cve) or {}
        msf = sorted(self.metasploit.get(cve) or [], key=lambda m: (m.get("type") != "exploit", -(m.get("rank") or 0)))
        edb = self.exploitdb.get(cve) or []
        name = (kev.get("vulnerabilityName") or self.nuclei_names.get(cve) or (msf[0].get("name") if msf else None)
                or (edb[0]["title"] if edb else None))
        part = {
            "kev": kev.get("dateAdded"),
            "ransomware": int((kev.get("knownRansomwareCampaignUse") or "").lower() == "known"),
            "msf": [{k: m[k] for k in ("path", "type", "rank", "check", "stability") if m.get(k)} for m in msf[:4]],
            "nuclei": self.nuclei.get(cve),
            "edb": [{"id": e["id"], "type": e["type"], "ok": int(e["ok"])} for e in edb[:4]],
        }
        # The name is left out of the hash: a reworded template title is not worth a write.
        return {**part, "name": clean_text(name, 160), "sig_hash": _hash(part) if any(part.values()) else ""}


def _severe(cvss: float | None, vector: str | None, ssvc: str | None) -> bool:
    """Exploited already, or high severity and reachable over the network without a victim's help."""
    return ssvc == "active" or ((cvss or 0) >= 7 and "AV:N" in (vector or "") and "UI:N" in (vector or ""))


def notable(part: dict, products: set[str]) -> bool:
    return (any(p["p"] in products for p in part["products"][:3])
            and _severe(part["cvss"], part["vector"], (part["ssvc"] or "").split("/")[0]))


def became_relevant(part: dict, sig: dict, now: datetime, backfill: bool = False) -> str:
    """changed_at of a CVE that is new to the knowledge base: now if it is news, otherwise its own date, so
    the initial load (which takes two days of D1's write quota) does not announce thousands of CVEs as new."""
    newest = max(part["published"] or "", sig["kev"] or "")
    if not newest or (not backfill and newest >= f"{now - RECENT:%Y-%m-%d}"):
        return iso(now)
    return f"{newest}T00:00:00Z"


# --- NVD mirror ----------------------------------------------------------------------------------------------
def iter_feed(data: bytes) -> Iterator[dict]:
    """CVE objects from one mirror file without holding the whole year in memory (2026 is 700 MB of JSON)."""
    decoder = json.JSONDecoder()
    with lzma.open(io.BytesIO(data), "rt", encoding="utf-8") as fh:
        buf = fh.read(1 << 20)
        start = buf.find('"cve_items"')
        if start < 0:
            raise ValueError("no cve_items in the NVD mirror file")
        buf = buf[buf.index("[", start) + 1:]
        while True:
            buf = buf.lstrip(" \r\n\t,")
            if buf.startswith("]"):
                return
            try:
                obj, end = decoder.raw_decode(buf)
            except ValueError:
                more = fh.read(1 << 20)
                if not more:
                    raise ValueError("NVD mirror file ends early") from None
                buf += more
                continue
            yield obj
            buf = buf[end:]


def read_mirror(client, wanted: set[str], since: str, now: datetime) -> dict[str, dict]:
    """NVD parts of all wanted CVEs plus the notable ones published since `since`."""
    found: dict[str, dict] = {}
    recent: dict[str, dict] = {}
    for year in range(FIRST_YEAR, now.year + 1):
        if year < int(since[:4]) and not any(c.startswith(f"CVE-{year}-") for c in wanted):
            continue
        resp = client.get(MIRROR.format(year=year))
        resp.raise_for_status()
        for cve in iter_feed(resp.content):
            if cve.get("vulnStatus") == "Rejected":
                continue
            if cve["id"] in wanted:
                found[cve["id"]] = nvd_part(cve)
            elif (cve.get("published") or "") >= since:
                metrics = cve.get("metrics") or {}
                score, _, vector = nvd.best_cvss(metrics)
                if _severe(score, vector, (nvd.ssvc(metrics) or {}).get("e")):
                    recent[cve["id"]] = nvd_part(cve)
        log.info("kb: NVD mirror %d read, %d wanted and %d recent CVEs so far", year, len(found), len(recent))
    products = {p["p"] for part in found.values() for p in part["products"][:3]}
    found.update({c: part for c, part in recent.items() if notable(part, products)})
    return found


# --- What is stored --------------------------------------------------------------------------------------------
class State:
    """cve -> [nvd_hash, sig_hash, epss] for every stored row, plus the products of the exploitable ones.

    Kept in the Actions cache so a run does not have to read the whole table. A token written to the database
    and to the file after every run tells whether the two still belong together; if not, the table wins."""

    TOKEN = "kb_state"  # noqa: S105 - name of a row, not a secret

    def __init__(self, store, path: Path):
        self.store, self.path = store, path
        self.rows: dict[str, list] = {}
        self.products: set[str] = set()
        token = store.get_kv(self.TOKEN)
        try:
            with gzip.open(path, "rt") as fh:
                saved = json.load(fh)
        except (OSError, ValueError):
            saved = {}
        if token and saved.get("token") == token:
            self.rows, self.products = saved["rows"], set(saved["products"])
            return
        last = ""
        while True:
            page = store.execute("SELECT cve, nvd_hash, sig_hash, epss, products FROM kb_cve WHERE cve > ? "
                                 "ORDER BY cve LIMIT 2000", [last])
            for r in page:
                self.rows[r["cve"]] = [r["nvd_hash"], r["sig_hash"], r["epss"]]
                if r["sig_hash"]:
                    self.products |= {p["p"] for p in json.loads(r["products"])[:3]}
            if len(page) < 2000:
                break
            last = page[-1]["cve"]
        log.info("kb: %d stored CVEs read from the database", len(self.rows))

    def save(self, now: datetime) -> None:
        token = f"{iso(now)}:{len(self.rows)}"
        self.store.set_kv(self.TOKEN, token)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(self.path, "wt") as fh:
            json.dump({"token": token, "rows": self.rows, "products": sorted(self.products)}, fh,
                      separators=(",", ":"))


class Budget:
    """Row writes this run may still spend, in D1's units (1 per row, 1 per product row, 1 for the index)."""

    def __init__(self, rows: int):
        self.left = rows
        self.spent = 0

    def take(self, rows: int) -> bool:
        if rows > self.left:
            return False
        self.left -= rows
        self.spent += rows
        return True


def _chunks(rows: list, size: int = BATCH) -> Iterator[list]:
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


_COLS = ("cve", "name", "title", "published", "cvss", "vector", "ssvc", "epss", "cwes", "products", "kev",
         "ransomware", "msf", "nuclei", "edb", "nvd_hash", "sig_hash", "changed_at")
_FROM_JSON = ", ".join(f"json_extract(j.value, '$.{c}')" for c in _COLS)
_NVD_COLS = ("title", "published", "cvss", "vector", "ssvc", "cwes", "products", "nvd_hash")
_SIG_COLS = ("name", "kev", "ransomware", "msf", "nuclei", "edb", "sig_hash")


def _pairs(products: Iterable[dict], cve: str) -> list[list[str]]:
    return [list(t) for t in dict.fromkeys((p["p"], p["v"], cve) for p in products)]


def insert_rows(store, rows: list[dict]) -> None:
    for chunk in _chunks(rows):
        store.execute(f"INSERT OR REPLACE INTO kb_cve ({', '.join(_COLS)}) SELECT {_FROM_JSON} FROM json_each(?) j",
                      [compact_json(chunk)])
        pairs = [p for r in chunk for p in _pairs(r["products"], r["cve"])]
        for part in _chunks(pairs, 2000):
            store.execute("INSERT OR IGNORE INTO kb_product (product, vendor, cve) SELECT json_extract(value, '$[0]'), "
                          "json_extract(value, '$[1]'), json_extract(value, '$[2]') FROM json_each(?)",
                          [compact_json(part)])


def _update(store, rows: list[dict], cols: tuple[str, ...]) -> None:
    for chunk in _chunks(rows):
        sets = ", ".join(f"{c} = json_extract(j.value, '$.{c}')" for c in cols)
        store.execute(f"UPDATE kb_cve SET {sets} FROM json_each(?) j WHERE kb_cve.cve = json_extract(j.value, '$.cve')",
                      [compact_json(chunk)])


def update_records(store, rows: list[dict]) -> None:
    """New NVD data for stored CVEs. Product rows are only touched where the product list changed."""
    for chunk in _chunks(rows):
        old = {r["cve"]: json.loads(r["products"]) for r in store.execute(
            "SELECT cve, products FROM kb_cve WHERE cve IN (SELECT value FROM json_each(?))",
            [compact_json([r["cve"] for r in chunk])])}
        gone, added = [], []
        for r in chunk:
            before = {tuple(p) for p in _pairs(old.get(r["cve"], []), r["cve"])}
            after = {tuple(p) for p in _pairs(r["products"], r["cve"])}
            gone += sorted(before - after)
            added += sorted(after - before)
        if gone:
            store.execute("DELETE FROM kb_product WHERE (product, vendor, cve) IN (SELECT json_extract(value, '$[0]'), "
                          "json_extract(value, '$[1]'), json_extract(value, '$[2]') FROM json_each(?))",
                          [compact_json(gone)])
        if added:
            store.execute("INSERT OR IGNORE INTO kb_product (product, vendor, cve) SELECT json_extract(value, '$[0]'), "
                          "json_extract(value, '$[1]'), json_extract(value, '$[2]') FROM json_each(?)",
                          [compact_json(added)])
        _update(store, chunk, _NVD_COLS)


# --- One run ----------------------------------------------------------------------------------------------------
def lookup(client, cve: str, api_key: str | None) -> dict | None:
    """One NVD record by id; None when NVD does not have it (reserved or rejected)."""
    resp = client.get(nvd.API, params={"cveId": cve}, headers={"apiKey": api_key} if api_key else {},
                      min_interval=0.7 if api_key else 6.5)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    records = [v["cve"] for v in resp.json().get("vulnerabilities", [])]
    return next((r for r in records if r.get("vulnStatus") != "Rejected"), None)


def update(store, client, signals: Signals, records: dict[str, dict], *, now: datetime, state: dict,
           cache_dir: Path, budget: int, settings: dict | None = None, epss: dict[str, float] | None = None,
           api_key: str | None = None) -> dict:
    """Bring the knowledge base up to date. `records` are the raw NVD records of this run, `state` is the
    source's saved state ({"loaded": <FORMAT of the finished initial load>, "absent": {cve: date}})."""
    cfg = settings or {}
    epss = epss or {}
    purse = Budget(budget)
    db = State(store, cache_dir / "kb-state.json.gz")
    late_file = cache_dir / "kb-late.json.gz"
    wanted = signals.wanted()
    done = {"new": 0, "signals": 0, "records": 0, "epss": 0}
    # A source that failed this run would look like "all its signals are gone".
    complete = bool(signals.kev and signals.metasploit and signals.nuclei and signals.exploitdb)

    # 1. Signals that changed on stored CVEs: the most valuable update and the cheapest.
    changed = []
    for cve in sorted(db.rows, key=signals.rank) if complete else ():
        part = signals.part(cve)
        if part["sig_hash"] != db.rows[cve][1] and purse.take(2):
            changed.append({"cve": cve, "changed_at": iso(now), **part})
            db.rows[cve][1] = part["sig_hash"]
    _update(store, changed, (*_SIG_COLS, "changed_at"))
    done["signals"] = len(changed)

    # 2. NVD records of this run and those still waiting: refresh stored CVEs, pick up new ones.
    parts = _cached(late_file).get("rows", {}) | {cve: nvd_part(raw) for cve, raw in records.items()}
    fresh: dict[str, dict] = {}
    updates = []
    late: dict[str, dict] = {}
    for cve, part in parts.items():
        stored = db.rows.get(cve)
        if stored is None:
            if cve in wanted or notable(part, db.products):
                fresh[cve] = part
        elif stored[0] != part["nvd_hash"]:
            if purse.take(1 + len(part["products"])):
                updates.append({"cve": cve, **part})
                stored[0] = part["nvd_hash"]
            else:
                late[cve] = part
    update_records(store, updates)
    done["records"] = len(updates)
    outdated = len(late)

    # 3. CVEs that should be here and are not.
    absent = {c: d for c, d in (state.get("absent") or {}).items() if d >= f"{now - timedelta(days=30):%Y-%m-%d}"}
    missing = wanted - db.rows.keys() - fresh.keys() - absent.keys()
    bulk = cache_dir / "kb-load.json.gz"
    left_out = 0
    loaded: dict[str, dict] = {}
    if complete and (state.get("loaded") != FORMAT or len(missing) > LOOKUPS * 2):
        try:
            loaded = _load_bulk(client, bulk, wanted, cfg.get("notable_since", "2024-01-01"), now)
        except Exception as exc:  # noqa: BLE001 - today's CVEs still go in; the load is tried again next run
            log.warning("kb: NVD mirror not usable: %s", exc)
            done["error"] = f"NVD mirror: {exc}"[:200]
        if loaded:
            # Until all exploitable CVEs are stored, only the mirror's copy knows every product they cover.
            covered = {p["p"] for c in wanted & loaded.keys() for p in loaded[c]["products"][:3]}
            fresh |= {c: p for c, p in parts.items() if c not in db.rows and notable(p, covered)}
            fresh = {c: parts.get(c, p) for c, p in loaded.items() if c not in db.rows} | fresh
            absent.update({c: f"{now:%Y-%m-%d}" for c in missing - fresh.keys()})
        if loaded and state.get("loaded") not in (None, FORMAT):  # rows written by an older version of this code
            rebuilt = []
            for cve, part in loaded.items():
                if cve in db.rows and db.rows[cve][0] != part["nvd_hash"] and cve not in parts:
                    if purse.take(1 + len(part["products"])):
                        rebuilt.append({"cve": cve, **part})
                        db.rows[cve][0] = part["nvd_hash"]
                    else:
                        left_out += 1
            update_records(store, rebuilt)
            done["records"] += len(rebuilt)
    else:
        for cve in sorted(missing, key=signals.rank)[:LOOKUPS]:
            try:
                raw = lookup(client, cve, api_key)
            except Exception as exc:  # noqa: BLE001 - the rest is retried next run
                log.warning("kb: NVD lookup of %s failed: %s", cve, exc)
                break
            if raw is None:
                absent[cve] = f"{now:%Y-%m-%d}"
            else:
                fresh[cve] = nvd_part(raw)

    rows = []
    for cve in sorted(fresh, key=signals.rank):
        part, sig = fresh[cve], signals.part(cve)
        relevant = became_relevant(part, sig, now, backfill=cve in loaded and cve not in parts)
        if not purse.take(1 + len(_pairs(part["products"], cve)) + (relevant >= "2026-12-01")):
            left_out += 1
            if cve in parts:
                late[cve] = part
            continue
        rows.append({"cve": cve, **part, **sig, "epss": epss.get(cve), "changed_at": relevant})
        db.rows[cve] = [part["nvd_hash"], sig["sig_hash"], epss.get(cve)]
        if sig["sig_hash"]:
            db.products |= {p["p"] for p in part["products"][:3]}
    insert_rows(store, rows)
    done["new"] = len(rows)
    if loaded and not left_out:
        state["loaded"] = FORMAT
        bulk.unlink(missing_ok=True)

    # 4. EPSS, when the daily file was read this run. Small moves do not change anything about a stack check.
    moved = [{"cve": c, "epss": epss[c]} for c, row in db.rows.items()
             if c in epss and (row[2] is None or abs(epss[c] - row[2]) >= 0.05) and purse.take(1)]
    _update(store, moved, ("epss",))
    for m in moved:
        db.rows[m["cve"]][2] = m["epss"]
    done["epss"] = len(moved)

    state["absent"] = absent
    db.save(now)
    _cache(late_file, rows=late)
    done |= {"stored": len(db.rows), "waiting": left_out + outdated, "written": purse.spent}
    return done


def _load_bulk(client, path: Path, wanted: set[str], since: str, now: datetime) -> dict[str, dict]:
    """The mirror, reduced to what the knowledge base needs. The result is cached between runs because the
    initial load is written in several portions."""
    saved = _cached(path)
    if saved and saved["since"] == since and saved["at"] >= f"{now - RECENT:%Y-%m-%d}":
        return saved["rows"]
    rows = read_mirror(client, wanted, since, now)
    _cache(path, since=since, at=f"{now:%Y-%m-%d}", rows=rows)
    return rows


def _cached(path: Path) -> dict:
    """What _cache() wrote in an earlier run; empty when it is missing, broken or from another FORMAT."""
    try:
        with gzip.open(path, "rt") as fh:
            saved = json.load(fh)
        return saved if saved["format"] == FORMAT else {}
    except (OSError, ValueError, KeyError):
        return {}


def _cache(path: Path, **data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", compresslevel=5) as fh:
        fh.write(compact_json({"format": FORMAT, **data}))


def product_index(store) -> list[list]:
    """[[product, vendor, CVEs], ...] for name completion and matching in the browser, biggest first."""
    rows = store.execute("SELECT product, vendor, count(*) AS n FROM kb_product GROUP BY product, vendor "
                         "ORDER BY n DESC, product, vendor")
    return [[r["product"], r["vendor"], r["n"]] for r in rows]
