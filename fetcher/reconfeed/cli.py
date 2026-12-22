"""ReconFeed fetcher CLI.

  reconfeed init-db  [--db local.db]                 create schema + seed watchlist (SQLite)
  reconfeed run      [--db local.db] [--only nvd,rss] fetch all enabled sources and upsert
  reconfeed seed     [--db local.db]                 seed watchlist only (works on D1 too)
  reconfeed export-demo --out demo.json [--db local.db] snapshot for the public read-only demo

Without --db, the Cloudflare D1 backend is used (CF_ACCOUNT_ID, CF_D1_DATABASE_ID, CF_API_TOKEN).
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import timedelta
from pathlib import Path

import yaml

from . import cluster, demo, kb, trends, watch
from .http import PoliteClient
from .models import Item, compact_json, iso, merge_items, parse_iso, utcnow
from .sources import Context, bounty, registry
from .sources import epss as epss_src
from .sources import exploitdb as edb_src
from .sources import signals as signals_src
from .store import D1Store, SQLiteStore, Store
from .tagging import Tagger

log = logging.getLogger("reconfeed")
CONFIG = Path(__file__).resolve().parent.parent / "config" / "sources.yaml"
SECRET_KEYS = ("NVD_API_KEY", "GITHUB_TOKEN")


def load_config(path: Path = CONFIG) -> dict:
    return yaml.safe_load(path.read_text())


def open_store(db: str | None) -> Store:
    if db:
        return SQLiteStore(db)
    try:
        return D1Store(os.environ["CF_ACCOUNT_ID"], os.environ["CF_D1_DATABASE_ID"], os.environ["CF_API_TOKEN"])
    except KeyError as exc:
        sys.exit(f"Missing env {exc}; pass --db for a local SQLite database instead.")


def run(store: Store, config: dict, only: set[str] | None = None, client: PoliteClient | None = None) -> dict:
    settings = config.get("settings", {})
    now = utcnow()
    secrets = {k: os.environ[k] for k in SECRET_KEYS if os.environ.get(k)}
    tagger = Tagger.from_file()
    fetchers = registry()
    enabled = [s for s in config.get("enabled_sources", list(fetchers)) if not only or s in only]
    collected: list[Item] = []
    report: dict[str, str] = {}
    exploit_cves: set[str] = set()
    signals: signals_src.Signals | None = None
    shared: dict = {}
    client = client or PoliteClient(min_interval=settings.get("min_interval", 1.0))

    for name in enabled:
        st = store.get_state(name)
        last_ok = parse_iso(st.get("last_success"))
        since = (last_ok - timedelta(hours=settings.get("overlap_hours", 1))) if last_ok \
            else now - timedelta(days=settings.get("initial_days", 3))
        ctx = Context(client=client, since=since, now=now, secrets=secrets,
                      config={**settings, **config}, state=st.get("state") or {}, shared=shared)
        try:
            if name == "exploitdb":
                exploit_cves, items = edb_src.load(ctx)
            elif name == "signals":
                signals, items = signals_src.load(ctx), []
            else:
                items = fetchers[name](ctx)
            errors = ctx.state.pop("_errors", [])
            feeds = ctx.state.pop("_feeds", [])
            status = "ok" if not errors else f"partial: {'; '.join(errors)}"
            store.save_state(name, run=iso(now), success=iso(now), status=status, count=len(items),
                             state=ctx.state)
            report[name] = f"{len(items)} items" + ("" if not errors else f" ({len(errors)} feed errors)")
            collected += items
            if feeds:
                try:
                    store.save_feed_health(name, iso(now), feeds)
                except Exception as exc:  # health bookkeeping must never fail a run (e.g. schema not applied yet)
                    log.warning("feed health for %s not saved: %s", name, exc)
        except Exception as exc:
            ctx.state.pop("_feeds", None)
            log.exception("source %s failed", name)
            store.save_state(name, run=iso(now), success=None, status=f"error: {exc}", count=0, state=ctx.state)
            report[name] = f"ERROR {exc}"

    items = merge_items(collected)
    cve_items = [it for it in items if it.id.startswith("cve:")]
    for it in cve_items:
        if it.id[4:] in exploit_cves:
            it.has_exploit = True
    if cve_items and (not only or "epss" in only or "nvd" in only):
        try:
            scores = epss_src.scores(client, [it.id[4:] for it in cve_items if it.epss is None])
            for it in cve_items:
                it.epss = scores.get(it.id[4:], it.epss)
        except Exception as exc:
            log.warning("epss enrichment failed: %s", exc)
            report["epss"] = f"ERROR {exc}"
    for it in items:
        if signals:
            signals.apply(it)
        tagger.apply(it)
    n = store.upsert(items)
    # Watchlist matches: re-index everything if the watchlist changed, else just this run's items.
    if not watch.rebuild_if_changed(store):
        watch.index_items(store, items)
    # Same story on several outlets -> one card with "+N sumber"
    try:
        report["clustered"] = str(cluster.cluster_items(store, items, now))
    except Exception as exc:  # grouping is cosmetic; never fail the run over it (e.g. schema not applied yet)
        log.warning("clustering failed: %s", exc)
    # Exploits published for CVEs we already stored in earlier runs
    recent_exploit_cves = {c for it in collected if it.source == "exploit-db" for c in it.extra.get("cves", [])}
    if recent_exploit_cves:
        store.flag_exploits(recent_exploit_cves)
    # Metasploit modules / nuclei templates that appeared for CVEs stored in earlier runs
    if signals:
        exploits = signals.new_metasploit_exploits
        store.flag_signal(exploits, "metasploit", exploit=True)
        store.flag_signal(signals.new_metasploit - exploits, "metasploit")
        store.flag_signal(signals.new_nuclei, "nuclei-template")
    store.prune(settings.get("retention_news_days", 180), settings.get("retention_cve_days", 365),
                settings.get("retention_job_days", 60))
    report["upserted"] = str(n)
    daily: dict[str, float] = {}
    if not only or "epss" in only:
        daily = epss_src.daily(client, Path(settings.get("cache_dir", ".cache")), now)
        report["epss-refresh"] = refresh_epss(store, client, settings, now, daily)
    if programs := shared.get("programs"):
        _step(report, "programs", lambda: bounty.sync(store, programs, shared["platforms"], iso(now)))
    if signals and "nvd" in shared:
        _step(report, "kb", lambda: update_kb(store, client, config, signals, shared, daily, now, secrets))
        _step(report, "trends", lambda: refresh_trends(store, now))
    if store.write_limit:
        _step(report, "d1", lambda: f"{store.rows_read:,} rows read, {store.rows_written:,} written this run, "
                                    f"{store.save_writes(f'{now:%Y-%m-%d}'):,} counted today "
                                    f"(limit {store.write_limit:,})")

    return report


def _step(report: dict, name: str, work) -> None:
    """Run one step after the feed itself is stored. Its failure is reported, never spread to the other steps.
    The schema is applied by the deploy workflow, which may finish after the first fetch with new code."""
    try:
        report[name] = work()
    except Exception as exc:
        if "no such table" in str(exc):
            report[name] = "skipped (schema not applied yet)"
        else:
            log.exception("%s failed", name)
            report[name] = f"ERROR {exc}"


def kb_budget(store: Store, cfg: dict, now) -> int:
    """Row writes the knowledge base may use now. It stops well below D1's daily limit, because the feed and
    the dashboard stop working when the limit is reached."""
    if not store.write_limit:
        return 10**9
    counter = store.write_counter()
    if counter is None:                         # never counted: assume what the fetcher used to write per hour
        used = 3000 * now.hour
    elif counter["day"] != f"{now:%Y-%m-%d}":
        used = 0
    elif counter.get("whole"):
        used = counter["rows"]
    else:                                       # the day's total is unknown, and one portion has gone in already
        return 0
    left = cfg.get("daily_writes", 70_000) - used - store.rows_written
    return max(0, min(cfg.get("writes_per_run", 25_000), left))


def update_kb(store: Store, client: PoliteClient, config: dict, signals, shared: dict, daily: dict, now,
              secrets: dict) -> str:
    cfg = config.get("knowledge_base") or {}
    cache_dir = Path(config.get("settings", {}).get("cache_dir", ".cache"))
    state = store.get_state("kb").get("state") or {}
    try:
        done = kb.update(
            store, client,
            kb.Signals(kev=shared.get("kev") or {}, metasploit=signals.metasploit, nuclei=signals.nuclei,
                       nuclei_names=signals.nuclei_names, exploitdb=shared.get("exploitdb") or {},
                       exploitdb_since=cfg.get("exploitdb_since", 2010)),
            shared["nvd"], now=now, state=state, cache_dir=cache_dir, budget=kb_budget(store, cfg, now),
            settings=cfg, epss=daily, api_key=secrets.get("NVD_API_KEY"))
    except Exception as exc:
        if "no such table" not in str(exc):
            store.save_state("kb", run=iso(now), success=None, status=f"error: {exc}", count=0, state=state)
        raise
    # The browser's product list: rebuilt twice a day, or at once while the initial load is still running.
    if done["new"] > 500 or _older_than(store, "kb_products", now, hours=12):
        store.set_kv("kb_products", compact_json(kb.product_index(store)))
    # "partial" makes the app warn that a stack check is incomplete (kbGap in web/src/stackCheck.ts reads the number).
    gaps = "; ".join(filter(None, [f"{done['waiting']} CVEs waiting for the next runs" if done["waiting"] else None,
                                   done.get("error")]))
    if not gaps and state.get("loaded") != kb.FORMAT:
        gaps = "initial load not started, a source of exploit signals failed"
    store.save_state("kb", run=iso(now), success=iso(now), status=f"partial: {gaps}" if gaps else "ok",
                     count=done["new"], state=state)
    return (f"{done['stored']} CVEs (+{done['new']} new, {done['signals']} new signals, {done['records']} updated)"
            + (f"; {gaps}" if gaps else ""))


def _older_than(store: Store, name: str, now, hours: int) -> bool:
    rows = store.execute("SELECT updated_at FROM alert_state WHERE key = ?", [name])
    last = parse_iso(rows[0]["updated_at"]) if rows else None
    return last is None or now - last >= timedelta(hours=hours)


def refresh_trends(store: Store, now) -> str:
    # A half-loaded knowledge base would show a slump in every chart.
    if not (store.get_state("kb").get("state") or {}).get("loaded"):
        return "waiting for the initial load of the knowledge base"
    if not _older_than(store, trends.KEY, now, hours=12):
        return "up to date"
    doc = trends.compute(store, now)
    store.set_kv(trends.KEY, compact_json(doc))
    return f"{len(doc['classes'])} bug classes, {len(doc['new_kev'])} new KEV entries"


def refresh_epss(store: Store, client: PoliteClient, settings: dict, now, daily: dict[str, float] | None = None) -> str:
    """Daily EPSS refresh for stored CVEs. Saved under fetch_state 'epss-refresh' on every run (so the
    health check does not see a once-a-day job as failing); the last refresh time lives in its state."""
    st = store.get_state("epss-refresh")
    state = st.get("state") or {}
    last = parse_iso(state.get("last_refresh"))
    every = timedelta(hours=settings.get("epss_refresh_hours", 20))
    if last and now - last < every:
        result = f"skipped (next in {int((last + every - now).total_seconds() // 3600)} h)"
        store.save_state("epss-refresh", run=iso(now), success=iso(now), status="ok", count=0, state=state)
        return result
    try:
        n = epss_src.refresh_stored(store, client, days=settings.get("epss_refresh_days", 30), known=daily)
    except Exception as exc:
        log.warning("epss refresh failed: %s", exc)
        store.save_state("epss-refresh", run=iso(now), success=None, status=f"error: {exc}", count=0, state=state)
        return f"ERROR {exc}"
    state["last_refresh"] = iso(now)
    store.save_state("epss-refresh", run=iso(now), success=iso(now), status="ok", count=n, state=state)
    return f"{n} scores updated"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="reconfeed")
    ap.add_argument("command", choices=["init-db", "run", "seed", "export-demo"])
    ap.add_argument("--db", help="local SQLite path (default: Cloudflare D1 from env)")
    ap.add_argument("--only", help="comma-separated source names")
    ap.add_argument("--out", help="export-demo: output JSON path", default="demo.json")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    store = open_store(args.db)
    if args.command == "init-db":
        store.init_schema()
        store.seed_watchlist(config.get("watchlist", []))
        print("schema ready")
    elif args.command == "seed":
        store.seed_watchlist(config.get("watchlist", []))
    elif args.command == "export-demo":
        snap = demo.export(store, config.get("watchlist", []), utcnow(), Path(args.out))
        print(f"demo snapshot: {len(snap['items'])} items -> {args.out}")
    else:
        report = run(store, config, set(args.only.split(",")) if args.only else None)
        for k, v in report.items():
            print(f"{k:>10}: {v}")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
                fh.write("| source | result |\n|---|---|\n")
                fh.writelines(f"| {k} | {v} |\n" for k, v in report.items())
        # Fail the workflow run (GitHub then notifies the owner) when any source errored outright. The other
        # sources were still upserted. "partial" (e.g. one RSS feed down) does not fail the run.
        if any(v.startswith("ERROR") for k, v in report.items() if k != "upserted"):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
