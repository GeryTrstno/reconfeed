"""Phase 3: per-feed health (silent-zero feeds)."""
from datetime import UTC, datetime
from pathlib import Path

import httpx

from reconfeed.cli import load_config, run
from reconfeed.http import PoliteClient
from reconfeed.sources import Context, jobs, rss
from reconfeed.store import SQLiteStore

FIX = Path(__file__).parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


NOW = datetime(2026, 12, 11, 6, 0, tzinfo=UTC)


def store():
    s = SQLiteStore(":memory:")
    s.init_schema()
    return s


def test_parse_feed_stats_counts_entries_before_since_filter():
    items, entries, newest = rss.parse_feed_stats(fixture_bytes("feed.xml"), {"name": "t"},
                                                  datetime(2026, 12, 11, tzinfo=UTC))
    assert items == []  # nothing new since 11 Dec...
    assert entries == 2  # ...but the feed itself is alive
    assert newest == datetime(2026, 12, 10, 9, tzinfo=UTC)


def _client(status=200, body=b""):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(status, content=body, headers={"ETag": '"x"'})
    return PoliteClient(min_interval=0, transport=httpx.MockTransport(handler))


def test_rss_reports_each_feed():
    feeds = [{"name": "alive", "url": "https://a.example/feed", "category": "news"},
             {"name": "research", "url": "https://a.example/r", "category": "news", "stale_days": 60}]
    ctx = Context(client=_client(body=fixture_bytes("feed.xml")), since=datetime(2026, 12, 9, tzinfo=UTC),
                  now=NOW, config={"feeds": feeds})
    rss.fetch(ctx)
    rows = {f["feed"]: f for f in ctx.state["_feeds"]}
    assert rows["alive"] == {"feed": "alive", "category": "news", "entries": 2, "newest_at": "2026-12-10T09:00:00Z",
                             "new": 1, "error": None, "stale_days": 3}
    assert rows["research"]["stale_days"] == 60


def test_rss_error_and_304_are_reported():
    feeds = [{"name": "gone", "url": "https://a.example/feed", "category": "biz"}]
    ctx = Context(client=_client(status=404), since=NOW, now=NOW, config={"feeds": feeds})
    rss.fetch(ctx)
    assert ctx.state["_feeds"][0]["error"] and ctx.state["_feeds"][0]["entries"] is None
    ctx = Context(client=_client(status=304), since=NOW, now=NOW, config={"feeds": feeds})
    rss.fetch(ctx)
    assert ctx.state["_feeds"][0] == {"feed": "gone", "category": "biz", "entries": None, "newest_at": None,
                                      "new": 0, "error": None, "stale_days": 3}


def test_job_parsers_fill_stats(load_json):
    stats: dict = {}
    jobs.parse_remoteok(load_json("remoteok.json"), datetime(2030, 1, 1, tzinfo=UTC), stats)
    assert stats["entries"] >= 1 and stats["newest"] is not None


def test_save_feed_health_keeps_history():
    s = store()
    s.save_feed_health("rss", "2026-12-10T00:00:00Z", [
        {"feed": "a", "category": "news", "entries": 5, "newest_at": "2026-12-09T00:00:00Z", "new": 2,
         "stale_days": 3}])
    # 304 next run: entries/newest kept, last_new_at kept, last_count reset
    s.save_feed_health("rss", "2026-12-10T02:00:00Z", [
        {"feed": "a", "category": "news", "entries": None, "newest_at": None, "new": 0, "stale_days": 3}])
    row = s.execute("SELECT * FROM feed_health")[0]
    assert row["checked_at"] == "2026-12-10T02:00:00Z"
    assert (row["entries"], row["newest_at"]) == (5, "2026-12-09T00:00:00Z")
    assert (row["last_new_at"], row["last_count"]) == ("2026-12-10T00:00:00Z", 0)
    # a full response with 0 entries overwrites newest_at (feed emptied)
    s.save_feed_health("rss", "2026-12-10T04:00:00Z", [
        {"feed": "a", "category": "news", "entries": 0, "newest_at": None, "new": 0, "stale_days": 3,
         "error": None}])
    row = s.execute("SELECT * FROM feed_health")[0]
    assert (row["entries"], row["newest_at"]) == (0, None)


def test_pipeline_writes_feed_health(client, tmp_path):
    s = store()
    cfg = load_config()
    cfg["feeds"] = [{"name": "test", "url": "https://news.example.com/feed"}]
    cfg["settings"]["cache_dir"] = str(tmp_path)
    run(s, cfg, client=client)
    rows = {(r["source"], r["feed"]): r for r in s.execute("SELECT * FROM feed_health")}
    assert rows[("rss", "test")]["entries"] == 2
    assert ("jobs", "remoteok") in rows


# --- story clustering -------------------------------------------------------------------------------------
from datetime import timedelta  # noqa: E402

from reconfeed import cluster  # noqa: E402
from reconfeed.models import Item  # noqa: E402

T = datetime(2026, 12, 18, tzinfo=UTC)
STORIES = [
    ("bc1", "bleepingcomputer", "news", 0, "Fortinet warns of new FortiOS zero-day exploited in attacks"),
    ("thn1", "thehackernews", "news", 3, "Fortinet Confirms Active Exploitation of Critical FortiOS Zero-Day"),
    ("sw1", "securityweek", "news", 5, "Fortinet Patches FortiOS Zero-Day Exploited in the Wild"),
    ("bc2", "bleepingcomputer", "news", 1, "Microsoft December 2026 Patch Tuesday fixes 3 zero-days, 57 flaws"),
    ("thn2", "thehackernews", "news", 2, "Microsoft Patches 57 Flaws Including 3 Zero-Days in December Update"),
    ("sw2", "securityweek", "news", 4, "Microsoft Patches Exchange Server Vulnerability Exploited by Chinese Hackers"),
    ("krebs", "krebsonsecurity", "news", 10, "Ransomware Gang Claims Breach of Major US Hospital Chain"),
    ("c1", "cnbcindonesia-market", "biz", 0, "IHSG Ditutup Melemah 1,2%, Asing Lepas Saham Bank Jumbo"),
    ("k1", "katadata", "biz", 2, "IHSG Melemah 1,2% di Akhir Perdagangan, Investor Asing Jual Saham Bank"),
    ("d3", "detikfinance", "biz", 8, "Harga Emas Antam Hari Ini Naik Rp 5.000"),
    ("bc9", "bleepingcomputer", "news", 1, "Fortinet FortiOS zero-day exploited, patch now"),
]


def _docs():
    return [cluster.Doc(i, s, c, T + timedelta(hours=h), cluster.tokens(t)) for i, s, c, h, t in STORIES]


def test_tokens_stem_and_drop_stopwords():
    assert cluster.tokens("Fortinet Confirms Exploitation of CVE-2026-1234 in the wild") == {
        "forti", "confi", "explo", "cve-2026-1234", "wild"}
    assert "yang" not in cluster.tokens("Saham yang naik hari ini")


def test_assign_groups_the_same_story_across_outlets_only():
    docs = _docs()
    links = cluster.assign(docs, docs)
    groups: dict[str, set[str]] = {}
    for item, cid in links.items():
        groups.setdefault(cid, set()).add(item)
    # first write-up is the cluster id; bc9 (a BleepingComputer follow-up) joins via the other outlets
    assert groups["bc1"] == {"bc1", "thn1", "sw1", "bc9"}
    assert groups["bc2"] == {"bc2", "thn2"}  # Patch Tuesday roundup; the Exchange story stays apart
    assert groups["c1"] == {"c1", "k1"}
    assert "sw2" not in links and "krebs" not in links and "d3" not in links
    # but one outlet on its own never forms a cluster (follow-ups are not a second source)
    same = [d for d in _docs() if d.id in ("bc1", "bc9")]
    assert cluster.assign(same, same) == {}


def test_assign_respects_time_gap():
    a = cluster.Doc("a", "x", "news", T, cluster.tokens("Ivanti EPMM zero-day chain exploited"))
    b = cluster.Doc("b", "y", "news", T + timedelta(days=5), cluster.tokens("Ivanti EPMM zero-day chain exploited"))
    assert cluster.assign([b], [a, b]) == {}


def test_cluster_items_persists_and_is_incremental():
    s = store()
    items = [Item(id=f"news:{i}", category=c, source=src, title=t, url=f"https://x/{i}",
                  published_at=(T + timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ"))
             for i, src, c, h, t in STORIES]
    s.upsert(items[:2])
    assert cluster.cluster_items(s, items[:2], T + timedelta(hours=6)) == 2
    s.upsert(items)
    cluster.cluster_items(s, items, T + timedelta(hours=12))
    rows = dict((r["item_id"], r["cluster_id"]) for r in s.execute("SELECT * FROM item_cluster"))
    assert rows["news:sw1"] == rows["news:thn1"] == rows["news:bc9"] == "news:bc1"
    # deleting the lead item frees its members (FK cascade) instead of hiding them forever
    s.execute("DELETE FROM items WHERE id = 'news:bc1'")
    assert not s.execute("SELECT * FROM item_cluster WHERE cluster_id = 'news:bc1'")


def test_himalayas_keeps_security_titles_and_links_back(load_json):
    stats: dict = {}
    items = jobs.parse_himalayas(load_json("himalayas.json"), datetime(2026, 1, 1, tzinfo=UTC), stats)
    assert [i.title for i in items] == ["Infrastructure Security Engineer — lemon.io",
                                        "Director of Security Engineering — Abnormal Security"]
    assert stats["entries"] == 2  # the designer listing is not counted
    first = items[0]
    assert first.id.startswith("job:himalayas:lemon-io:") and first.url.startswith("https://himalayas.app/")
    assert first.extra["via"] == "Himalayas" and first.published_at
    assert "Worldwide" not in first.extra["location"]


def test_remoteok_reads_the_plain_feed(client):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url)
        return httpx.Response(200, json=[{"legal": "x"}])

    ctx = Context(client=PoliteClient(min_interval=0, transport=httpx.MockTransport(handler)), since=NOW, now=NOW,
                  config={"jobs": {"remotive": {"enabled": False}, "hn": {"enabled": False},
                                   "himalayas": {"enabled": False}}})
    jobs.fetch(ctx)
    assert [str(u) for u in seen] == ["https://remoteok.com/api"]
