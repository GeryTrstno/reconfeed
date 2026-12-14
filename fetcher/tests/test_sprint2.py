import json

import httpx

from reconfeed import watch
from reconfeed.http import PoliteClient
from reconfeed.models import Item
from reconfeed.sources import epss
from reconfeed.store import SQLiteStore


def store_with(items, terms):
    s = SQLiteStore(":memory:")
    s.init_schema()
    s.seed_watchlist([{"term": t, "weight": w} for t, w in terms])
    s.upsert(items)
    return s


def hits(store, item_id):
    return json.loads(store.execute("SELECT watch_hits FROM v_items WHERE id = ?", [item_id])[0]["watch_hits"])


def test_whole_word_matching():
    rx = watch.pattern("Go")
    assert rx.search("Go 1.24 fixes a crypto bug")
    assert not rx.search("Google patches Chrome")
    assert watch.pattern("FortiOS").search("fortios 7.4.2 SSL-VPN")
    assert not watch.pattern("Laravel").search("laravelish")
    assert watch.pattern("C++").search("a bug in C++ code")


def test_rebuild_and_incremental_index():
    a = Item(id="news:a", category="news", source="x", title="Google patches Chrome zero-day")
    b = Item(id="news:b", category="news", source="x", title="Go toolchain RCE", tags=["supply-chain"])
    s = store_with([a, b], [("Go", 30), ("Chrome", 20)])
    assert watch.rebuild_if_changed(s) is True
    assert hits(s, "news:a") == ["Chrome"] and hits(s, "news:b") == ["Go"]
    assert watch.rebuild_if_changed(s) is False  # same watchlist: nothing to do

    c = Item(id="news:c", category="news", source="x", title="Chrome 140 released")
    s.upsert([c])
    watch.index_items(s, [c])
    assert hits(s, "news:c") == ["Chrome"]
    row = s.execute("SELECT priority, is_watched FROM v_items WHERE id = 'news:c'")[0]
    assert row["is_watched"] == 1 and row["priority"] == 5 + 20

    # A new term changes the signature and triggers a full rebuild; deleting a term cascades.
    s.seed_watchlist([{"term": "zero-day", "weight": 10}])
    assert watch.rebuild_if_changed(s) is True
    assert sorted(hits(s, "news:a")) == ["Chrome", "zero-day"]
    s.execute("DELETE FROM watchlist WHERE term = 'Chrome'")
    assert hits(s, "news:a") == ["zero-day"]


def test_pruned_items_leave_no_matches():
    old = Item(id="news:old", category="news", source="x", title="Chrome", fetched_at="2020-01-01T00:00:00Z")
    s = store_with([old], [("Chrome", 20)])
    watch.rebuild_if_changed(s)
    s.prune()
    assert s.execute("SELECT count(*) n FROM item_watch")[0]["n"] == 0


def test_epss_refresh_writes_only_changes():
    items = [
        Item(id="cve:CVE-2026-0001", category="cve", source="nvd", title="a", epss=0.10),
        Item(id="cve:CVE-2026-0002", category="cve", source="nvd", title="b", epss=0.50),
        Item(id="cve:CVE-2026-0003", category="cve", source="nvd", title="c"),
    ]
    s = store_with(items, [])
    new = {"CVE-2026-0001": "0.42", "CVE-2026-0002": "0.501", "CVE-2026-0003": "0.07"}

    def handler(request):
        ids = request.url.params["cve"].split(",")
        return httpx.Response(200, json={"data": [{"cve": c, "epss": new[c]} for c in ids]})

    client = PoliteClient(min_interval=0, transport=httpx.MockTransport(handler))
    assert epss.refresh_stored(s, client) == 2  # 0002 moved by < 0.005
    got = {r["id"]: r["epss"] for r in s.execute("SELECT id, epss FROM items")}
    assert got == {"cve:CVE-2026-0001": 0.42, "cve:CVE-2026-0002": 0.50, "cve:CVE-2026-0003": 0.07}

