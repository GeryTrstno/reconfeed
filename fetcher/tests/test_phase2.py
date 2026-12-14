"""Phase 2 sources: bug bounty programs, security jobs and business RSS. Network is mocked with fixtures."""
import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from reconfeed.http import PoliteClient
from reconfeed.sources import Context, bounty, jobs, rss
from reconfeed.store import SQLiteStore
from reconfeed.tagging import Tagger

FIX = Path(__file__).parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()

NOW = datetime(2026, 12, 14, 6, 0, tzinfo=UTC)
SINCE = datetime(2026, 12, 12, tzinfo=UTC)
PLATFORMS = ["hackerone", "bugcrowd", "intigriti", "yeswehack"]


def bounty_data() -> dict[str, list]:
    return {p: json.loads(fixture_bytes(f"bounty_{p}.json")) for p in PLATFORMS}


def bounty_client(data: dict[str, list], fail: set[str] = frozenset()) -> PoliteClient:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "raw.githubusercontent.com"
        platform = req.url.path.rsplit("/", 1)[-1].removesuffix("_data.json")
        if platform in fail:
            return httpx.Response(404)
        return httpx.Response(200, json=data[platform])
    return PoliteClient(min_interval=0, retries=0, transport=httpx.MockTransport(handler))


def run_bounty(data, state, tmp_path, fail=frozenset()):
    ctx = Context(client=bounty_client(data, fail), since=SINCE, now=NOW, config={"cache_dir": str(tmp_path)},
                  state=state)
    return bounty.fetch(ctx), ctx.state


# --- bug bounty -----------------------------------------------------------------------------------

def test_bounty_normalises_every_platform():
    data = bounty_data()
    progs = {p.pid: p for plat in PLATFORMS for p in bounty.normalise(plat, data[plat])}
    assert "hackerone:verisk_vdp" in progs and not progs["hackerone:verisk_vdp"].bounty
    cd = progs["bugcrowd:CCData-mbb-og"]
    assert cd.max_bounty == 7500 and cd.bounty and "web" in cd.asset_tags
    assert progs["intigriti:onepassword-1passwordbugbountyprogram"].max_bounty == 30000
    ywh = progs["yeswehack:outscale"]
    assert ywh.currency == "EUR" and ywh.url == "https://yeswehack.com/programs/outscale"


def test_bounty_first_run_is_a_silent_baseline(tmp_path):
    items, state = run_bounty(bounty_data(), {}, tmp_path)
    assert items == []
    assert len(state["scopes"]) == 6
    assert (tmp_path / "bounty-scopes.json.gz").exists()


def test_bounty_reports_new_programs_and_scope_changes(tmp_path):
    data = bounty_data()
    _, state = run_bounty(data, {}, tmp_path)

    data2 = copy.deepcopy(data)
    # new program on YesWeHack
    newp = copy.deepcopy(data2["yeswehack"][0])
    newp.update(id="acme", name="ACME Corp", max_bounty=10000)
    data2["yeswehack"].append(newp)
    # HackerOne program adds one target and drops another
    h1 = data2["hackerone"][1]
    dropped = h1["targets"]["in_scope"].pop()["asset_identifier"]
    h1["targets"]["in_scope"].append({**h1["targets"]["in_scope"][0], "asset_identifier": "api.gcash.example",
                                      "asset_type": "URL"})
    # instruction-only edits are not a scope change
    data2["bugcrowd"][0]["targets"]["in_scope"][0]["name"] = "renamed"

    items, state2 = run_bounty(data2, state, tmp_path)
    by_kind = {it.extra["kind"]: it for it in items}
    assert set(by_kind) == {"new", "scope"} and len(items) == 2

    new = by_kind["new"]
    assert new.id == "bounty:yeswehack:acme" and new.category == "bounty"
    assert new.title == "ACME Corp" and "new-program" in new.tags and "bug-bounty" in new.tags
    assert "€10,000" in new.summary

    sc = by_kind["scope"]
    assert sc.id.startswith("bounty:hackerone:gcash_vdp:")
    assert sc.extra["added"] == ["api.gcash.example"] and sc.extra["removed"] == [dropped]
    assert sc.title.endswith("scope +1 / −1") and "vdp" in sc.tags and "scope-added" in sc.tags

    # same data again: nothing new
    items3, _ = run_bounty(data2, state2, tmp_path)
    assert items3 == []


def test_bounty_scope_change_without_cached_snapshot(tmp_path):
    data = bounty_data()
    _, state = run_bounty(data, {}, tmp_path)
    (tmp_path / "bounty-scopes.json.gz").unlink()  # Actions cache evicted
    data["intigriti"][0]["targets"]["in_scope"].append({"type": "url", "endpoint": "new.1password.com"})
    items, _ = run_bounty(data, state, tmp_path)
    [it] = items
    assert it.title.endswith("scope berubah") and it.extra["added"] == []


def test_bounty_platform_outage_keeps_its_baseline(tmp_path):
    data = bounty_data()
    _, state = run_bounty(data, {}, tmp_path)
    items, state2 = run_bounty(data, state, tmp_path, fail={"hackerone"})
    assert items == [] and state2["_errors"]
    h1 = lambda st: {k for k in st["scopes"] if k.startswith("hackerone:")}  # noqa: E731
    assert h1(state2) == h1(state)
    # when it comes back unchanged, it must not be reported as all-new programs
    items, _ = run_bounty(data, state2, tmp_path)
    assert items == []


def test_bounty_newly_enabled_platform_is_its_own_baseline(tmp_path):
    data = bounty_data()
    state = {}
    ctx = Context(client=bounty_client(data), since=SINCE, now=NOW,
                  config={"cache_dir": str(tmp_path), "bounty_platforms": ["hackerone"]}, state=state)
    bounty.fetch(ctx)
    items, _ = run_bounty(data, ctx.state, tmp_path)
    assert items == []


# --- jobs -----------------------------------------------------------------------------------------

def jobs_client():
    def handler(req: httpx.Request) -> httpx.Response:
        host = req.url.host
        if host == "remoteok.com":
            return httpx.Response(200, content=fixture_bytes("remoteok.json"))
        if host == "remotive.com":
            return httpx.Response(200, content=fixture_bytes("remotive.json"))
        if host == "hn.algolia.com":
            name = "hn_stories.json" if "author_whoishiring" in req.url.params["tags"] else "hn_comments.json"
            return httpx.Response(200, content=fixture_bytes(name))
        raise AssertionError(host)
    return PoliteClient(min_interval=0, retries=0, transport=httpx.MockTransport(handler))


def test_jobs_keep_only_security_roles():
    ctx = Context(client=jobs_client(), since=SINCE, now=NOW, config={}, state={})
    items = {it.id: it for it in jobs.fetch(ctx)}
    assert set(items) == {"job:remoteok:1100001", "job:remotive:2000001", "job:hn-hiring:46100010"}

    ro = items["job:remoteok:1100001"]
    assert ro.category == "job" and ro.title == "Senior Penetration Tester — Acme Sec"
    assert "pentest" in ro.tags and "remote" in ro.tags
    assert ro.summary.startswith("Acme Sec · Worldwide · $90,000–$130,000.")
    assert ro.url.startswith("https://remoteOK.com/remote-jobs/")

    rv = items["job:remotive:2000001"]
    assert "devsecops" in rv.tags and rv.extra["salary"] == "$100k - $140k" and rv.extra["via"] == "Remotive"

    hn = items["job:hn-hiring:46100010"]
    assert hn.title == "Application Security Engineer | REMOTE (EU) — Example Corp"
    assert "appsec" in hn.tags and hn.url == "https://news.ycombinator.com/item?id=46100010"
    assert hn.summary == "Example Corp. We need someone to run our AppSec program and bug bounty triage."


def test_jobs_throttle_per_api():
    ctx = Context(client=jobs_client(), since=SINCE, now=NOW, config={}, state={})
    jobs.fetch(ctx)
    again = Context(client=jobs_client(), since=SINCE, now=NOW, config={}, state=ctx.state)
    assert jobs.fetch(again) == []  # every API was hit moments ago


@pytest.mark.parametrize("title, expected", [
    ("Offensive Security Engineer", {"red-team"}),
    ("SOC Analyst L2", {"soc"}),
    ("Senior Frontend Developer", set()),
])
def test_role_tags(title, expected):
    assert set(jobs.role_tags(title)) == expected
    assert jobs.is_security(title) == bool(expected)


# --- business RSS + storage -----------------------------------------------------------------------

def test_biz_feed_category_and_tags():
    feed = {"name": "cnbcindonesia-market", "category": "biz", "lang": "id", "tags": ["indonesia", "market"]}
    items = rss.parse_feed(fixture_bytes("biz_feed.xml"), feed)
    tagger = Tagger.from_file()
    for it in items:
        tagger.apply(it)
    assert [it.category for it in items] == ["biz", "biz"]
    assert "saham" in items[0].tags and "funding" in items[1].tags
    assert items[0].lang == "id"


def test_phase2_items_store_and_prune(tmp_path):
    store = SQLiteStore(tmp_path / "t.db")
    store.init_schema()
    data = bounty_data()
    _, state = run_bounty(data, {}, tmp_path)
    data["yeswehack"].append({**data["yeswehack"][0], "id": "acme", "name": "ACME"})
    b_items, _ = run_bounty(data, state, tmp_path)
    j_items = jobs.fetch(Context(client=jobs_client(), since=SINCE, now=NOW, config={}, state={}))
    store.upsert(b_items + j_items)
    rows = store.execute("SELECT category, count(*) AS n FROM items GROUP BY category ORDER BY category")
    assert {r["category"]: r["n"] for r in rows} == {"bounty": 1, "job": 3}
    store.execute("UPDATE items SET fetched_at = '2020-01-01T00:00:00Z'")
    store.prune()
    assert store.execute("SELECT count(*) AS n FROM items")[0]["n"] == 0
