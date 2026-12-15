from datetime import UTC, datetime
from pathlib import Path

import httpx

from reconfeed.http import PoliteClient
from reconfeed.models import Item, canonical_url, clean_text, safe_url
from reconfeed.sources import Context, ctftime, exploitdb, ghsa, kev, nvd, rss

NOW = datetime(2026, 12, 11, 6, 0, tzinfo=UTC)
SINCE = datetime(2026, 12, 9, tzinfo=UTC)


def ctx(client, **config):
    return Context(client=client, since=SINCE, now=NOW, config=config)


def test_nvd_parses_and_skips_rejected(client):
    items = nvd.fetch(ctx(client))
    assert [i.id for i in items] == ["cve:CVE-2026-1111"]
    it = items[0]
    assert it.cvss == 9.8 and it.severity == "critical" and it.in_kev
    assert "fortios" in it.extra["products"] and it.extra["cwes"] == ["CWE-122"]
    assert it.published_at == "2026-12-10T10:15:00Z"


def test_kev_only_recent(client):
    items = kev.fetch(ctx(client))
    assert [i.id for i in items] == ["cve:CVE-2026-1111"]
    assert "ransomware" in items[0].tags and items[0].in_kev


def test_ghsa_cve_and_non_cve(client):
    items = {i.id: i for i in ghsa.fetch(ctx(client))}
    assert items["cve:CVE-2026-3333"].cvss == 8.1
    assert "composer" in items["cve:CVE-2026-3333"].tags
    assert items["ghsa:GHSA-dddd-eeee-ffff"].cvss == 5.3


def test_exploitdb_index(client, tmp_path):
    cves, recent = exploitdb.load(ctx(client, cache_dir=str(tmp_path)))
    assert {"CVE-2026-1111", "CVE-2016-0001"} <= cves
    assert [i.id for i in recent] == ["edb:52001"] and recent[0].has_exploit


def test_rss_filters_old_and_cleans(client):
    c = ctx(client, feeds=[{"name": "test", "url": "https://news.example.com/feed", "lang": "en"}])
    items = rss.fetch(c)
    assert len(items) == 1
    assert items[0].summary == "Google patched an Android zero-day."
    assert c.state["test"]["etag"] == '"v1"'


def test_ctftime(client):
    [ev] = ctftime.fetch(ctx(client))
    assert ev.id == "ctf:3001" and ev.extra["duration_h"] == 48 and "jeopardy" in ev.tags


def test_helpers():
    assert canonical_url("HTTPS://News.Example.com/a/?utm_source=x&id=1#top") == "https://news.example.com/a?id=1"
    assert clean_text("<p>a   b</p>") == "a b"
    assert clean_text("word " * 200, 20).endswith("…")


def test_nvd_skips_old_reanalysed_cves(client):
    from datetime import timedelta
    late = Context(client=client, since=SINCE, now=NOW + timedelta(days=60), config={"nvd_max_age_days": 30})
    # CVE-2026-1111 is in KEV, so it is kept even though it is now "old"
    assert [i.id for i in nvd.fetch(late)] == ["cve:CVE-2026-1111"]


def test_safe_url_blocks_dangerous_schemes():
    assert safe_url("https://example.com/x") == "https://example.com/x"
    assert safe_url("http://example.com") == "http://example.com"
    assert safe_url("javascript:alert(1)") is None
    assert safe_url("JavaScript:alert(1)") is None
    assert safe_url("  data:text/html;base64,AAAA  ") is None
    assert safe_url("") is None
    assert safe_url(None) is None


def test_item_sanitises_url_on_construction():
    # A malicious feed link must never reach the stored row / rendered href.
    assert Item(id="news:1", category="news", source="x", title="t", url="javascript:alert(1)").url is None
    assert Item(id="news:2", category="news", source="x", title="t", url="https://ok/").url == "https://ok/"


def _flaky_client(fail):
    feed_xml = (Path(__file__).parent / "fixtures" / "feed.xml").read_bytes()

    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if fail["mode"] == "timeout":
            raise httpx.ConnectTimeout("_ssl.c:994: The handshake operation timed out", request=request)
        if fail["mode"] == "403":
            return httpx.Response(403)
        return httpx.Response(200, content=feed_xml)

    return PoliteClient(min_interval=0, retries=0, transport=httpx.MockTransport(handler))


def test_rss_transient_errors_reported_only_after_grace():
    fail = {"mode": "timeout"}
    feeds = [{"name": "flaky", "url": "https://flaky.example.com/rss"}]
    state: dict = {}
    with _flaky_client(fail) as c:
        def run():
            rss.fetch(Context(client=c, since=SINCE, now=NOW, config={"feeds": feeds}, state=state))
            return state.pop("_errors")

        assert run() == [] and run() == []          # runs 1-2: silent, but remembered
        assert state["flaky"]["fails"] == 2 and "timed out" in state["flaky"]["error"]
        assert len(run()) == 1                      # run 3: reported
        fail["mode"] = "ok"
        assert run() == [] and state["flaky"]["fails"] == 0 and state["flaky"]["error"] is None
        fail["mode"] = "timeout"
        assert run() == []                          # counter restarted after the success
        fail["mode"] = "403"
        assert len(run()) == 1                      # HTTP errors are never "transient"


def test_clean_text_decodes_html_entities():
    # HN "Who is hiring" comments arrive HTML-escaped; they must be stored as plain text.
    text = clean_text("offensive security &#x2F; red team <p>We&#x27;re R&amp;D")
    assert text == "offensive security / red team We're R&D"
    assert clean_text("&lt;script&gt; in a title") == "<script> in a title"


def test_hn_job_title_entities_decoded():
    from reconfeed.sources import jobs

    hit = {"parent_id": 1, "objectID": "9", "created_at": "2026-12-10T00:00:00Z",
           "comment_text": "Turquoise | Senior Application Security Engineer &amp; Designer | Remote"
                           "<p>We&#x27;re hiring"}
    [item] = jobs.parse_hn("1", [hit], SINCE)
    assert item.title == "Senior Application Security Engineer & Designer | Remote — Turquoise"
    assert "We're hiring" in item.summary
