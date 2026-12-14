import json
from datetime import UTC, datetime
from pathlib import Path

from reconfeed.models import Item
from reconfeed.sources import Context, rss, signals
from reconfeed.store import SQLiteStore

NOW = datetime(2026, 12, 11, 6, 0, tzinfo=UTC)
SINCE = datetime(2026, 12, 9, tzinfo=UTC)
FIX = Path(__file__).parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


def ctx(client, **config):
    return Context(client=client, since=SINCE, now=NOW, config=config)


def test_metasploit_and_nuclei_indexes():
    msf = signals.parse_metasploit(fixture_bytes("msf_modules.json").decode())
    assert set(msf) == {"CVE-2026-1111", "CVE-2016-0001"}  # post modules ignored, ids upper-cased
    assert msf["CVE-2026-1111"][0]["path"] == "exploit/linux/http/fortios_rce"
    nuclei = signals.parse_nuclei(fixture_bytes("nuclei_cves.json").decode())
    assert nuclei == {"CVE-2026-3333": "http/cves/2026/CVE-2026-3333.yaml",
                      "CVE-2016-0001": "http/cves/2016/CVE-2016-0001.yaml"}


def test_signals_apply_and_only_new_ones_are_flagged(client, tmp_path):
    first = signals.load(ctx(client, cache_dir=str(tmp_path)))
    assert first.new_metasploit == {"CVE-2026-1111", "CVE-2016-0001"}
    it = Item(id="cve:CVE-2026-1111", category="cve", source="nvd", title="x")
    first.apply(it)
    assert it.has_exploit and {"metasploit", "exploit-available"} <= set(it.tags)
    assert it.extra["metasploit"][0]["name"] == "FortiOS SSL VPN RCE"
    news = Item(id="news:1", category="news", source="x", title="CVE-2026-1111 mentioned")
    first.apply(news)
    assert not news.has_exploit
    # Second run with the same indexes: nothing new to flag.
    assert first.new_metasploit_exploits == {"CVE-2026-1111"}  # CVE-2016-0001 only has an auxiliary module
    old = Item(id="cve:CVE-2016-0001", category="cve", source="nvd", title="y")
    first.apply(old)
    assert "metasploit" in old.tags and not old.has_exploit
    second = signals.load(ctx(client, cache_dir=str(tmp_path)))
    assert second.new_metasploit == set() and second.new_nuclei == set()


def test_flag_signal_updates_existing_rows():
    store = SQLiteStore(":memory:")
    store.init_schema()
    store.upsert([Item(id="cve:CVE-2016-0001", category="cve", source="nvd", title="old", tags=["rce"])])
    store.flag_signal({"CVE-2016-0001", "CVE-2099-0001"}, "metasploit", exploit=True)
    store.flag_signal({"CVE-2016-0001"}, "nuclei-template")
    row = store.execute("SELECT tags, has_exploit FROM items WHERE id = 'cve:CVE-2016-0001'")[0]
    assert set(json.loads(row["tags"])) == {"rce", "metasploit", "nuclei-template"} and row["has_exploit"] == 1


def test_psirt_feed_extracts_cvss_and_cves():
    feed = {"name": "fortinet-psirt", "category": "cve", "psirt": True, "title_prefix": "Fortinet", "tags": ["psirt"]}
    items = rss.parse_feed(fixture_bytes("psirt.xml"), feed)
    top, low = items
    assert top.title == "Fortinet: Path confusion vulnerability in GUI"
    assert top.cvss == 9.8 and top.severity == "critical" and top.category == "cve"
    assert top.extra["cves"] == ["CVE-2026-1111", "CVE-2026-2222"]
    assert low.cvss is None and "cves" not in low.extra
    # Plain news feeds are not parsed for scores.
    plain = rss.parse_feed(fixture_bytes("psirt.xml"), {"name": "n"})
    assert plain[0].cvss is None
