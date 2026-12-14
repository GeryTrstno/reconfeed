import json
from datetime import UTC, datetime

from reconfeed.cli import load_config, run
from reconfeed.store import SQLiteStore


def make_store():
    s = SQLiteStore(":memory:")
    s.init_schema()
    s.seed_watchlist([{"term": "Fortinet", "weight": 40}, {"term": "Laravel", "weight": 30}])
    return s


def config(cache_dir):
    cfg = load_config()
    cfg["feeds"] = [{"name": "test", "url": "https://news.example.com/feed"}]
    cfg["settings"]["cache_dir"] = str(cache_dir)
    # First-run look-back must reach the fixture article (10 Dec 2026) whatever today's date is,
    # but not the 2024 one that the test expects to be filtered out.
    cfg["settings"]["initial_days"] = (datetime.now(UTC) - datetime(2026, 12, 9, tzinfo=UTC)).days + 1
    return cfg


def test_full_run_merges_and_prioritises(client, tmp_path):
    store = make_store()
    report = run(store, config(tmp_path), client=client)
    assert not any(v.startswith("ERROR") for v in report.values()), report

    row = store.execute("SELECT * FROM v_items WHERE id = 'cve:CVE-2026-1111'")[0]
    assert row["cvss"] == 9.8 and row["in_kev"] == 1 and row["has_exploit"] == 1
    assert row["epss"] == 0.91 and row["is_critical"] == 1
    assert "Fortinet" in json.loads(row["watch_hits"])
    assert {"kev", "critical", "rce", "ransomware", "metasploit"} <= set(json.loads(row["tags"]))
    assert json.loads(row["extra"])["metasploit"][0]["path"] == "exploit/linux/http/fortios_rce"
    ghsa = store.execute("SELECT tags, extra FROM items WHERE id = 'cve:CVE-2026-3333'")[0]
    assert "nuclei-template" in json.loads(ghsa["tags"])
    # GHSA has the nicest title, KEV beats NVD
    assert row["source"] == "cisa-kev"

    top = store.execute("SELECT id FROM v_items ORDER BY priority DESC LIMIT 1")[0]
    assert top["id"] == "cve:CVE-2026-1111"
    assert store.execute("SELECT count(*) n FROM items WHERE category='event'")[0]["n"] == 1
    hits = store.execute("SELECT i.id FROM items_fts f JOIN items i ON i.rowid=f.rowid WHERE items_fts MATCH 'android'")
    assert hits
    # phase 2 sources run in the same pipeline (bounty's first run is a silent baseline)
    assert store.get_state("bounty")["last_status"] == "ok"
    assert store.get_state("jobs")["last_status"] == "ok"
    assert store.execute("SELECT count(*) n FROM items WHERE id = 'job:remoteok:1100001'")[0]["n"] == 1


def test_rerun_is_idempotent_and_keeps_state(client, tmp_path):
    store = make_store()
    run(store, config(tmp_path), client=client)
    n1 = store.execute("SELECT count(*) n FROM items")[0]["n"]
    store.execute("INSERT INTO item_state (item_id, read_at) VALUES ('cve:CVE-2026-1111', '2026-12-11T00:00:00Z')")
    run(store, config(tmp_path), client=client)
    assert store.execute("SELECT count(*) n FROM items")[0]["n"] == n1
    assert store.execute("SELECT read_at FROM v_items WHERE id='cve:CVE-2026-1111'")[0]["read_at"]
    st = store.get_state("nvd")
    assert st["last_status"] == "ok" and st["last_success"]
