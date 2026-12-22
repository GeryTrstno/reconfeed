"""Phase 4: escalations, SSVC and affected versions, the exploit knowledge base, program catalogue, trends."""
import gzip
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from reconfeed import affected, cli, demo, kb, trends
from reconfeed.http import PoliteClient
from reconfeed.models import Item, iso, utcnow
from reconfeed.sources import Context, bounty, epss, exploitdb, ghsa, kev, nvd, signals
from reconfeed.store import SQLiteStore

FIX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 11, 6, 0, tzinfo=UTC)


def new_store():
    s = SQLiteStore(":memory:")
    s.init_schema()
    return s


def changes(store, work):
    before = store.conn.total_changes
    work()
    return store.conn.total_changes - before


# --- Affected versions -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("vendor", "product", "expected"), [
    ("Apache Software Foundation", "Apache HTTP Server", ("apache", "http server")),
    ("n/a", "Apache Tomcat", ("apache", "tomcat")),
    ("MongoDB, Inc.", "MongoDB Server", ("mongodb", "mongodb")),
    ("LangChain", "langchain-mongodb", ("langchain", "langchain mongodb")),        # not MongoDB
    ("Spring", "Spring Framework", ("vmware", "spring framework")),
    ("Microsoft", "Windows 10 Version 1809 for x64-based Systems", ("microsoft", "windows 10 1809")),
    ("Microsoft", "Windows Server 2022, 23H2 Edition (Server Core installation)",
     ("microsoft", "windows server 2022 23h2")),
    ("Microsoft", "Microsoft Exchange Server 2019 Cumulative Update 14", ("microsoft", "exchange server")),
    ("Red Hat", "Red Hat Enterprise Linux 9.6 Extended Update Support", ("redhat", "enterprise linux")),
    ("Cisco", "Cisco IOS XE Software", ("cisco", "ios xe")),
    ("Cisco", "Cisco Adaptive Security Appliance (ASA) Software", ("cisco", "adaptive security appliance software")),
    ("Palo Alto Networks", "PAN-OS", ("paloaltonetworks", "pan os")),
    ("Symfony", "symfony/symfony", ("symfony", "symfony")),
    ("Linux", "Linux", ("linux", "linux kernel")),
    ("n/a", "n/a", ("", "")),
])
def test_cna_names_become_cpe_names(vendor, product, expected):
    assert affected.product_key(vendor, product) == expected


@pytest.mark.parametrize(("text", "expected"), [
    ("< 1.2.3", "<1.2.3"), (">= 12.0.0, < 12.1.1", ">=12.0.0,<12.1.1"), ("7.0.0 through 7.0.5", ">=7.0.0,<=7.0.5"),
    ("before 2.4", "<2.4"), ("2.1 and earlier", "<=2.1"), ("v3.0 or later", ">=3.0"), ("8.2p1", "=8.2p1"),
    ("all versions", "*"), ("n/a", None), ("Apache HTTP Server 2.4 2.4.49", "~Apache HTTP Server 2.4 2.4.49"),
])
def test_version_text(text, expected):
    assert affected.parse_text(text) == expected


def test_affected_ranges_from_cpe_and_cna():
    [forti, *_] = affected.from_cpe([{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "7.0.0", "versionEndExcluding": "7.0.14"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:7.4.0:beta1:*:*:*:*:*:*"},
        {"vulnerable": False, "criteria": "cpe:2.3:h:fortinet:fortigate:-:*:*:*:*:*:*:*"}]}]}])
    assert forti == {"v": "fortinet", "p": "fortios", "r": [">=7.0.0,<7.0.14", "=7.4.0 beta1"], "fix": ["7.0.14"]}

    # A whole branch without a fix is not "fixed in 7.5".
    [branch] = affected.from_cna([{"affectedData": [{"vendor": "Fortinet", "product": "FortiOS", "versions": [
        {"version": "7.4.0", "lessThanOrEqual": "7.4.*", "status": "affected"},
        {"version": "7.6.0", "status": "unaffected"}]}]}])
    assert branch == {"v": "fortinet", "p": "fortios", "r": [">=7.4.0,<=7.4.*"]}

    # Linux lists what is *not* affected; the gaps in between are.
    [kernel] = affected.from_cna([{"affectedData": [{
        "vendor": "Linux", "product": "Linux", "defaultStatus": "affected", "versions": [
            {"version": "5.10", "status": "affected"},
            {"version": "0", "lessThan": "5.10", "status": "unaffected", "versionType": "semver"},
            {"version": "6.6.50", "lessThanOrEqual": "6.6.*", "status": "unaffected", "versionType": "semver"},
            {"version": "6.7-rc1", "lessThanOrEqual": "*", "status": "unaffected"}]}]}])
    assert kernel["r"] == [">=5.10,<6.6.50"] and kernel["fix"] == ["6.6.50"]

    # Distro packages have their own version numbers: readable, but never compared with a product version.
    [rhel] = affected.from_cna([{"affectedData": [{
        "vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9", "defaultStatus": "affected",
        "packageName": "samba", "versions": [
            {"version": "0:4.24.5-3.el9_9", "lessThan": "*", "versionType": "rpm", "status": "unaffected"}]}]}])
    assert rhel == {"v": "redhat", "p": "enterprise linux", "r": ["~samba < 0:4.24.5-3.el9_9"]}

    not_affected = [{"affectedData": [{"vendor": "x", "product": "y", "defaultStatus": "unaffected", "versions": []}]}]
    assert affected.from_cna(not_affected) == []


def test_products_named_in_the_description_come_first():
    devices = [f"cpe:2.3:o:siemens:device_{i}_firmware:*:*:*:*:*:*:*:*" for i in range(40)]
    criteria = [*devices, "cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*"]
    log4shell = {"descriptions": [{"lang": "en", "value": "Apache Log4j2 2.0 through 2.15.0 JNDI features…"}],
                 "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": c} for c in criteria]}]}]}
    entries = affected.of_nvd(log4shell)
    assert entries[0]["p"] == "log4j" and len(entries) == affected.MAX_PRODUCTS


# --- Sources ------------------------------------------------------------------------------------------------------
def ctx(client, **config):
    return Context(client=client, since=datetime(2026, 12, 9, tzinfo=UTC), now=NOW, config=config)


def test_nvd_item_carries_ssvc_kev_and_versions(client):
    c = ctx(client)
    [it] = nvd.fetch(c)
    assert it.extra["ssvc"] == {"e": "active", "a": "yes", "i": "total", "t": "2026-12-10T15:00:00Z"}
    assert it.extra["kev"]["due_date"] == "2026-12-31"
    assert it.extra["affected"] == [{"v": "fortinet", "p": "fortios", "r": [">=7.4.0,<7.4.9"], "fix": ["7.4.9"]}]
    assert set(c.shared["nvd"]) == {"CVE-2026-1111"}


def test_kev_and_nvd_details_are_combined(client):
    [a], [b] = nvd.fetch(ctx(client)), kev.fetch(ctx(client))
    merged = a.merge(b).extra["kev"]
    assert merged["vendor"] == "Fortinet" and merged["due_date"] == "2026-12-31"


def test_ghsa_ranges(client):
    items = {i.id: i for i in ghsa.fetch(ctx(client))}
    assert items["cve:CVE-2026-3333"].extra["pkg"] == [{
        "v": "composer", "p": "laravel/framework", "eco": "composer", "r": ["<11.44.1", ">=12.0.0,<12.1.1"],
        "fix": ["11.44.1", "12.1.1"]}]


def test_headline_says_what_is_wrong():
    kernel = ("In the Linux kernel, the following vulnerability has been resolved:\n\nnet: fix race in foo()\n\n"
              "Some long explanation. More.")
    assert nvd.headline(kernel) == "Linux kernel: net: fix race in foo()"
    blurb = "LibreNMS is a network monitoring system. In versions before 26.5.0, command injection is possible. More."
    assert nvd.headline(blurb) == "LibreNMS: In versions before 26.5.0, command injection is possible"
    plain = "Heap overflow in FortiOS 7.4.1 allows RCE"
    assert nvd.headline(f"{plain}. Details.") == plain


def test_unset_cvss4_metrics_are_dropped():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/S:X"
    metrics = {"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 9.3, "vectorString": vector}}]}
    assert nvd.best_cvss(metrics)[2] == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def test_metasploit_stability_and_check():
    def module(check, stability):
        return signals.parse_metasploit(json.dumps({"m": {
            "type": "exploit", "name": "A", "fullname": "exploit/a", "rank": 600, "check": check,
            "references": ["CVE-2026-0001"], "notes": {"Stability": stability}}}))["CVE-2026-0001"][0]

    safe, unknown = module(True, ["crash-safe"]), module(True, [])
    crash = module(False, ["crash-safe", "crash-os-down"])
    assert (safe["check"], safe["stability"]) == (True, "safe")
    assert (crash["check"], crash["stability"]) == (False, "crash")
    assert unknown["stability"] is None


def test_exploitdb_by_cve_puts_verified_first():
    text = ("id,description,type,verified,codes\n1,Old,webapps,1,CVE-2020-0001\n2,New,remote,0,CVE-2020-0001;OSVDB-1\n")
    assert [e["id"] for e in exploitdb.by_cve(text)["CVE-2020-0001"]] == [1, 2]


# --- Storing: no-op writes and escalations -----------------------------------------------------------------------
TODAY = utcnow()                                                   # one moment, or a second that passes is a change


def cve(cid="CVE-2026-0001", **over):
    base = dict(id=f"cve:{cid}", category="cve", source="nvd", title=f"{cid}: flaw", summary="nvd text",
                severity="high", cvss=8.1, epss=0.02, tags=["cwe-89"], published_at=iso(TODAY - timedelta(days=20)),
                extra={"cve": cid, "vector": None, "ssvc": {"e": "none", "a": None, "t": iso(TODAY)}})
    return Item(**{**base, **over})


def kinds(store, item="cve:CVE-2026-0001"):
    return {r["kind"] for r in store.execute("SELECT kind FROM item_event WHERE item_id = ?", [item])}


def test_redelivered_items_cost_no_writes():
    store = new_store()
    store.upsert([cve()])
    advisory = cve(source="ghsa", title="CVE-2026-0001: nicer", summary="ghsa text", severity="moderate", cvss=6.5,
                   extra={"ghsa": "GHSA-x"})
    assert changes(store, lambda: store.upsert([cve()])) == 0
    assert changes(store, lambda: store.upsert([cve(updated_at=iso(utcnow()), epss=0.022)])) == 0
    assert changes(store, lambda: store.upsert([advisory])) > 0
    # Both sources again: they must not take turns overwriting each other.
    assert changes(store, lambda: store.upsert([advisory])) == 0
    assert changes(store, lambda: store.upsert([cve()])) == 0
    row = store.execute("SELECT * FROM items")[0]
    assert (row["title"], row["summary"], row["cvss"], row["severity"]) == \
        ("CVE-2026-0001: nicer", "ghsa text", 8.1, "high")
    assert store.execute("SELECT count(*) n FROM items_fts WHERE items_fts MATCH 'nicer'")[0]["n"] == 1
    assert store.execute("SELECT count(*) n FROM items_fts WHERE items_fts MATCH 'flaw'")[0]["n"] == 0


def test_kev_entry_reopens_a_read_cve():
    store = new_store()
    store.upsert([cve()])
    store.execute("INSERT INTO item_state (item_id, read_at, bookmarked_at) VALUES ('cve:CVE-2026-0001', 'x', 'y')")
    listed = cve(in_kev=True, extra={"kev": {"date_added": f"{utcnow():%Y-%m-%d}", "due_date": "2027-01-10"}})
    store.upsert([listed])
    [event] = store.execute("SELECT * FROM item_event")
    assert (event["kind"], event["detail"]) == ("kev", "2027-01-10")
    assert store.execute("SELECT read_at, bookmarked_at FROM item_state")[0] == {"read_at": None, "bookmarked_at": "y"}
    # Read again: the same facts arriving once more change nothing.
    store.execute("UPDATE item_state SET read_at = 'z'")
    store.upsert([listed])
    assert store.execute("SELECT read_at FROM item_state")[0]["read_at"] == "z"
    row = store.execute("SELECT events, is_critical FROM v_items")[0]
    assert json.loads(row["events"])[0]["kind"] == "kev" and row["is_critical"] == 1


def test_every_signal_leaves_one_event():
    store = new_store()
    store.upsert([cve()])
    assert kinds(store) == set()                                   # a new CVE is not an escalation
    store.flag_signal({"CVE-2026-0001"}, "metasploit", exploit=True)
    assert kinds(store) == {"metasploit"}                          # the module says it all, no extra "exploit"
    store.flag_signal({"CVE-2026-0001"}, "nuclei-template")
    store.upsert([cve(extra={"ssvc": {"e": "poc", "t": iso(utcnow())}})])
    store.upsert([cve(epss=0.4)])
    assert kinds(store) == {"metasploit", "nuclei", "poc", "epss"}
    detail = store.execute("SELECT detail FROM item_event WHERE kind = 'epss'")[0]["detail"]
    assert detail == "2.0>40.0"
    store.upsert([cve(extra={"ssvc": {"e": "active", "t": iso(utcnow())}})])
    assert "active" in kinds(store)

    store.upsert([cve("CVE-2026-0002")])
    store.flag_exploits({"CVE-2026-0002"})
    store.flag_exploits({"CVE-2026-0002"})
    assert kinds(store, "cve:CVE-2026-0002") == {"exploit"}


def test_old_ssvc_assessments_are_not_news():
    store = new_store()
    store.upsert([cve(extra={"cve": "CVE-2026-0001"})])            # stored before SSVC was read
    store.upsert([cve(extra={"ssvc": {"e": "active", "t": "2025-02-04T14:41:10Z"}})])
    assert kinds(store) == set()
    assert store.execute("SELECT is_critical FROM v_items")[0]["is_critical"] == 1


def test_late_critical_score_counts_for_the_watchlist_only():
    store = new_store()
    store.upsert([cve(cvss=None, severity=None), cve("CVE-2026-0002", cvss=None, severity=None)])
    store.execute("INSERT INTO watchlist (id, term) VALUES (1, 'flaw')")
    store.execute("INSERT INTO item_watch (item_id, watch_id) VALUES ('cve:CVE-2026-0001', 1)")
    store.upsert([cve(cvss=9.8, severity="critical"), cve("CVE-2026-0002", cvss=9.8, severity="critical")])
    assert kinds(store) == {"critical"} and kinds(store, "cve:CVE-2026-0002") == set()


def test_old_cve_entering_through_kev_gets_an_event():
    store = new_store()
    day = f"{utcnow() - timedelta(days=1):%Y-%m-%d}"
    store.upsert([cve(published_at="2019-05-01T00:00:00Z", in_kev=True, extra={"kev": {"date_added": day}}),
                  cve("CVE-2026-0002", published_at=iso(utcnow()), in_kev=True, extra={"kev": {"date_added": day}}),
                  cve("CVE-2020-0003", published_at="2020-05-01T00:00:00Z", in_kev=True,
                      extra={"kev": {"date_added": "2021-11-03"}})])
    assert kinds(store) == {"kev"}
    assert kinds(store, "cve:CVE-2026-0002") == set() and kinds(store, "cve:CVE-2020-0003") == set()


def test_schema_catches_up_on_recent_kev_entries_once():
    store = new_store()
    day = f"{utcnow() - timedelta(days=5):%Y-%m-%d}"
    store.upsert([cve(in_kev=True, extra={"kev": {"date_added": day, "due_date": "2027-01-01"}})])
    store.execute("DELETE FROM item_event")                        # as if stored before the table existed
    store.init_schema()
    store.init_schema()
    [event] = store.execute("SELECT kind, at, detail FROM item_event")
    assert event == {"kind": "kev", "at": f"{day}T00:00:00Z", "detail": "2027-01-01"}


# --- Knowledge base --------------------------------------------------------------------------------------------------
@pytest.fixture
def sig(load_json):
    text = (FIX / "nuclei_cves.json").read_text()
    return kb.Signals(
        kev={e["cveID"]: e for e in load_json("kev.json")["vulnerabilities"]} | {"CVE-2021-41773": {
            "vulnerabilityName": "Apache HTTP Server Path Traversal", "dateAdded": "2021-11-03",
            "knownRansomwareCampaignUse": "Known"}},
        metasploit=signals.parse_metasploit((FIX / "msf_modules.json").read_text()),
        nuclei=signals.parse_nuclei(text), nuclei_names=signals.nuclei_names(text),
        exploitdb=exploitdb.by_cve((FIX / "exploits.csv").read_text()))


def fill(store, client, sig, tmp_path, state, budget=10**9, records=None, now=NOW, **kw):
    return kb.update(store, client, sig, records or {}, now=now, state=state, cache_dir=tmp_path, budget=budget, **kw)


def test_initial_load_picks_the_right_cves(client, sig, tmp_path):
    store, state = new_store(), {}
    done = fill(store, client, sig, tmp_path, state, epss={"CVE-2021-41773": 0.94})
    # Left out: a local flaw (2024-7778), an unknown product (2024-8888), a rejected id (2024-9999).
    assert {r["cve"] for r in store.execute("SELECT cve FROM kb_cve")} == {
        "CVE-2016-0001", "CVE-2019-0001", "CVE-2021-41773", "CVE-2024-7777", "CVE-2026-3333"}
    assert done["waiting"] == 0 and state["loaded"] == kb.FORMAT
    assert set(state["absent"]) == {"CVE-2026-1111"}               # not in the mirror yet
    row = store.execute("SELECT * FROM kb_cve WHERE cve = 'CVE-2021-41773'")[0]
    assert row["name"] == "Apache HTTP Server Path Traversal" and row["ransomware"] == 1 and row["epss"] == 0.94
    assert row["ssvc"] == "active/yes/total" and row["changed_at"] == "2021-11-03T00:00:00Z"
    assert json.loads(row["products"])[0] == {"v": "apache", "p": "http server", "r": ["=2.4.49"]}
    # The CNA's "Apache HTTP Server" and NVD's http_server are one product.
    assert [r["cve"] for r in store.execute(
        "SELECT cve FROM kb_product WHERE product = 'http server' AND vendor = 'apache' ORDER BY cve")] == \
        ["CVE-2021-41773", "CVE-2024-7777"]
    old = store.execute("SELECT name, msf, nuclei, edb FROM kb_cve WHERE cve = 'CVE-2016-0001'")[0]
    assert old["name"] == "Old" and json.loads(old["edb"]) == [{"id": 40000, "type": "webapps", "ok": 1}]
    # Even a CVE of this month keeps its own date in the initial load, or a stack saved meanwhile would call it new.
    assert store.execute("SELECT changed_at FROM kb_cve WHERE cve = 'CVE-2026-3333'")[0]["changed_at"] == \
        "2026-12-10T00:00:00Z"


def test_only_recent_cves_enter_as_news(sig):
    sig = sig.part("CVE-0000-0000")
    assert kb.became_relevant({"published": "2026-12-10"}, sig, NOW) == iso(NOW)
    assert kb.became_relevant({"published": "2016-05-01"}, sig, NOW) == "2016-05-01T00:00:00Z"
    assert kb.became_relevant({"published": "2016-05-01"}, {**sig, "kev": f"{NOW:%Y-%m-%d}"}, NOW) == iso(NOW)


def test_load_is_spread_over_runs_and_resumes(client, sig, tmp_path):
    store, state = new_store(), {}
    first = fill(store, client, sig, tmp_path, state, budget=6)
    assert first["written"] <= 6 and first["waiting"] > 0 and "loaded" not in state
    # Exploited CVEs go first.
    assert {r["cve"] for r in store.execute("SELECT cve FROM kb_cve")} <= {"CVE-2019-0001", "CVE-2021-41773"}
    for _ in range(5):
        last = fill(store, client, sig, tmp_path, state, budget=6)
    assert last["waiting"] == 0 and last["stored"] == 5 and state["loaded"] == kb.FORMAT
    assert changes(store, lambda: fill(store, client, sig, tmp_path, state)) <= 1     # only the state token


def test_new_signal_and_new_record_update_the_row(client, sig, tmp_path, load_json):
    store, state = new_store(), {}
    fill(store, client, sig, tmp_path, state)
    later = NOW + timedelta(hours=2)
    sig.metasploit["CVE-2024-7777"] = [{"name": "smuggling", "path": "auxiliary/x", "type": "auxiliary", "rank": 300}]
    raw = next(c for c in load_json("nvd_mirror.json") if c["id"] == "CVE-2024-7777")
    raw["configurations"] = [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
         "versionEndExcluding": "2.4.62"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"}]}]}]
    done = fill(store, client, sig, tmp_path, state, records={"CVE-2024-7777": raw}, now=later)
    assert (done["signals"], done["records"], done["new"]) == (1, 1, 0)
    row = store.execute("SELECT * FROM kb_cve WHERE cve = 'CVE-2024-7777'")[0]
    assert row["changed_at"] == iso(later) and json.loads(row["msf"])[0]["path"] == "auxiliary/x"
    assert json.loads(row["products"])[0]["fix"] == ["2.4.62"]
    assert {r["product"] for r in store.execute("SELECT product FROM kb_product WHERE cve = 'CVE-2024-7777'")} == \
        {"http server", "debian linux"}


def record(load_json, cve, **over):
    return {cve: next(c for c in load_json("nvd_mirror.json") if c["id"] == cve) | over}


def test_nvd_changes_wait_while_there_is_no_budget(client, sig, tmp_path, load_json):
    """NVD reports a change once: to the run whose time window it falls in."""
    store, state = new_store(), {}
    fill(store, client, sig, tmp_path, state)
    text = [{"lang": "en", "value": "Request smuggling, now described properly."}]
    changed = record(load_json, "CVE-2024-7777", descriptions=text)
    # New, and only relevant because of the product it is in.
    changed |= {"CVE-2026-4444": {**record(load_json, "CVE-2026-3333")["CVE-2026-3333"], "id": "CVE-2026-4444"}}
    done = fill(store, client, sig, tmp_path, state, records=changed, budget=0)
    assert (done["records"], done["new"], done["waiting"], done["written"]) == (0, 0, 2, 0)
    later = NOW + timedelta(days=1)
    done = fill(store, client, sig, tmp_path, state, now=later)
    assert (done["records"], done["new"], done["waiting"]) == (1, 1, 0)
    rows = {r["cve"]: r for r in store.execute("SELECT cve, title, changed_at FROM kb_cve")}
    assert rows["CVE-2024-7777"]["title"].startswith("Request smuggling, now")
    assert rows["CVE-2026-4444"]["changed_at"] == iso(later)       # news for the saved engagements
    assert changes(store, lambda: fill(store, client, sig, tmp_path, state, now=later)) <= 1


def test_nvd_changes_during_the_load_replace_the_mirrors_copy(client, sig, tmp_path, load_json):
    store, state = new_store(), {}
    fill(store, client, sig, tmp_path, state, budget=6)            # CVE-2024-7777 is not in yet
    text = [{"lang": "en", "value": "Request smuggling, now described properly."}]
    fill(store, client, sig, tmp_path, state, budget=0, records=record(load_json, "CVE-2024-7777", descriptions=text))
    assert fill(store, client, sig, tmp_path, state)["waiting"] == 0 and state["loaded"] == kb.FORMAT
    [row] = store.execute("SELECT title FROM kb_cve WHERE cve = 'CVE-2024-7777'")
    assert row["title"].startswith("Request smuggling, now")


def test_missing_cve_is_looked_up_once(client, sig, tmp_path):
    store, state = new_store(), {}
    fill(store, client, sig, tmp_path, state)
    sig.nuclei |= {"CVE-2024-7778": "http/cves/2024/CVE-2024-7778.yaml", "CVE-2024-6666": "http/cves/2024/x.yaml"}
    done = fill(store, client, sig, tmp_path, state, api_key="k")   # with a key the lookups are not spaced by 6 s
    assert done["new"] == 1 and "CVE-2024-6666" in state["absent"]
    with PoliteClient(min_interval=0, retries=0, transport=httpx.MockTransport(lambda r: pytest.fail(str(r.url)))) as c:
        fill(store, c, sig, tmp_path, state)                       # nothing left to ask


def test_a_failed_source_does_not_erase_signals(client, sig, tmp_path):
    store, state = new_store(), {}
    fill(store, client, sig, tmp_path, state)
    sig.kev = {}
    assert fill(store, client, sig, tmp_path, state)["signals"] == 0
    assert store.execute("SELECT kev FROM kb_cve WHERE cve = 'CVE-2021-41773'")[0]["kev"] == "2021-11-03"


def test_mirror_failure_keeps_the_run_alive(sig, tmp_path, load_json):
    with PoliteClient(min_interval=0, retries=0, transport=httpx.MockTransport(lambda r: httpx.Response(404))) as down:
        store, state = new_store(), {}
        raw = next(c for c in load_json("nvd_mirror.json") if c["id"] == "CVE-2026-3333")
        done = fill(store, down, sig, tmp_path, state, records={"CVE-2026-3333": raw})
    assert "NVD mirror" in done["error"] and done["stored"] == 1
    assert "loaded" not in state and not state["absent"]


def test_state_is_read_back_when_the_cache_is_lost(client, sig, tmp_path):
    store, state = new_store(), {}
    fill(store, client, sig, tmp_path, state)
    (tmp_path / "kb-state.json.gz").unlink()
    again = kb.State(store, tmp_path / "kb-state.json.gz")
    assert len(again.rows) == 5 and "http server" in again.products
    assert fill(store, client, sig, tmp_path, state)["written"] == 0


def test_product_index(client, sig, tmp_path):
    store = new_store()
    fill(store, client, sig, tmp_path, {})
    assert kb.product_index(store)[0] == ["http server", "apache", 2]


# --- EPSS file, program catalogue, trends, budget -----------------------------------------------------------------
def test_epss_daily_file_is_cached_and_falls_back_a_day(tmp_path):
    asked = []

    def handler(request):
        asked.append(request.url.path)
        if "2026-12-11" in request.url.path:
            return httpx.Response(403)
        return httpx.Response(200, content=gzip.compress((FIX / "epss_daily.csv").read_bytes()))

    with PoliteClient(min_interval=0, retries=0, transport=httpx.MockTransport(handler)) as c:
        assert epss.daily(c, tmp_path, NOW)["CVE-2026-1111"] == 0.91
        assert len(asked) == 2
        assert epss.daily(c, tmp_path, NOW + timedelta(hours=2))["CVE-2016-0001"] == 0.71
    assert [p.name for p in tmp_path.glob("epss-*")] == ["epss-2026-12-10.csv.gz"]


def program(targets, **over):
    kinds_ = {t: "mobile" if t.startswith("com.") else "web" for t in targets}
    return bounty.Program("hackerone", "acme", "Acme", "https://hackerone.com/acme", list(targets),
                          set(kinds_.values()), kinds=kinds_, **over)


def test_scope_change_highlights_wildcards_and_mobile():
    old = program(["www.acme.com"])
    new = program(["www.acme.com", "api.acme.com", "*.acme.io", "com.acme.app"])
    items, *_ = bounty.diff([new], {old.pid: old.scope_hash()}, {old.pid: old.targets}, iso(NOW))
    [it] = items
    assert {"wildcard-added", "mobile-added", "scope-added"} <= set(it.tags)
    assert it.extra["added"] == ["*.acme.io", "com.acme.app", "api.acme.com"] and it.extra["pid"] == "hackerone:acme"


def test_program_catalogue_sync_writes_only_changes():
    store, both = new_store(), {"hackerone"}
    acme, other = program(["*.acme.com", "a.acme.com"]), bounty.Program("hackerone", "other", "Other", None, [])
    bounty.sync(store, [acme, other], both, "2026-12-10T00:00:00Z")
    assert changes(store, lambda: bounty.sync(store, [acme, other], both, "2026-12-11T00:00:00Z")) == 0
    grown = program(["*.acme.com", "a.acme.com", "com.acme.app"], max_bounty=5000)
    bounty.sync(store, [grown], both, "2026-12-12T00:00:00Z")
    rows = {r["id"]: r for r in store.execute("SELECT * FROM bounty_program")}
    row = rows["hackerone:acme"]
    assert (row["targets_count"], row["wildcards"], row["max_bounty"]) == (3, 1, 5000)
    assert (row["first_seen"], row["changed_at"]) == ("2026-12-10T00:00:00Z", "2026-12-12T00:00:00Z")
    assert json.loads(row["targets"])[0] == ["*.acme.com", "web"]
    assert rows["hackerone:other"]["active"] == 0
    # Another platform's outage must not close this one's programs.
    bounty.sync(store, [], {"bugcrowd"}, "2026-12-13T00:00:00Z")
    assert store.execute("SELECT active FROM bounty_program WHERE id = 'hackerone:acme'")[0]["active"] == 1


def test_followed_program_raises_its_items():
    store = new_store()
    store.upsert([Item(id=i, category="bounty", source="hackerone", title=i, published_at=iso(NOW)) for i in
                  ("bounty:hackerone:acme", "bounty:hackerone:acme:abc123", "bounty:hackerone:acme-corp")])
    store.execute("INSERT INTO bounty_follow (program_id) VALUES ('hackerone:acme')")
    rows = {r["id"]: (r["is_followed"], r["is_watched"], r["priority"]) for r in store.execute("SELECT * FROM v_items")}
    assert rows["bounty:hackerone:acme"] == rows["bounty:hackerone:acme:abc123"] == (1, 1, 40)
    assert rows["bounty:hackerone:acme-corp"] == (0, 0, 0)


def test_trends_compare_this_week_with_the_weeks_before():
    store = new_store()

    def row(n, day, cwe, product="tomcat", kev_day=None):
        return {"cve": f"CVE-2026-{n:04d}", "name": None, "title": "t", "published": day, "cvss": 9.8, "vector": None,
                "ssvc": None, "epss": None, "cwes": [cwe], "products": [{"v": "apache", "p": product, "r": ["*"]}],
                "kev": kev_day, "ransomware": 0, "msf": [], "nuclei": None, "edb": [], "nvd_hash": "x",
                "sig_hash": "y" if kev_day else "", "changed_at": iso(NOW)}

    rows = [row(i, "2026-12-08", "CWE-502", "activemq") for i in range(1, 7)]
    rows += [row(10 + i, f"2026-11-{2 + i:02d}", "CWE-89") for i in range(20)] + [row(40, "2026-12-09", "CWE-89")]
    rows += [row(50, "2020-01-01", "CWE-22", kev_day="2026-12-10")]
    kb.insert_rows(store, rows)
    doc = trends.compute(store, NOW)
    assert doc["classes"][0]["name"] == "CWE-502" and doc["classes"][0]["now"] == 6 and doc["classes"][0]["avg"] == 0
    assert "CWE-89" not in {c["name"] for c in doc["classes"]}     # one CVE this week is no trend
    assert doc["severe"][-1] == 7 and doc["kev"][-1] == 1 and len(doc["weeks"]) == trends.WEEKS
    assert [k["cve"] for k in doc["new_kev"]] == ["CVE-2026-0050"]


def test_kb_budget_leaves_room_for_the_feed():
    store = new_store()
    assert cli.kb_budget(store, {}, NOW) > 10**6                   # local SQLite has no limit
    store.write_limit = 100_000
    assert cli.kb_budget(store, {}, NOW) == 25_000                 # no counter yet: assumes 3000 per hour so far
    assert cli.kb_budget(store, {}, NOW.replace(hour=20)) == 10_000
    store.rows_written = 60_000
    assert store.save_writes("2026-12-11") == 60_000
    tomorrow = NOW + timedelta(days=1)
    store.rows_written = 0
    assert cli.kb_budget(store, {}, tomorrow) == 25_000
    store.rows_written = 60_000
    assert store.save_writes("2026-12-12") == 60_000
    store.rows_written = 0
    assert cli.kb_budget(store, {}, tomorrow) == 10_000


@pytest.mark.parametrize("saved", ['{"day": "2026-12-11", "rows": 27011}', None])
def test_kb_waits_when_the_day_was_not_counted_from_its_start(saved):
    """The schema update and the fetches before the counter started wrote rows too, and nobody counted those."""
    store = new_store()
    store.write_limit = 100_000
    if saved:                                                      # as the first version of the counter wrote it
        store.set_kv("d1_writes", saved)
    store.rows_written = 2_000
    for _ in range(2):
        store.save_writes("2026-12-11")
        assert cli.kb_budget(store, {}, NOW) == 0
    assert cli.kb_budget(store, {}, NOW + timedelta(days=1)) == 23_000 + 2_000


def test_unfinished_load_is_reported_and_holds_back_the_trends(client, sig, tmp_path):
    store = new_store()
    store.write_limit = 100_000
    config = {"settings": {"cache_dir": str(tmp_path)}, "knowledge_base": {"writes_per_run": 6}}
    shared = {"kev": sig.kev, "exploitdb": sig.exploitdb, "nvd": {}}

    def run(**without):
        cli.update_kb(store, client, config, sig, {**shared, **without}, {}, NOW, {"NVD_API_KEY": "k"})
        return store.get_state("kb")["last_status"], cli.refresh_trends(store, NOW)

    assert run(kev={}) == ("partial: initial load not started, a source of exploit signals failed",
                           "waiting for the initial load of the knowledge base")
    status, held = run()
    assert re.fullmatch(r"partial: \d+ CVEs waiting for the next runs", status) and held.startswith("waiting")
    for _ in range(5):
        last = run()
    assert last[0] == "ok" and store.get_kv(trends.KEY)


def test_step_reports_missing_schema_without_failing():
    report = {}

    def missing():
        raise RuntimeError("D1 query failed (400): no such table: kb_cve")

    cli._step(report, "kb", missing)
    cli._step(report, "trends", lambda: 1 / 0)
    assert report["kb"].startswith("skipped") and report["trends"].startswith("ERROR")


# --- Public demo ----------------------------------------------------------------------------------------------
def test_demo_files_carry_public_data_only(tmp_path):
    store = new_store()
    now = iso(NOW)
    recent = iso(utcnow() - timedelta(hours=5))
    store.upsert([Item(id=f"cve:CVE-2020-{n}", category="cve", source="nvd", title="Old bug",
                       published_at="2020-01-01T00:00:00Z") for n in (1, 2)])
    for item, kind in (("cve:CVE-2020-1", "metasploit"), ("cve:CVE-2020-2", "critical")):
        store.execute("INSERT INTO item_event (item_id, kind, at) VALUES (?, ?, ?)", [item, kind, recent])
    products = [{"v": "apache", "p": "http server", "r": ["=2.4.49"], "fix": ["2.4.50"]},
                {"v": "x", "p": "other", "r": ["*"]}]
    for n, added in ((1, None), (2, "2021-11-03")):
        store.execute("INSERT INTO kb_cve (cve, title, cvss, products, kev, changed_at) "
                      "VALUES (?, 't', 7.5, ?, ?, ?)", [f"CVE-2021-{n}", json.dumps(products), added, now])
        store.execute("INSERT INTO kb_product VALUES ('http server', 'apache', ?)", [f"CVE-2021-{n}"])
    targets = [[f"{n}.acme.example", "web"] for n in range(150)]
    store.execute("INSERT INTO bounty_program (id, platform, name, assets, targets_count, targets, first_seen, hash) "
                  "VALUES ('h1:acme', 'hackerone', 'Acme', '[\"web\"]', 150, ?, ?, 'x')", [json.dumps(targets), now])
    store.execute("INSERT INTO bounty_follow (program_id) VALUES ('h1:acme')")
    store.execute("INSERT INTO engagement (name, stack) VALUES ('Secret Client', 'nginx 1.18')")
    store.execute("INSERT INTO saved_view (name, query) VALUES ('Secret View', 'q=secret')")
    store.set_kv("trends", json.dumps({"weeks": [], "events": {"kev": 2, "critical": 1}}))

    demo.export(store, [], utcnow(), tmp_path / "demo.json")
    text = {p.name: p.read_text() for p in tmp_path.iterdir()}
    assert set(text) == {"demo.json", "demo-kb.json", "demo-programs.json", "demo-trends.json"}
    items = json.loads(text["demo.json"])["items"]
    # Back in the feed because of its new module; the other event would give the watchlist away.
    assert [(i["id"], [e["kind"] for e in i["events"]]) for i in items] == [("cve:CVE-2020-1", ["metasploit"])]
    [http] = json.loads(text["demo-kb.json"])
    assert (http["product"], http["vendor"], http["total"]) == ("http server", "apache", 2)
    assert [c["cve"] for c in http["cves"]] == ["CVE-2021-2", "CVE-2021-1"]
    assert http["cves"][0]["affected"] == {"r": ["=2.4.49"], "fix": ["2.4.50"]}
    [acme] = json.loads(text["demo-programs.json"])
    assert (acme["id"], acme["targets"], len(acme["list"]), acme["assets"]) == ("h1:acme", 150, 100, ["web"])
    assert json.loads(text["demo-trends.json"])["events"] == {"kev": 2}
    assert not any(word in t for t in text.values() for word in ("Secret", "follow", "saved", "stack"))


def test_demo_export_before_the_first_fetch(tmp_path):
    demo.export(new_store(), [], utcnow(), tmp_path / "demo.json")
    assert [(tmp_path / f"demo-{n}.json").read_text() for n in ("kb", "programs", "trends")] == ["[]", "[]", "null"]
