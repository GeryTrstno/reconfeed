import gzip
import json
import lzma
from pathlib import Path

import httpx
import pytest

from reconfeed.http import PoliteClient

FIX = Path(__file__).parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


ROUTES = {
    "services.nvd.nist.gov": ("nvd.json", "application/json"),
    "www.cisa.gov": ("kev.json", "application/json"),
    "api.github.com": ("ghsa.json", "application/json"),
    "gitlab.com": ("exploits.csv", "text/csv"),
    "news.example.com": ("feed.xml", "application/rss+xml"),
    "ctftime.org": ("ctftime.json", "application/json"),
    "remoteok.com": ("remoteok.json", "application/json"),
    "remotive.com": ("remotive.json", "application/json"),
    "himalayas.app": ("himalayas.json", "application/json"),
}


def mirror(year: str) -> bytes:
    """One yearly file of the NVD mirror, in its own format (tests/fixtures/nvd_mirror.json holds all years)."""
    cves = [c for c in json.loads(fixture_bytes("nvd_mirror.json")) if c["id"].startswith(f"CVE-{year}-")]
    return lzma.compress(json.dumps({"timestamp": "2026-12-10T00:00:00", "cve_items": cves}, indent=1).encode())


def handler(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if request.url.path == "/robots.txt":
        return httpx.Response(200, text="User-agent: *\nDisallow: /private\n")
    if host == "github.com" and "nvd-json-data-feeds" in request.url.path:
        return httpx.Response(200, content=mirror(request.url.path[-12:-8]))
    if host == "epss.empiricalsecurity.com":
        return httpx.Response(200, content=gzip.compress(fixture_bytes("epss_daily.csv")))
    if host == "services.nvd.nist.gov" and "cveId" in request.url.params:
        found = [c for c in json.loads(fixture_bytes("nvd_mirror.json")) if c["id"] == request.url.params["cveId"]]
        return httpx.Response(200, json={"vulnerabilities": [{"cve": c} for c in found]})
    if host == "api.first.org":
        cves = request.url.params["cve"].split(",")
        return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.91" if c == "CVE-2026-1111" else "0.01"}
                                                  for c in cves]})
    if host == "raw.githubusercontent.com" and request.url.path.endswith("modules_metadata_base.json"):
        return httpx.Response(200, content=fixture_bytes("msf_modules.json"), headers={"ETag": '"m1"'})
    if host == "raw.githubusercontent.com" and request.url.path.endswith("/cves.json"):
        return httpx.Response(200, content=fixture_bytes("nuclei_cves.json"), headers={"ETag": '"n1"'})
    if host == "raw.githubusercontent.com":  # bounty-targets-data
        platform = request.url.path.rsplit("/", 1)[-1].removesuffix("_data.json")
        return httpx.Response(200, content=fixture_bytes(f"bounty_{platform}.json"))
    if host == "hn.algolia.com":
        name = "hn_stories.json" if "author_whoishiring" in request.url.params["tags"] else "hn_comments.json"
        return httpx.Response(200, content=fixture_bytes(name))
    name, ctype = ROUTES[host]
    return httpx.Response(200, content=fixture_bytes(name), headers={"content-type": ctype, "ETag": '"v1"'})


@pytest.fixture
def client():
    c = PoliteClient(min_interval=0, transport=httpx.MockTransport(handler))
    yield c
    c.close()


@pytest.fixture
def load_json():
    return lambda name: json.loads(fixture_bytes(name))
