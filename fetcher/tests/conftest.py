import json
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
}


def handler(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if request.url.path == "/robots.txt":
        return httpx.Response(200, text="User-agent: *\nDisallow: /private\n")
    if host == "api.first.org":
        cves = request.url.params["cve"].split(",")
        return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.91" if c == "CVE-2026-1111" else "0.01"}
                                                  for c in cves]})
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
