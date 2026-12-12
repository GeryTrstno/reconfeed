"""Polite HTTP client: identifying User-Agent, robots.txt, per-host spacing, retries with backoff."""
from __future__ import annotations

import logging
import time
import urllib.robotparser
from urllib.parse import urlsplit

import httpx

from . import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"ReconFeedBot/{__version__} (+https://github.com/GeryTrstno/reconfeed; personal, non-commercial)"
RETRY_STATUS = {429, 500, 502, 503, 504}


class PoliteClient:
    def __init__(self, min_interval: float = 1.0, timeout: float = 30.0, retries: int = 3,
                 user_agent: str = USER_AGENT, transport: httpx.BaseTransport | None = None):
        self.min_interval = min_interval
        self.retries = retries
        self.user_agent = user_agent
        self._last_hit: dict[str, float] = {}
        self._robots: dict[str, urllib.robotparser.RobotFileParser | None] = {}
        self.client = httpx.Client(
            timeout=timeout, follow_redirects=True, headers={"User-Agent": user_agent},
            transport=transport,
        )

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> PoliteClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        base = f"{parts.scheme}://{parts.netloc}"
        if base not in self._robots:
            rp = urllib.robotparser.RobotFileParser()
            try:
                resp = self.client.get(f"{base}/robots.txt", timeout=10)
                if resp.status_code >= 400:
                    self._robots[base] = None  # no robots.txt (or unreadable) -> allowed
                else:
                    rp.parse(resp.text.splitlines())
                    self._robots[base] = rp
            except httpx.HTTPError:
                self._robots[base] = None
        rp = self._robots[base]
        return True if rp is None else rp.can_fetch(self.user_agent, url)

    def _throttle(self, host: str, interval: float) -> None:
        wait = self._last_hit.get(host, 0) + interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last_hit[host] = time.monotonic()

    def get(self, url: str, *, params: dict | None = None, headers: dict | None = None,
            check_robots: bool = False, min_interval: float | None = None) -> httpx.Response:
        if check_robots and not self.allowed(url):
            raise PermissionError(f"robots.txt disallows {url}")
        host = urlsplit(url).netloc
        interval = self.min_interval if min_interval is None else min_interval
        delay = 2.0
        for attempt in range(self.retries + 1):
            self._throttle(host, interval)
            try:
                resp = self.client.get(url, params=params, headers=headers)
            except httpx.TransportError as exc:
                if attempt == self.retries:
                    raise
                log.warning("GET %s failed (%s), retrying in %.0fs", url, exc, delay)
            else:
                if resp.status_code not in RETRY_STATUS or attempt == self.retries:
                    return resp
                retry_after = resp.headers.get("Retry-After", "")
                delay = float(retry_after) if retry_after.isdigit() else delay
                log.warning("GET %s -> %s, retrying in %.0fs", url, resp.status_code, delay)
            time.sleep(delay)
            delay = min(delay * 2, 60)
        raise RuntimeError("unreachable")
