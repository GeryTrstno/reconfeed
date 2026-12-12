"""CTFtime upcoming events — https://ctftime.org/api/"""
from __future__ import annotations

from datetime import timedelta

from ..models import Item, clean_text, iso, parse_iso
from . import Context

API = "https://ctftime.org/api/v1/events/"


def parse(ev: dict) -> Item:
    start, finish = parse_iso(ev.get("start")), parse_iso(ev.get("finish"))
    hours = round((finish - start).total_seconds() / 3600) if start and finish else None
    fmt = (ev.get("format") or "").lower()
    tags = ["ctf", fmt.replace(" ", "-")] + (["onsite"] if ev.get("onsite") else ["online"])
    return Item(
        id=f"ctf:{ev['id']}", category="event", source="ctftime", title=ev.get("title", "").strip(),
        url=ev.get("ctftime_url") or ev.get("url"), summary=clean_text(ev.get("description"), 400),
        event_start=iso(start), event_end=iso(finish), tags=[t for t in tags if t],
        extra={"format": ev.get("format"), "weight": ev.get("weight"), "site": ev.get("url"),
               "onsite": ev.get("onsite"), "location": ev.get("location") or None, "duration_h": hours,
               "organizers": [o.get("name") for o in ev.get("organizers") or []],
               "restrictions": ev.get("restrictions"), "logo": ev.get("logo") or None},
    )


def fetch(ctx: Context) -> list[Item]:
    days = ctx.config.get("ctftime_days_ahead", 45)
    resp = ctx.client.get(API, params={
        "limit": 100, "start": int(ctx.now.timestamp()),
        "finish": int((ctx.now + timedelta(days=days)).timestamp()),
    }, min_interval=2.0)
    resp.raise_for_status()
    return [parse(ev) for ev in resp.json()]
