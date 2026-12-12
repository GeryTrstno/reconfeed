"""Rule-based auto tagging. Rules live in config/tags.yaml so they can be tuned without code."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .models import Item

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "config" / "tags.yaml"


class Tagger:
    def __init__(self, rules: dict[str, list[str]]):
        self.patterns = {
            tag: re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(k) for k in kws) + r")(?![\w-])", re.I)
            for tag, kws in rules.items()
        }

    @classmethod
    def from_file(cls, path: Path = DEFAULT_RULES) -> Tagger:
        return cls(yaml.safe_load(path.read_text()) or {})

    def apply(self, item: Item) -> Item:
        text = f"{item.title} {item.summary or ''}"
        found = {tag for tag, rx in self.patterns.items() if rx.search(text)}
        if item.in_kev:
            found.add("kev")
        if item.has_exploit:
            found.add("exploit-available")
        if item.cvss is not None and item.cvss >= 9:
            found.add("critical")
        item.tags = sorted(set(item.tags) | found)
        return item
