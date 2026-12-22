"""Affected products and versions, normalised from three sources into one compact shape.

NVD's API carries both its own CPE configurations and (since June 2026) the CNA's `affected` block from the
CVE record; GitHub advisories carry package ranges. Since April 2026 NVD only enriches a priority subset, so
most new CVEs have no CPE at all and the CNA block is the only structured version data they ever get.

Every entry looks like this (keys are short because thousands of them are stored as JSON):

    {"v": "fortinet", "p": "fortios", "r": [">=7.0.0,<7.0.6"], "fix": ["7.0.6"]}

`r` holds range strings the web app parses (web/src/versions.ts): comma-separated constraints that must all
hold, `=1.2.3` for one exact version, `*` when no version is given. Text that is not a version expression is
kept with a `~` prefix: shown to the reader, never used to decide "affected or not".
"""
from __future__ import annotations

import re
from collections.abc import Iterable

MAX_PRODUCTS = 24       # per CVE (a Windows CVE lists some 16 Windows versions)
MAX_RANGES = 200        # per product (PAN-OS lists every hotfix); beyond it the list is marked truncated ("~…")
_WS = re.compile(r"\s+")
_KEY_JUNK = re.compile(r"[^0-9a-z+#.]+")
_VERSION = re.compile(r"^v?\d[\w.+:~-]*"
                      r"(?: ?(?:update|sp|build|patch|hotfix|cumulative update|r|p|rc|beta|alpha) ?\d+)?$", re.I)
_NONE = {"", "-", "*", "n/a", "n a", "na", "none", "unspecified", "unknown", "not specified", "undefined", "tbd"}
_ALL = {"*", "all", "any", "all versions", "all version", "all supported versions", "any version"}
_CMP = re.compile(r"(<=|>=|==|=|<|>)\s*(v?\d[\w.+:~-]*)")
_CPE_SPLIT = re.compile(r"(?<!\\):")
_CPE_ESC = re.compile(r"\\(.)")

# --- Names -----------------------------------------------------------------------------------------------
# CPE says `apache:http_server`, the CNA says "Apache HTTP Server" by "Apache Software Foundation". Both have
# to end up under one key, or a stack check would miss every CVE that NVD has not enriched.
_VENDOR_SUFFIX = {"inc", "inc.", "llc", "ltd", "ltd.", "limited", "corp", "corp.", "corporation", "gmbh", "co", "co.",
                  "company", "foundation", "software", "project", "systems", "networks", "technologies", "group",
                  "ag", "se", "pty", "s.a.", "team"}
_VENDOR_ALIAS = {
    "red hat": "redhat", "palo alto networks": "paloaltonetworks", "palo alto": "paloaltonetworks",
    "node.js": "nodejs", "cloud software group": "citrix", "netscaler": "citrix", "d link": "dlink",
    "check point": "checkpoint", "zoho": "zohocorp", "manageengine": "zohocorp", "hewlett packard enterprise": "hpe",
    "spring by vmware tanzu": "vmware", "vmware by broadcom": "vmware", "spring": "vmware",
}
# Vendors people leave out of the vendor field but keep in the product name ("Apache Tomcat" by "n/a").
_KNOWN_VENDORS = ("apache", "microsoft", "cisco", "vmware", "adobe", "oracle", "ibm", "red hat", "palo alto networks",
                  "fortinet", "ivanti", "citrix", "atlassian", "sap", "juniper")
_PRODUCT_ALIAS = {
    ("linux", "linux"): "linux kernel", ("linux", "kernel"): "linux kernel",
    ("apple", "ios"): "iphone os", ("apple", "ios and ipados"): "iphone os",
    ("juniper", "junos os"): "junos",
    ("apache", "log4j2"): "log4j", ("apache", "log4j core"): "log4j",
    ("citrix", "adc"): "netscaler application delivery controller",
    ("citrix", "netscaler adc"): "netscaler application delivery controller",
    ("citrix", "gateway"): "netscaler gateway",
    ("nodejs", "node"): "node.js", ("nodejs", "nodejs"): "node.js",
    ("gitea", "open source git server"): "gitea", ("drupal", "drupal core"): "drupal",
    ("watchguard", "fireware os"): "fireware",
}
# What is left after dropping the vendor says nothing on its own: "MongoDB Server" is `mongodb`, while
# "Spring Framework" and "Nagios Core" are only recognisable with the full name.
_USE_VENDOR = {"server", "software", "app", "application", "platform", "engine", "cms"}
_KEEP_FULL = {"core", "framework", "client", "shell", "desktop", "agent", "console", "os", "plugin", "manager",
              "portal", "web", "tools", "gateway", "enterprise", "community"}
_PAREN = re.compile(r"\([^()]*\)")


def key(name: str | None) -> str:
    """Product/vendor key: lowercase, separators collapsed to one space (`http_server` -> `http server`)."""
    return _KEY_JUNK.sub(" ", (name or "").lower()).strip(" .")[:80].strip()


def vendor_key(vendor: str | None) -> str:
    v = key(_PAREN.sub(" ", vendor or "")).removeprefix("the ")
    if v in _NONE:
        return ""
    if v in _VENDOR_ALIAS:
        return _VENDOR_ALIAS[v]
    toks = v.split(" ")
    while len(toks) > 1 and toks[-1] in _VENDOR_SUFFIX:
        toks.pop()
    v = " ".join(toks)
    return _VENDOR_ALIAS.get(v, v)


def _microsoft(p: str) -> str:
    p = re.sub(r" for (?:x64|x86|32|64|arm|itanium)\b.*$", "", p)
    p = re.sub(r"^(windows .*?)\bversion ", r"\1", p)         # windows 10 version 1809 -> windows 10 1809
    p = re.sub(r" (?:version \d.*|edition|service pack \d+.*)$", "", p)
    return re.sub(r"^(exchange server|sharepoint (?:enterprise |foundation )?server|sharepoint foundation)\b.*$",
                  r"\1", p)


def _strip_vendor(raw: str, prefix: str) -> str | None:
    """Drop a leading vendor name: "Apache HTTP Server" -> "http server". Only when a space follows it, so a
    package called `langchain-mongodb` does not turn into MongoDB."""
    sep = r"[^0-9a-z+#.]+"
    m = re.match(sep.join(map(re.escape, prefix.split(" "))) + r"\s+(\S.*)$", raw)
    return key(m[1]) if m else None


def product_key(vendor: str | None, product: str | None) -> tuple[str, str]:
    """(vendor, product) in CPE style for names written by a CNA."""
    v = vendor_key(vendor)
    raw = (product or "").strip().lower()
    if raw in _NONE or key(raw) in _NONE:
        return v, ""
    if "/" in raw and " " not in raw:                          # package names: symfony/symfony, @scope/name
        parts = [x for x in raw.split("/") if x and not re.fullmatch(r"v\d+", x)]
        raw = parts[-1] if parts else raw
    raw = _PAREN.sub(" ", raw).strip() or raw
    p = key(raw)
    prefixes = {x for x in (key(vendor), v, *(_KNOWN_VENDORS if not v else ())) if x and x not in _NONE}
    for prefix in sorted(prefixes, key=len, reverse=True):
        if not (rest := _strip_vendor(raw, prefix)):
            continue
        if rest in _USE_VENDOR:
            p = prefix
        elif rest not in _KEEP_FULL:
            p = rest
        v = v or vendor_key(prefix)
        break
    if v == "microsoft":
        p = _microsoft(p)
    elif v == "redhat":                                        # enterprise linux 9.6 extended update support
        p = re.sub(r"(?<=\w) v?\d.*$", "", p)
    elif v == "cisco" and not p.startswith("adaptive security"):
        p = p.removesuffix(" software")
    p = _PRODUCT_ALIAS.get((v, p), p)
    return v, v if v and p in _USE_VENDOR else p


# --- Version ranges --------------------------------------------------------------------------------------
def _ver(value: str | None) -> str | None:
    v = _WS.sub(" ", str(value or "")).strip()
    return None if v.lower() in _NONE else v[:60]


def _is_version(v: str) -> bool:
    return bool(_VERSION.match(v))


def _bounds(lo: str | None, lo_incl: bool, hi: str | None, hi_incl: bool) -> str:
    parts = []
    if lo and lo not in ("0", "0.0", "0.0.0"):
        parts.append((">=" if lo_incl else ">") + lo)
    if hi:
        parts.append(("<=" if hi_incl else "<") + hi)
    return ",".join(parts) or "*"


_THROUGH = re.compile(r"^(?:versions?\s+)?(v?\d[\w.+-]*)\s*(?:-|–|—|to|through|thru|up to|until)\s*"
                      r"(v?\d[\w.+-]*)$", re.I)
_BEFORE = re.compile(r"^(?:all\s+)?(?:versions?\s+)?(?:before|prior to|earlier than|lower than|below|less than)\s+"
                     r"(?:versions?\s+)?(v?\d[\w.+-]*)$", re.I)
_UPTO = re.compile(r"^(?:all\s+)?(?:versions?\s+)?(?:up to(?: and including)?|through|until)\s+(?:versions?\s+)?"
                   r"(v?\d[\w.+-]*)$", re.I)
_EARLIER = re.compile(r"^(?:versions?\s+)?(v?\d[\w.+-]*)\s*(?:and|&|or)\s*(?:earlier|prior|below|lower|older|before)"
                      r"(?:\s+versions?)?$", re.I)
_LATER = re.compile(r"^(?:versions?\s+)?(v?\d[\w.+-]*)\s*(?:and|&|or)\s*(?:later|above|newer|higher|up)"
                    r"(?:\s+versions?)?$", re.I)


def parse_text(value: str) -> str | None:
    """A version field written as text ("< 1.2.3", "7.0.0 through 7.0.5", "2.1 and earlier") -> range string."""
    v = _WS.sub(" ", value).strip().rstrip(".,;")
    low = v.lower()
    if low in _ALL:
        return "*"
    if low in _NONE:
        return None
    cmps = _CMP.findall(v)
    if cmps and not _CMP.sub("", v).strip(" ,&|andAND"):
        return ",".join(("=" if op == "==" else op) + ver.lstrip("vV") for op, ver in cmps)
    if m := _THROUGH.match(v):
        return _bounds(m[1].lstrip("vV"), True, m[2].lstrip("vV"), True)
    if m := _BEFORE.match(v):
        return "<" + m[1].lstrip("vV")
    if m := _UPTO.match(v) or _EARLIER.match(v):
        return "<=" + m[1].lstrip("vV")
    if m := _LATER.match(v):
        return ">=" + m[1].lstrip("vV")
    if _is_version(v):
        return "=" + v.lstrip("vV")
    return "~" + v[:80]


def _fixes(ranges: Iterable[str]) -> list[str]:
    """`<7.0.6` means 7.0.6 is the first version without the bug."""
    out = []
    for r in ranges:
        for part in r.split(","):
            if part.startswith("<") and not part.startswith("<=") and part[1:] not in out:
                out.append(part[1:])
    return out


def _entry(v: str, p: str, ranges: Iterable[str], fixed: Iterable[str] = (), eco: str | None = None) -> dict:
    uniq = list(dict.fromkeys(r for r in ranges if r))
    # "*" next to real bounds adds nothing but would flag every version as affected.
    if len(uniq) > 1 and "*" in uniq:
        uniq.remove("*")
    out: dict = {"v": v, "p": p, "r": uniq[:MAX_RANGES] + (["~…"] if len(uniq) > MAX_RANGES else [])}
    fix = list(dict.fromkeys([*fixed, *_fixes(uniq)]))
    if fix:
        out["fix"] = fix[:MAX_RANGES]
    if eco:
        out["eco"] = eco
    return out


# --- NVD: CPE configurations -----------------------------------------------------------------------------
def split_cpe(criteria: str) -> list[str]:
    """cpe:2.3:a:vendor:product:version:update:… with escaped characters (`\\:`) decoded."""
    return [_CPE_ESC.sub(r"\1", p) for p in _CPE_SPLIT.split(criteria)]


def from_cpe(configurations: list | None) -> list[dict]:
    """NVD configurations: only `vulnerable` matches (platforms a product merely runs on are not affected)."""
    grouped: dict[tuple[str, str], list[str]] = {}
    for conf in configurations or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if m.get("vulnerable") is False:
                    continue
                parts = split_cpe(m.get("criteria") or "")
                if len(parts) < 6:
                    continue
                v, p = key(parts[3]), key(parts[4])
                if not p:
                    continue
                lo_i, lo_e = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                hi_i, hi_e = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                if lo_i or lo_e or hi_i or hi_e:
                    rng = _bounds(lo_i or lo_e, bool(lo_i), hi_i or hi_e, bool(hi_i))
                else:
                    ver, upd = parts[5], parts[6] if len(parts) > 6 else "*"
                    if ver in ("*", "-", ""):
                        rng = "*"
                    else:
                        u = "" if upd in ("*", "-", "") else upd.replace("_", " ")
                        # OpenSSH-style patch levels glue on (8.2p1); longer updates read as words.
                        rng = f"={ver}{u}" if re.fullmatch(r"[a-z]?\d+", u) else f"={ver} {u}".rstrip()
                grouped.setdefault((v, p), []).append(rng)
    return [_entry(v, p, rs) for (v, p), rs in grouped.items()]


# --- CVE record: the CNA's `affected` block ----------------------------------------------------------------
_PACKAGE_TYPES = {"rpm", "deb"}


_PRE = {"alpha", "beta", "rc", "m", "pre", "preview", "dev", "snapshot"}


def _sort_key(v: str) -> list[tuple[int, int, str]]:
    """Orders versions: 7.4-rc1 < 7.4 < 7.4a < 7.4.1."""
    out = [(3, int(t), "") if t.isdigit() else (0 if t in _PRE else 2, 0, t)
           for t in re.findall(r"\d+|[a-z]+", v.lower())]
    return [*out, (1, 0, "")]


def _after(end: str) -> str | None:
    """First version past a wildcard end: `6.6.*` -> `6.7`. None when there is nothing after it (`*`)."""
    parts = end.split(".")
    while parts and parts[-1] == "*":
        parts.pop()
    if not parts or not parts[-1].isdigit():
        return None
    return ".".join([*parts[:-1], str(int(parts[-1]) + 1)])


def _complement(versions: list[dict]) -> list[str] | None:
    """`defaultStatus: affected` with a list of *unaffected* versions (Linux kernel, Red Hat): everything
    between the unaffected intervals is affected. None when the list cannot be read that way."""
    gaps: list[str] = []
    safe = []
    for ver in versions:
        if ver.get("status") != "unaffected" or ver.get("versionType") == "git":
            continue
        lo, lt, le = _ver(ver.get("version")), ver.get("lessThan"), ver.get("lessThanOrEqual")
        if not lo or not _is_version(lo):
            return None
        safe.append((lo.lstrip("vV"), lt, le))
    if not safe:
        return None
    start: str | None = None                                   # where the current affected stretch begins
    for lo, lt, le in sorted(safe, key=lambda s: _sort_key(s[0])):
        if _sort_key(lo) > _sort_key(start or "0"):
            gaps.append(_bounds(start, True, lo, False))
        if lt == "*" or le == "*":
            return gaps
        if lt:
            start = lt
        elif le and "*" in le:
            start = _after(le)
            if start is None:
                return gaps
        else:                                                  # one single safe version, or an inclusive end
            return None
    return [*gaps, _bounds(start, True, None, False)]


def _cna_ranges(data: dict) -> list[str]:
    versions = data.get("versions") or []
    if data.get("defaultStatus") == "affected":
        if not versions:
            return ["*"]
        kinds = {v.get("versionType") for v in versions}
        if kinds & _PACKAGE_TYPES:                             # distro package builds, not product versions
            name = (data.get("packageName") or "").rsplit("/", 1)[-1]
            return [f"~{name} < {v['version']}".replace("~ ", "~")[:80] for v in versions
                    if v.get("status") == "unaffected" and v.get("version")] or ["*"]
        if (gaps := _complement(versions)) is not None:
            return gaps
    out: list[str] = []
    for ver in versions:
        if (ver.get("status") or "affected") != "affected" or ver.get("versionType") == "git":
            continue
        base, lt, le = _ver(ver.get("version")), _ver(ver.get("lessThan")), _ver(ver.get("lessThanOrEqual"))
        lo = base.lstrip("vV") if base and _is_version(base) else None
        # "lessThan": "*" = every later version (_ver() already turned the "*" into None).
        if "*" in (ver.get("lessThan"), ver.get("lessThanOrEqual")):
            out.append(_bounds(lo, True, None, False))
        elif hi := lt or le:
            if _is_version(hi):
                out.append(_bounds(lo, True, hi.lstrip("vV"), not lt))
            elif re.fullmatch(r"v?\d+(?:\.\d+)*\.\*", hi):       # "7.4.*" as an end: the whole branch
                out.append(_bounds(lo, True, hi.lstrip("vV"), True))
            else:
                out.append(f"~{base or ''} … {hi}".replace("~ ", "~"))
        elif base and (r := parse_text(base)):
            out.append(r)
    return out


def from_cna(affected: list | None) -> list[dict]:
    """NVD `affected[].affectedData[]`: the CNA's own product/version list from the CVE record."""
    grouped: dict[tuple[str, str], list[str]] = {}
    for block in affected or []:
        for data in block.get("affectedData") or []:
            if data.get("defaultStatus") == "unaffected" and not any(
                    (v.get("status") or "affected") == "affected" for v in data.get("versions") or []):
                continue                                       # listed only to say it is not affected
            v, p = product_key(data.get("vendor"), data.get("product"))
            if not p:
                p = product_key(None, data.get("packageName"))[1]
            if p:
                grouped.setdefault((v, p), []).extend(_cna_ranges(data))
    return [_entry(v, p, rs) for (v, p), rs in grouped.items()]


# --- GitHub advisories -------------------------------------------------------------------------------------
def from_ghsa(vulnerabilities: list | None) -> list[dict]:
    """GitHub advisory packages: ecosystem as vendor, `vulnerable_version_range`, `first_patched_version`."""
    grouped: dict[tuple[str, str], tuple[list[str], list[str]]] = {}
    for vuln in vulnerabilities or []:
        pkg = vuln.get("package") or {}
        name = (pkg.get("name") or "").strip()
        if not name:
            continue
        ranges, fixed = grouped.setdefault(((pkg.get("ecosystem") or "").lower(), name), ([], []))
        if rng := vuln.get("vulnerable_version_range"):
            if r := parse_text(rng):
                ranges.append(r)
        patched = vuln.get("first_patched_version")
        if isinstance(patched, dict):  # the older shape of this field
            patched = patched.get("identifier")
        if patched:
            fixed.append(str(patched)[:40])
    return [_entry(eco, name, rs, fx, eco=eco) for (eco, name), (rs, fx) in grouped.items()][:MAX_PRODUCTS]


# --- One CVE -------------------------------------------------------------------------------------------------
def by_relevance(entries: list[dict], text: str) -> list[dict]:
    """Products the description names come first. CPE lists are alphabetical-ish: Log4Shell starts with
    Siemens firmware, and regreSSHion's list is long enough to lose `openssh` when it is cut."""
    low = f" {key(text)} "

    def rank(e: dict) -> int:
        at = low.find(" " + e["p"])
        return at if at >= 0 else len(low)

    return sorted(entries, key=rank)


def of_nvd(cve: dict) -> list[dict]:
    """NVD's CPE configuration when it exists (analyst-checked), otherwise the CNA's own list."""
    entries = from_cpe(cve.get("configurations")) or from_cna(cve.get("affected"))
    desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    return by_relevance(entries, desc)[:MAX_PRODUCTS]


def trim(entries: list[dict], products: int = 6, ranges: int = 8) -> list[dict]:
    """Shorter copy for `items.extra` (what the card and detail panel show)."""
    out = []
    for e in entries[:products]:
        c = {**e, "r": e["r"][:ranges] + (["~…"] if len(e["r"]) > ranges else [])}
        if "fix" in e:
            c["fix"] = e["fix"][:ranges]
        out.append(c)
    return out
