"""Version identity and comparison for vulnerability correlation.

Debian versions are compared with the dpkg algorithm (epoch, upstream, revision; '~' sorts before
everything), never as strings: "1:9.2p1-2+deb12u5" must sort after "1:9.2p1-2+deb12u3" and
"3.0.15-1~deb12u1" before "3.0.15-1". Upstream versions taken out of a distribution version are only
used for the weaker CPE match, because a distribution backports fixes without changing them.
"""
from __future__ import annotations

import re
from typing import Optional, Tuple

DEB_VERSION = re.compile(r"^(?:(\d+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$")


class InvalidVersion(ValueError):
    pass


def parse_deb(version: str) -> Tuple[int, str, str]:
    if not isinstance(version, str) or not version or len(version) > 128:
        raise InvalidVersion(f"not a Debian version: {version!r}")
    match = DEB_VERSION.match(version.strip())
    if not match:
        raise InvalidVersion(f"not a Debian version: {version!r}")
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), upstream, revision or "0"


def _order(char: str) -> int:
    if char == "~":
        return -1
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _compare_part(a: str, b: str) -> int:
    """dpkg verrevcmp: alternate non-digit and digit runs."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def compare_deb(a: str, b: str) -> int:
    """<0, 0, >0 like dpkg --compare-versions. Raises InvalidVersion."""
    ea, ua, ra = parse_deb(a)
    eb, ub, rb = parse_deb(b)
    if ea != eb:
        return ea - eb
    return _compare_part(ua, ub) or _compare_part(ra, rb)


def deb_upstream(version: str) -> Optional[str]:
    """'1:10.0p1-7+deb13u4' -> '10.0p1'; '3.5.9-1~deb13u1' -> '3.5.9'; strips +dfsg/+ds repack suffixes."""
    try:
        _, upstream, _ = parse_deb(version)
    except InvalidVersion:
        return None
    return re.split(r"[+~](?:dfsg|ds|repack|really)", upstream, maxsplit=1)[0] or None


_UPSTREAM_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def _tokens(version: str):
    out = []
    for token in _UPSTREAM_TOKEN.findall(version.lower()):
        out.append((0, int(token)) if token.isdigit() else (1, token))
    return out


def compare_upstream(a: str, b: str) -> int:
    """Loose comparison for NVD CPE ranges ('9.8', '9.8p1', '1.9.17p2'). Only feeds POSSIBLY_AFFECTED."""
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        raise InvalidVersion(f"cannot compare {a!r} and {b!r}")
    for x, y in zip(ta, tb):
        if x != y:
            if x[0] != y[0]:
                return -1 if x[0] == 1 else 1  # '9.8p1' > '9.8' but a letter suffix sorts after the release
            return -1 if x[1] < y[1] else 1
    return (len(ta) > len(tb)) - (len(ta) < len(tb))


def in_ecosystem_range(version: str, events: list) -> Optional[bool]:
    """Evaluate one OSV ECOSYSTEM range (introduced/fixed/last_affected events) with dpkg ordering.
    None when an event version cannot be parsed (the caller reports UNKNOWN instead of guessing)."""
    try:
        parse_deb(version)  # an unparseable installed version is UNKNOWN even for an "introduced: 0" range
        affected = False
        for event in events:  # OSV orders events by version
            if "introduced" in event:
                intro = event["introduced"]
                if intro == "0" or compare_deb(version, intro) >= 0:
                    affected = True
            elif "fixed" in event:
                if compare_deb(version, event["fixed"]) >= 0:
                    affected = False
            elif "last_affected" in event:
                if compare_deb(version, event["last_affected"]) > 0:
                    affected = False
        return affected
    except InvalidVersion:
        return None


def purl_for(ecosystem: str, codename: Optional[str], name: str, version: str, arch: Optional[str] = None) -> str:
    from urllib.parse import quote
    namespace = ecosystem.split(":", 1)[0].lower()
    qualifiers = [f"arch={quote(arch)}"] if arch else []
    if codename:
        qualifiers.append(f"distro={quote(codename)}")
    tail = ("?" + "&".join(qualifiers)) if qualifiers else ""
    return f"pkg:deb/{namespace}/{quote(name)}@{quote(version, safe='')}{tail}"
