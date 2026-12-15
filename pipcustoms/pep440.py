"""PEP 440 version comparison - documented subset, honest fallback.

Implemented: epochs (N!), release segments, pre-releases (a/b/rc),
post releases (.postN), dev releases (.devN), local versions (+...,
ignored for ordering as permitted by PEP 440), and a leading 'v'.

NOT implemented and honestly reported as unorderable: wildcard
suffixes ('1.2.*' - handled upstream as a pinning concern), arbitrary
pre-release spellings other than the normalized set, and anything the
strict pattern below rejects. Unorderable versions never produce a
downgrade/major verdict; they produce a neutral PIN-CHANGED finding.
"""

from __future__ import annotations

import re
from typing import Optional

# Full pattern used for parsing; deliberately strict.
_PARSE_RE = re.compile(
    r"^v?"
    r"(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?:(?P<pre_l>a|b|rc)(?P<pre_n>\d+))?"
    r"(?:\.post(?P<post>\d+))?"
    r"(?:\.dev(?P<dev>\d+))?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$",
    re.IGNORECASE,
)

_PRE_RANK = {"a": 0, "b": 1, "rc": 2}

# Longest first so 'preview' is handled before 'pre'.
_ALIASES = (
    ("alpha", "a"),
    ("beta", "b"),
    ("preview", "rc"),
    ("pre", "rc"),
)


def parse_version(text: Optional[str]) -> Optional[dict]:
    """Parse a PEP 440 version subset. Returns None when unorderable."""
    if not text:
        return None
    s = text.strip().lower()
    if not s or re.search(r"\s", s):
        return None  # internal whitespace: never a bare version
    if "+" in s:
        s = s.split("+", 1)[0]  # local segment: ignored for ordering
    for old, new in _ALIASES:
        s = s.replace(old, new)
    # '1.0c1' is legacy PEP 440 spelling of '1.0rc1'; the c follows
    # release digits directly, while the c in 'rc' follows a letter.
    s = re.sub(r"(?<![a-z])c", "rc", s)
    m = _PARSE_RE.match(s)
    if not m:
        return None
    release = tuple(int(part) for part in m.group("release").split("."))
    pre = None
    if m.group("pre_l"):
        pre = (_PRE_RANK[m.group("pre_l")], int(m.group("pre_n") or 0))
    return {
        "epoch": int(m.group("epoch") or 0),
        "release": release,
        "pre": pre,
        "post": int(m.group("post")) if m.group("post") is not None else None,
        "dev": int(m.group("dev")) if m.group("dev") is not None else None,
    }


def _pre_key(v: dict) -> tuple:
    """Order of the pre-release slot: dev-only < pre < final."""
    if v["pre"] is not None:
        return (0, v["pre"][0], v["pre"][1])
    if v["dev"] is not None and v["post"] is None:
        return (-1, 0, v["dev"])
    return (1, 0, 0)


def _post_key(v: dict) -> tuple:
    return (0, 0) if v["post"] is None else (1, v["post"])


def _dev_key(v: dict) -> tuple:
    return (0, v["dev"]) if v["dev"] is not None else (1, 0)


def _cmp_release(r1: tuple, r2: tuple) -> int:
    """Compare release tuples padded with zeros (1.0 == 1.0.0)."""
    n = max(len(r1), len(r2))
    a = r1 + (0,) * (n - len(r1))
    b = r2 + (0,) * (n - len(r2))
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def order(v1: Optional[dict], v2: Optional[dict]) -> Optional[int]:
    """-1 when v1 < v2, 0 equal, 1 greater, None when unorderable."""
    if v1 is None or v2 is None:
        return None
    if v1["epoch"] != v2["epoch"]:
        return -1 if v1["epoch"] < v2["epoch"] else 1
    r = _cmp_release(v1["release"], v2["release"])
    if r:
        return r
    for key in (_pre_key, _post_key, _dev_key):
        k1, k2 = key(v1), key(v2)
        if k1 != k2:
            return -1 if k1 < k2 else 1
    return 0


def bump_kind(v1: Optional[dict], v2: Optional[dict]) -> Optional[str]:
    """Classify old->new as major/minor/patch/prerelease, None unorderable."""
    if v1 is None or v2 is None:
        return None
    if v1["epoch"] != v2["epoch"]:
        return "major"
    r = _cmp_release(v1["release"], v2["release"])
    if r:
        n = max(len(v1["release"]), len(v2["release"]))
        a = v1["release"] + (0,) * (n - len(v1["release"]))
        b = v2["release"] + (0,) * (n - len(v2["release"]))
        for i in range(n):
            if a[i] != b[i]:
                return ("major", "minor", "patch")[min(i, 2)]
    return "prerelease"
