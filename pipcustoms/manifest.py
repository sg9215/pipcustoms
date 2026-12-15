"""Core data model: manifest entries, global options, parse issues.

Nothing here trusts its inputs. Every string field may contain
attacker-controlled text, so report layers must escape it before
rendering (see report.py). Parsing never executes anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


def normalize_name(name: str) -> str:
    """PEP 503 name normalization: runs of -, _, . collapse to '-'.

    'Foo_Bar' and 'foo-bar' are the same package to pip; diffing must
    use the normalized form or renames hide in plain sight.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


# Comparison operators accepted inside a PEP 508 version specifier.
_SPEC_OPS = ("===", "==", "!=", "<=", ">=", "~=", "<", ">", "=")


@dataclass
class Entry:
    """One dependency requirement resolved out of a manifest."""

    name_raw: str
    name_norm: str
    extras: tuple = ()
    specs: tuple = ()          # ((op, version), ...); version may end with '.*'
    url: Optional[str] = None  # direct URL / VCS reference, if any
    vcs: Optional[str] = None  # 'git' | 'hg' | 'svn' | 'bzr' when detected
    editable: bool = False
    local_path: bool = False   # file: scheme or filesystem path reference
    marker: Optional[str] = None
    hashes: tuple = ()         # --hash values attached to this entry
    group: str = "requirements"
    line: int = 0              # 1-based source line (requirements) or index (pyproject)
    raw: str = ""              # original text, untrusted, for evidence only

    @property
    def pinned(self) -> bool:
        """True when the entry is exactly one '==' spec without wildcard."""
        if len(self.specs) != 1:
            return False
        op, ver = self.specs[0]
        if op not in ("==", "==="):
            return False
        return not ver.endswith(".*")

    @property
    def spec_str(self) -> str:
        """Canonical rendering of the specifier set, '' when none."""
        return ", ".join("%s%s" % (op, ver) for op, ver in self.specs)

    @property
    def exact_version(self) -> Optional[str]:
        """Version of the single '==' spec, else None."""
        if not self.pinned:
            return None
        return self.specs[0][1]


@dataclass
class Option:
    """One global option line (starts with '-') found in a manifest."""

    name: str          # as written, e.g. '--index-url'
    kind: str          # classified key, 'unknown' when unrecognized
    value: Optional[str] = None
    line: int = 0
    raw: str = ""


@dataclass
class Issue:
    """A line that could not be parsed. Never silently skipped."""

    line: int
    raw: str
    reason: str


@dataclass
class Manifest:
    """Parsed view of one dependency manifest."""

    entries: list = field(default_factory=list)
    options: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    scan_lines: list = field(default_factory=list)  # (line_no, raw logical line)
    fmt: str = "requirements"                        # or 'pyproject'
    sha256: str = ""
    size_bytes: int = 0
    line_count: int = 0
    path: str = ""
    decoded_lossy: bool = False                      # non-UTF8 bytes replaced
