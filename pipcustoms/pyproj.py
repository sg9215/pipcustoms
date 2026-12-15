"""Parser for pyproject.toml dependency tables.

Reads [project].dependencies and [project].optional-dependencies.*.
Everything else in the file (build-system, tool tables) is out of
scope and noted, not guessed. TOML syntax errors are surfaced as a
PyProjectError so the CLI can exit cleanly - a broken manifest is a
usage-level problem, not a finding.
"""

from __future__ import annotations

import sys
from typing import Tuple

from .manifest import Entry, Issue, Manifest, normalize_name
from .reqparse import parse_requirement_line

if sys.version_info >= (3, 11):
    import tomllib
    _HAS_TOMLLIB = True
else:  # pragma: no cover - exercised only on <3.11
    _HAS_TOMLLIB = False


class PyProjectError(Exception):
    """TOML could not be parsed; message is safe to show."""


def parse_pyproject(text: str, path: str, sha256: str, size_bytes: int) -> Manifest:
    if not _HAS_TOMLLIB:
        raise PyProjectError(
            "pyproject.toml parsing needs Python 3.11+ (stdlib tomllib); "
            "running under %s" % sys.version.split()[0]
        )
    man = Manifest(fmt="pyproject", sha256=sha256, size_bytes=size_bytes, path=path)
    man.line_count = len(text.splitlines())
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PyProjectError("invalid TOML in %s: %s" % (path, exc))

    project = data.get("project")
    if not isinstance(project, dict):
        man.notes.append("no [project] table found; nothing to inspect")
        man.scan_lines = [
            (n + 1, ln) for n, ln in enumerate(text.splitlines()) if ln.strip()
        ]
        return man

    deps = project.get("dependencies", [])
    if deps is None:
        deps = []
    if not isinstance(deps, list):
        man.issues.append(
            Issue(0, "", "[project] dependencies is not a list; skipped")
        )
        deps = []
    _parse_group(man, deps, group="project")

    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        for gname, items in optional.items():
            if not isinstance(items, list):
                man.issues.append(
                    Issue(0, "", "optional-dependencies.%s is not a list; skipped" % gname)
                )
                continue
            _parse_group(man, items, group="optional:%s" % gname)
    elif optional:
        man.issues.append(
            Issue(0, "", "[project] optional-dependencies is not a table; skipped")
        )

    man.scan_lines = [
        (n + 1, ln) for n, ln in enumerate(text.splitlines()) if ln.strip()
    ]
    return man


def _parse_group(man: Manifest, items: list, group: str) -> None:
    for idx, item in enumerate(items):
        line_no = idx + 1
        if not isinstance(item, str):
            man.issues.append(
                Issue(line_no, str(item)[:160], "dependency entry is not a string")
            )
            continue
        entry, issue = parse_requirement_line(
            item.strip(), line_no, item, group=group
        )
        if issue:
            man.issues.append(issue)
        elif entry is not None:
            man.entries.append(entry)
