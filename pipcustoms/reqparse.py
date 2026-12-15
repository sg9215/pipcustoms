"""Parser for requirements.txt / constraints.txt style manifests.

Deliberately narrow PEP 508 subset, parsed - never executed. Lines the
parser cannot understand become Issues (reported as findings), not
crashes and not silent skips. Includes are NOT followed: a manifest
that references other files (-r / -c) is reported as such instead of
opening those files, so a manifest can never make pipcustoms read
arbitrary paths.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple

from .manifest import Entry, Issue, Manifest, Option, normalize_name

MAX_LINES = 20000
MAX_LOGICAL_LEN = 4096
MAX_HASHES_PER_ENTRY = 64

_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_NAME_CAPTURE = r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
_URL_FORM_RE = re.compile(r"^%s\s*(\[[^\]]*\])?\s*@(.+)$" % _NAME_CAPTURE)
_REQ_RE = re.compile(r"^%s\s*(\[[^\]]*\])?\s*(.*)$" % _NAME_CAPTURE, re.DOTALL)
_SPEC_ONE_RE = re.compile(r"^(===|==|!=|<=|>=|~=|<|>|=)\s*(.+)$")
# A version token must start alnum/wildcard/epoch; this rejects the
# single-'=' backtracking artifact ('pkg==' must be an Issue).
_VERSION_OK_RE = re.compile(r"^[A-Za-z0-9*!][A-Za-z0-9.*!+_-]*$")
_HASH_RE = re.compile(r"--hash=(\S+)")
_VCS_RE = re.compile(r"^(git|hg|svn|bzr)\+", re.IGNORECASE)
_LOCAL_SCHEMES = ("file:", "file://")

# Option name -> (kind, takes_value). Anything not listed becomes
# kind='unknown' and is reported as a block-severity finding.
_OPT_TABLE = {
    "-i": ("index-url", True),
    "--index-url": ("index-url", True),
    "--extra-index-url": ("extra-index-url", True),
    "--trusted-host": ("trusted-host", True),
    "-f": ("find-links", True),
    "--find-links": ("find-links", True),
    "-e": ("editable", True),
    "--editable": ("editable", True),
    "-r": ("include", True),
    "--requirement": ("include", True),
    "-c": ("constraint", True),
    "--constraint": ("constraint", True),
    "--require-hashes": ("require-hashes", False),
    "--no-binary": ("no-binary", True),
    "--only-binary": ("only-binary", True),
    "--hash": ("hash", True),
}

_EGG_RE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")


def strip_comment(line: str) -> Tuple[str, bool]:
    """Remove a trailing comment (' #' rule) or detect full-line comments."""
    stripped = line.strip()
    if stripped.startswith("#"):
        return "", True
    idx = 0
    while True:
        idx = line.find("#", idx)
        if idx == -1:
            return line.rstrip(), False
        if idx > 0 and line[idx - 1] in (" ", "\t"):
            return line[:idx].rstrip(), False
        idx += 1


def _clip(text: str, limit: int = 160) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _strip_control(text: str) -> str:
    """Remove control characters from evidence text (keep tab/newline)."""
    out = []
    for ch in text:
        if ord(ch) < 32 and ch not in ("\t", "\n"):
            continue
        out.append(ch)
    return "".join(out)


def parse_requirement_line(
    text: str, line_no: int, raw: str, group: str, editable: bool = False
) -> Tuple[Optional[Entry], Optional[Issue]]:
    """Parse one PEP 508 requirement line into an Entry (or an Issue)."""
    hashes = tuple(_HASH_RE.findall(text))
    if hashes:
        text = _HASH_RE.sub("", text).strip()
    if not text:
        return None, Issue(line_no, _clip(_strip_control(raw)), "empty requirement line")

    marker = None
    if ";" in text:
        text, _, marker = text.partition(";")
        text = text.strip()
        marker = marker.strip() or None

    m = _URL_FORM_RE.match(text)
    url = None
    vcs = None
    local_path = False
    if m:
        name, extras_part, rest = m.group(1), m.group(2), m.group(3).strip()
        url = rest
        if _VCS_RE.match(url):
            vcs = _VCS_RE.match(url).group(1).lower()
        elif url.startswith(_LOCAL_SCHEMES):
            local_path = True
        specs: tuple = ()
        if " " in url:
            return None, Issue(
                line_no, _clip(_strip_control(raw)), "unexpected text after URL"
            )
        if extras_part:
            extras = tuple(
                e.strip() for e in extras_part[1:-1].split(",") if e.strip()
            )
        else:
            extras = ()
    else:
        m = _REQ_RE.match(text)
        if not m or not _NAME_RE.match(m.group(1)):
            return None, Issue(
                line_no, _clip(_strip_control(raw)), "not a valid PEP 508 requirement"
            )
        name = m.group(1)
        extras_part = m.group(2)
        rest = (m.group(3) or "").strip()
        if extras_part:
            extras = tuple(
                e.strip() for e in extras_part[1:-1].split(",") if e.strip()
            )
        else:
            extras = ()
        if rest.startswith("(") and rest.endswith(")"):
            rest = rest[1:-1].strip()
        specs = ()
        if rest:
            parts = [p.strip() for p in rest.split(",") if p.strip()]
            parsed_specs = []
            for part in parts:
                sm = _SPEC_ONE_RE.match(part)
                if not sm:
                    return None, Issue(
                        line_no,
                        _clip(_strip_control(raw)),
                        "invalid version specifier: %r" % _clip(part, 40),
                    )
                op, ver = sm.group(1), sm.group(2).strip()
                if op == "=":
                    op = "=="  # legacy single-equals spelling
                if not _VERSION_OK_RE.match(ver):
                    return None, Issue(
                        line_no,
                        _clip(_strip_control(raw)),
                        "invalid version: %r" % _clip(ver, 40),
                    )
                parsed_specs.append((op, ver))
            specs = tuple(parsed_specs)

    if url:
        if _VCS_RE.match(url):
            vcs = _VCS_RE.match(url).group(1).lower()
        elif url.startswith(_LOCAL_SCHEMES):
            local_path = True
        else:
            local_path = not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url)

    return (
        Entry(
            name_raw=name,
            name_norm=normalize_name(name),
            extras=extras,
            specs=specs,
            url=url,
            vcs=vcs,
            editable=editable,
            local_path=local_path,
            marker=marker,
            hashes=hashes[:MAX_HASHES_PER_ENTRY],
            group=group,
            line=line_no,
            raw=_clip(_strip_control(raw)),
        ),
        None,
    )


def parse_requirements(text: str, path: str, sha256: str, size_bytes: int) -> Manifest:
    """Parse a requirements-style manifest. Never raises on content."""
    man = Manifest(fmt="requirements", sha256=sha256, size_bytes=size_bytes, path=path)
    physical = text.splitlines()
    man.line_count = len(physical)
    if len(physical) > MAX_LINES:
        man.notes.append(
            "file has %d lines; parsed only the first %d" % (len(physical), MAX_LINES)
        )
        physical = physical[:MAX_LINES]

    i = 0
    last_entry = None
    while i < len(physical):
        start = i
        logical = physical[i]
        i += 1
        # backslash continuations
        while logical.rstrip().endswith("\\") and i < len(physical):
            logical = logical.rstrip()[:-1] + " " + physical[i]
            i += 1
        line_no = start + 1
        if len(logical) > MAX_LOGICAL_LEN:
            man.issues.append(
                Issue(line_no, _clip(_strip_control(logical)), "logical line too long")
            )
            continue
        if logical.strip():
            man.scan_lines.append((line_no, logical))

        body, was_comment = strip_comment(logical)
        if was_comment or not body.strip():
            continue

        if body.lstrip().startswith("-"):
            _parse_option(man, body, line_no, logical, last_entry)
            continue

        entry, issue = parse_requirement_line(
            body.strip(), line_no, logical, group="requirements"
        )
        if issue:
            man.issues.append(issue)
        elif entry is not None:
            man.entries.append(entry)
            last_entry = entry
    return man


def _parse_option(
    man: Manifest, body: str, line_no: int, logical: str, last_entry: Optional[Entry]
) -> None:
    stripped = body.strip()
    tokens = stripped.split(None, 1)
    name = tokens[0]
    rest = tokens[1].strip() if len(tokens) > 1 else ""
    # support the '--option=value' spelling
    if name not in _OPT_TABLE and "=" in name:
        candidate, _, embedded = name.partition("=")
        if candidate in _OPT_TABLE and _OPT_TABLE[candidate][1]:
            name = candidate
            rest = (embedded + (" " + rest if rest else "")).strip()
    kind, takes_value = _OPT_TABLE.get(name, ("unknown", True))
    opt = Option(name=name, kind=kind, value=rest or None, line=line_no,
                 raw=_clip(_strip_control(logical)))
    man.options.append(opt)

    if kind == "unknown":
        return  # rules layer turns this into a block-severity finding

    if takes_value and not rest:
        man.issues.append(
            Issue(line_no, _clip(_strip_control(logical)), "option %s missing value" % name)
        )
        return

    if kind == "hash":
        value = rest.split("=", 1)[-1] if "=" in rest else rest
        if last_entry is None:
            man.issues.append(
                Issue(line_no, _clip(_strip_control(logical)), "--hash with no preceding requirement")
            )
        elif len(last_entry.hashes) >= MAX_HASHES_PER_ENTRY:
            man.issues.append(
                Issue(line_no, _clip(_strip_control(logical)), "too many --hash values")
            )
        else:
            last_entry.hashes = last_entry.hashes + (value,)
        return

    if kind == "editable":
        egg = _EGG_RE.search(rest)
        if egg:
            vcs_m = _VCS_RE.match(rest)
            entry = Entry(
                name_raw=egg.group(1),
                name_norm=normalize_name(egg.group(1)),
                specs=(),
                url=rest,
                vcs=vcs_m.group(1).lower() if vcs_m else None,
                editable=True,
                local_path=rest.startswith(_LOCAL_SCHEMES) or "://" not in rest,
                group="requirements",
                line=line_no,
                raw=_clip(_strip_control(logical)),
            )
            man.entries.append(entry)
        else:
            man.notes.append(
                "line %d: editable path reference without #egg=; treated as "
                "option evidence only" % line_no
            )
