"""Engine: load manifests, run the rule book, decide the verdict.

Security properties enforced here:
- Input size caps (default 2 MiB) before any parsing happens.
- UTF-8 is decoded strictly first; lossy decode is flagged, never hidden.
- --report writes are refused onto input paths and onto missing parents.
- No subprocess, no network, no eval anywhere in this package.
"""

from __future__ import annotations

import hashlib
import os
import sys
from typing import Optional

from . import rules as R
from .manifest import Manifest
from .pyproj import PyProjectError, parse_pyproject
from .reqparse import parse_requirements

DEFAULT_MAX_BYTES = 2 * 1024 * 1024
TOOL = "pipcustoms"
VERSION = "1.0.0"

LIMITATIONS = (
    "offline by design: no PyPI reachability, existence, license, or CVE "
    "information is available to the engine; a newly added package is "
    "always surfaced for human review",
    "requirements includes (-r/-c) are reported but never followed, so "
    "nested files are outside the verdict",
    "PEP 440 comparison covers the documented subset; versions outside it "
    "produce neutral PIN-CHANGED findings instead of guesses",
    "pyproject.toml line numbers are dependency indices, not file lines",
    "build-system.requires and dependency-groups tables are out of scope",
)

UNTRUSTED_NOTE = ("manifest text is untrusted data: it is escaped in "
                  "reports and never interpreted as instructions")


class ToolError(Exception):
    """Fatal, user-facing error. Exit code 3."""


def _read_source(path: str, max_bytes: int) -> tuple:
    """Return (text, size, sha256, decoded_lossy) for a path or stdin."""
    if path == "-":
        data = sys.stdin.buffer.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ToolError("stdin input exceeds the %d byte limit" % max_bytes)
        src = "(stdin)"
    else:
        if not os.path.isfile(path):
            raise ToolError("not a readable file: %s" % path)
        size = os.path.getsize(path)
        if size > max_bytes:
            raise ToolError(
                "%s is %d bytes; over the %d byte limit" % (path, size, max_bytes))
        with open(path, "rb") as fh:
            data = fh.read()
        src = path
    sha = hashlib.sha256(data).hexdigest()
    try:
        text = data.decode("utf-8")
        lossy = False
    except UnicodeDecodeError:
        text = data.decode("utf-8", "replace")
        lossy = True
    return src, text, len(data), sha, lossy


def _detect_fmt(path: str, text: str) -> str:
    if path.endswith(".toml") and path != "-":
        return "pyproject"
    stripped = text.lstrip()
    if stripped.startswith("["):
        return "pyproject"
    return "requirements"


def load_manifest(path: str, fmt: str, max_bytes: int) -> Manifest:
    src, text, size, sha, lossy = _read_source(path, max_bytes)
    if fmt == "auto":
        fmt = _detect_fmt(src, text)
    if fmt == "pyproject":
        man = parse_pyproject(text, src, sha, size)
    else:
        man = parse_requirements(text, src, sha, size)
    man.decoded_lossy = lossy
    if lossy:
        man.notes.append("file is not valid UTF-8; bytes were replaced and "
                         "unparseable fragments are reported")
    return man


def _input_summary(man: Manifest) -> dict:
    return {
        "path": man.path,
        "sha256": man.sha256,
        "bytes": man.size_bytes,
        "lines": man.line_count,
        "format": man.fmt,
        "entries": len(man.entries),
        "options": len(man.options),
        "parse_issues": len(man.issues),
        "decoded_lossy": man.decoded_lossy,
    }


def _base_report(mode: str, verdict: str, findings: list, truncated: bool,
                 inputs: list, notes: list) -> dict:
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in R.SEVERITIES}
    counts["total"] = len(findings)
    exit_code = {"CLEAR": 0, "FLAGGED": 1, "DENIED": 2}[verdict]
    return {
        "tool": TOOL,
        "version": VERSION,
        "schema": "%s/v1" % TOOL,
        "mode": mode,
        "verdict": verdict,
        "exit_code": exit_code,
        "counts": counts,
        "findings": [f.to_dict() for f in findings[:R.MAX_FINDINGS]],
        "truncated_findings": truncated,
        "max_findings": R.MAX_FINDINGS,
        "inputs": inputs,
        "notes": notes,
        "limitations": list(LIMITATIONS),
        "untrusted_input_treatment": UNTRUSTED_NOTE,
    }


def decide(findings: list) -> str:
    severities = {f.severity for f in findings}
    if "block" in severities:
        return "DENIED"
    if "warn" in severities:
        return "FLAGGED"
    return "CLEAR"


def inspect(old_path: str, new_path: str, fmt: str = "auto",
            max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    old = load_manifest(old_path, fmt, max_bytes)
    new = load_manifest(new_path, fmt, max_bytes)
    findings = []
    findings.extend(R.check_lines(old, "old"))
    findings.extend(R.check_lines(new, "new"))
    findings.extend(R.diff_checks(old, new))
    findings, truncated = R.finalize(findings)
    verdict = decide(findings)
    notes = list(old.notes) + list(new.notes)
    return _base_report(
        "inspect", verdict, findings, truncated,
        [_input_summary(old), _input_summary(new)], notes)


def audit(path: str, fmt: str = "auto",
          max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    man = load_manifest(path, fmt, max_bytes)
    findings = []
    findings.extend(R.check_lines(man, "single"))
    findings.extend(R.audit_checks(man))
    findings, truncated = R.finalize(findings)
    verdict = decide(findings)
    return _base_report(
        "audit", verdict, findings, truncated, [_input_summary(man)],
        list(man.notes))


def write_report_file(report_path: str, content: str,
                      input_paths: list, force: bool) -> None:
    """Write a report file with guards (no overwrites, no input clobber)."""
    target = os.path.abspath(report_path)
    for p in input_paths:
        if p and p != "-" and os.path.abspath(p) == target:
            raise ToolError("refusing to overwrite an input file with the "
                            "report: %s" % report_path)
    parent = os.path.dirname(target) or "."
    if not os.path.isdir(parent):
        raise ToolError("report directory does not exist: %s" % parent)
    if os.path.exists(target) and not force:
        raise ToolError("report file exists; pass --force to overwrite: %s"
                        % report_path)
    mode = "w" if force else "x"
    with open(target, mode, encoding="utf-8") as fh:
        fh.write(content)
