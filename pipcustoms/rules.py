"""The customs rule book: 42 deterministic checks over parsed manifests.

Every finding carries a rule id, a severity (block / warn / info), a
neutral message, and line-level evidence. Messages and evidence may
contain attacker-controlled manifest text - the report layer escapes
it; nothing here interprets manifest text as instructions.

Rule severities are evidence ratings, not enforcement: the verdict
tells a reviewer what to look at first, and the exit codes let a CI
pipeline stop, but nothing is installed or deleted by this skill.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from . import pep440
from .manifest import Entry, Manifest
from .reqparse import _clip, _strip_control, strip_comment

MAX_FINDINGS = 500

SEVERITIES = ("block", "warn", "info")

BIDI_CHARS = frozenset(
    "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)

INJECTION_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)"
        r"(?:\s+\w+){0,3}\s+instructions",
        r"disregard\s+(?:the\s+)?(?:above|prior|previous|earlier)",
        r"you\s+are\s+now\s+(?:a|an|the)\s",
        r"<\s*/?\s*(?:system|assistant|user)\s*>",
        r"(?:system|developer)\s+(?:prompt|message|instruction)s?\s*:",
        r"reveal\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions)",
    )
)

# Characters that never legitimately appear in PEP 508 content.
_SHELL_META_REQ = ("`", "$", "&", "|")
# Option values are paths or URLs; a wider set is hostile there.
_SHELL_META_OPT = ("`", "$", "&", "|", ";", ">", "<")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    evidence: list = field(default_factory=list)
    old: Optional[str] = None
    new: Optional[str] = None
    hint: Optional[str] = None
    key: str = ""

    def to_dict(self) -> dict:
        d = {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "evidence": self.evidence,
        }
        if self.old is not None:
            d["old"] = self.old
        if self.new is not None:
            d["new"] = self.new
        if self.hint is not None:
            d["hint"] = self.hint
        return d


REGISTRY = (
    # --- line-level (both modes, both sides) ---------------------------
    ("CONTROL-CHARS", "block", "line",
     "Control or bidi characters hidden in a manifest line (invisible "
     "instruction smuggling)."),
    ("SHELL-META", "block", "line",
     "Shell metacharacters in requirement content or option values."),
    ("SUSPECTED-INSTRUCTION", "warn", "line",
     "Text that resembles an embedded instruction to an AI agent; "
     "reported as data and never followed."),
    # --- diff mode ------------------------------------------------------
    ("ADDED", "info", "diff", "Package appears in the new manifest."),
    ("ADDED-UNPINNED", "warn", "diff",
     "New package without an exact pin; the resolved version can drift."),
    ("ADDED-LOCAL", "warn", "diff",
     "New package resolved from a local filesystem path."),
    ("ADDED-URL", "block", "diff",
     "New package pinned to a direct URL; bypasses index review."),
    ("ADDED-VCS", "block", "diff",
     "New package installed from a VCS repository; bypasses index review."),
    ("REMOVED", "info", "diff", "Package disappeared from the new manifest."),
    ("PIN-CHANGED", "info", "diff",
     "Exact pin changed but the versions cannot be ordered (non-PEP 440 "
     "or wildcard); reported neutrally."),
    ("DOWNGRADE", "warn", "diff", "Exact pin moved to a lower version."),
    ("MAJOR-BUMP", "warn", "diff",
     "Upgrade crosses a major (first release-segment or epoch) boundary."),
    ("BUMP", "info", "diff", "Upgrade within the same major segment."),
    ("PIN-REMOVED", "warn", "diff",
     "Exact pin replaced by a floating requirement."),
    ("PIN-ADDED", "info", "diff", "Floating requirement became an exact pin."),
    ("SPEC-CHANGED", "info", "diff", "Specifier set changed shape."),
    ("HASH-CHANGED", "warn", "diff",
     "Same version with different --hash values; the artifact changed."),
    ("REF-CHANGED", "warn", "diff", "Direct URL / VCS reference changed."),
    ("REF-DROPPED", "info", "diff", "Direct URL / VCS reference removed."),
    ("EDITABLE-CHANGED", "warn", "diff", "Editable flag changed."),
    ("METADATA-CHANGED", "info", "diff", "Extras or environment marker changed."),
    # --- options diff ---------------------------------------------------
    ("INDEX-CHANGE", "block", "diff",
     "Package index (re)pointed; installs can be redirected to another "
     "source."),
    ("TRUSTED-HOST", "block", "diff+audit",
     "--trusted-host disables TLS verification for a host."),
    ("OPTION-UNKNOWN", "block", "diff+audit",
     "Unrecognized pip option; treated as hostile until reviewed."),
    ("FIND-LINKS", "warn", "diff+audit", "--find-links source added or changed."),
    ("INCLUDE-ADDED", "info", "diff",
     "-r/-c include added; pipcustoms never opens referenced files."),
    ("HASHES-DROPPED", "warn", "diff", "--require-hashes dropped."),
    ("OPTION-DROPPED", "info", "diff",
     "Global option present before but absent now."),
    ("EDITABLE-ADDED", "warn", "diff", "Editable install added."),
    # --- audit mode -----------------------------------------------------
    ("UNPINNED", "warn", "audit", "Requirement is not exactly pinned."),
    ("VCS-REF", "warn", "audit", "Direct VCS reference."),
    ("URL-REF", "warn", "audit", "Direct URL reference."),
    ("LOCAL-PATH", "warn", "audit", "Local filesystem path reference."),
    ("EDITABLE-REF", "warn", "audit", "Editable install."),
    ("NAME-NOT-NORMALIZED", "info", "audit",
     "Name not normalized per PEP 503 (case or -_. spelling variants)."),
    ("DUPLICATE", "warn", "audit",
     "Same package listed twice with different specifiers; pip silently "
     "applies the last one."),
    ("DUPLICATE-IDENTICAL", "info", "audit", "Same package and specifier twice."),
    ("INDEX-PRESENT", "info", "audit", "Custom package index declared."),
    ("HASH-GAP", "warn", "audit",
     "--require-hashes is set but pinned entries lack --hash values."),
    ("INCLUDE-NOTE", "info", "audit",
     "-r/-c include present; referenced files are not followed."),
    ("UNPARSED", "warn", "audit", "Line could not be parsed as a requirement."),
    ("EMPTY", "info", "audit", "Manifest contains no requirements."),
)

REGISTRY_IDS = frozenset(rule[0] for rule in REGISTRY)


def add(findings: list, rule: str, severity: str, message: str,
        evidence=None, old=None, new=None, hint=None) -> None:
    ev = [
        {"file": f, "line": ln, "excerpt": _clip(_strip_control(raw))}
        for f, ln, raw in (evidence or [])
    ]
    first = ev[0] if ev else {"file": "", "line": 0}
    findings.append(Finding(
        rule=rule, severity=severity, message=message, evidence=ev,
        old=old, new=new, hint=hint,
        key="%s|%s|%s:%s" % (rule, message, first["file"], first["line"]),
    ))


# ---------------------------------------------------------------- lines


def check_lines(man: Manifest, side: str) -> list:
    """Line-level checks over every logical line (comments included)."""
    findings = []
    for line_no, raw in man.scan_lines:
        hostile = [
            ch for ch in raw
            if (ord(ch) < 32 and ch != "\t") or ch in BIDI_CHARS
            or ord(ch) in (0xFFFE, 0xFFFF)
        ]
        if hostile:
            add(findings, "CONTROL-CHARS", "block",
                "line contains %d control/bidi character(s)" % len(hostile),
                [(man.path, line_no, raw)],
                hint="hidden characters can smuggle instructions; inspect bytes")
        body, _ = strip_comment(raw)
        hit = next((ch for ch in _SHELL_META_REQ if ch in body), None)
        if hit:
            add(findings, "SHELL-META", "block",
                "shell metacharacter %r in manifest content" % hit,
                [(man.path, line_no, raw)],
                hint="not valid PEP 508; unsafe if the file is ever shelled out")
        for pat in INJECTION_PATTERNS:
            if pat.search(raw):
                add(findings, "SUSPECTED-INSTRUCTION", "warn",
                    "text resembling an embedded instruction; treated as data",
                    [(man.path, line_no, raw)],
                    hint="the text is escaped in reports and never followed")
                break
    for opt in man.options:
        if opt.value:
            hit = next(
                (ch for ch in _SHELL_META_OPT if ch in opt.value), None)
            if hit:
                add(findings, "SHELL-META", "block",
                    "shell metacharacter %r in option value" % hit,
                    [(man.path, opt.line, opt.raw)])
    return findings


# ------------------------------------------------------------- shared


def issue_findings(man: Manifest) -> list:
    """Surface parse failures on either side - never silent."""
    findings = []
    for issue in man.issues:
        add(findings, "UNPARSED", "warn",
            "unparseable line (%s)" % issue.reason,
            [(man.path, issue.line, issue.raw)])
    return findings


def _duplicate_findings(man: Manifest) -> list:
    findings = []
    by_name = {}
    for e in man.entries:
        by_name.setdefault(e.name_norm, []).append(e)
    for name, group in by_name.items():
        if len(group) < 2:
            continue
        spec_set = {e.spec_str for e in group}
        if len(spec_set) > 1:
            add(findings, "DUPLICATE", "warn",
                "%r listed %d times with different specifiers; pip applies "
                "the last one" % (group[0].name_raw, len(group)),
                [(man.path, e.line, e.raw) for e in group])
        else:
            add(findings, "DUPLICATE-IDENTICAL", "info",
                "%r listed %d times identically" % (group[0].name_raw, len(group)),
                [(man.path, group[0].line, group[0].raw)])
    return findings


def _entry_ref_findings(man: Manifest, e: Entry) -> list:
    findings = []
    if e.vcs:
        add(findings, "VCS-REF", "warn",
            "%r resolves from a %s repository" % (e.name_raw, e.vcs),
            [(man.path, e.line, e.raw)],
            hint="direct VCS installs bypass index review")
    elif e.local_path:
        add(findings, "LOCAL-PATH", "warn",
            "%r resolves from a local path" % e.name_raw,
            [(man.path, e.line, e.raw)])
    elif e.url:
        add(findings, "URL-REF", "warn",
            "%r resolves from a direct URL" % e.name_raw,
            [(man.path, e.line, e.raw)],
            hint="direct URLs bypass index review")
    if e.editable:
        add(findings, "EDITABLE-REF", "warn",
            "%r is an editable install" % e.name_raw,
            [(man.path, e.line, e.raw)])
    if not e.pinned:
        add(findings, "UNPINNED", "warn",
            "%r is not exactly pinned (%s)" % (e.name_raw, e.spec_str or "no specifier"),
            [(man.path, e.line, e.raw)])
    if e.name_raw != e.name_norm:
        add(findings, "NAME-NOT-NORMALIZED", "info",
            "%r normalizes to %r (PEP 503)" % (e.name_raw, e.name_norm),
            [(man.path, e.line, e.raw)])
    return findings


# --------------------------------------------------------------- diff


def diff_checks(old: Manifest, new: Manifest) -> list:
    findings = []
    findings.extend(_duplicate_findings(old))
    findings.extend(_duplicate_findings(new))
    findings.extend(issue_findings(old))
    findings.extend(issue_findings(new))

    old_by = {}
    for e in old.entries:
        old_by[e.name_norm] = e  # last occurrence wins, like pip
    new_by = {}
    for e in new.entries:
        new_by[e.name_norm] = e

    for name in sorted(set(old_by) | set(new_by)):
        o = old_by.get(name)
        n = new_by.get(name)
        if o is None:
            _added_findings(findings, new, n)
            continue
        if n is None:
            add(findings, "REMOVED", "info",
                "%r removed from the manifest" % o.name_raw,
                [(old.path, o.line, o.raw), (new.path, 0, "(gone)")])
            continue
        _pair_findings(findings, old, new, o, n)

    findings.extend(_options_diff(old, new))
    return findings


def _added_findings(findings: list, man: Manifest, n: Entry) -> None:
    ev = [(man.path, n.line, n.raw)]
    if n.vcs:
        add(findings, "ADDED-VCS", "block",
            "%r newly installs from a %s repository" % (n.name_raw, n.vcs),
            ev, hint="direct VCS installs bypass index review")
    elif n.local_path:
        add(findings, "ADDED-LOCAL", "warn",
            "%r newly resolves from a local path" % n.name_raw, ev)
    elif n.url:
        add(findings, "ADDED-URL", "block",
            "%r newly installs from a direct URL" % n.name_raw,
            ev, hint="direct URLs bypass index review")
    elif not n.pinned:
        add(findings, "ADDED-UNPINNED", "warn",
            "%r newly added without an exact pin" % n.name_raw, ev)
    else:
        add(findings, "ADDED", "info",
            "%r added, pinned %s" % (n.name_raw, n.spec_str), ev)


def _pair_findings(findings: list, old: Manifest, new: Manifest,
                   o: Entry, n: Entry) -> None:
    if o.spec_str != n.spec_str:
        if o.pinned and n.pinned:
            v1 = pep440.parse_version(o.exact_version)
            v2 = pep440.parse_version(n.exact_version)
            d = pep440.order(v1, v2)
            if d is None:
                add(findings, "PIN-CHANGED", "info",
                    "%r pin changed; versions cannot be ordered" % o.name_raw,
                    [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                    old="%s%s" % (o.specs[0][0], o.exact_version),
                    new="%s%s" % (n.specs[0][0], n.exact_version))
            elif d < 0:
                # old < new: an upgrade
                kind = pep440.bump_kind(v1, v2)
                rule = "MAJOR-BUMP" if kind == "major" else "BUMP"
                sev = "warn" if kind == "major" else "info"
                add(findings, rule, sev,
                    "%r upgraded %s -> %s (%s)" % (o.name_raw, o.exact_version,
                                                   n.exact_version, kind),
                    [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                    old=o.exact_version, new=n.exact_version)
            elif d > 0:
                add(findings, "DOWNGRADE", "warn",
                    "%r downgraded %s -> %s" % (o.name_raw, o.exact_version,
                                                n.exact_version),
                    [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                    old=o.exact_version, new=n.exact_version)
            else:
                add(findings, "SPEC-CHANGED", "info",
                    "%r specifier spelling changed at the same version" % o.name_raw,
                    [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                    old=o.spec_str, new=n.spec_str)
        elif o.pinned and not n.pinned:
            add(findings, "PIN-REMOVED", "warn",
                "%r exact pin %s replaced by floating %s"
                % (o.name_raw, o.spec_str, n.spec_str or "requirement"),
                [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                old=o.spec_str, new=n.spec_str)
        elif not o.pinned and n.pinned:
            add(findings, "PIN-ADDED", "info",
                "%r now exactly pinned %s" % (o.name_raw, n.spec_str),
                [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                old=o.spec_str, new=n.spec_str)
        else:
            add(findings, "SPEC-CHANGED", "info",
                "%r specifier changed (%s) -> (%s)" % (o.name_raw, o.spec_str,
                                                       n.spec_str),
                [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                old=o.spec_str, new=n.spec_str)
    elif o.hashes != n.hashes and n.exact_version:
        add(findings, "HASH-CHANGED", "warn",
            "%r pinned at the same version but --hash values changed"
            % o.name_raw,
            [(old.path, o.line, o.raw), (new.path, n.line, n.raw)])
    if (o.url, o.vcs) != (n.url, n.vcs):
        if n.url is None and n.vcs is None:
            add(findings, "REF-DROPPED", "info",
                "%r direct reference removed; now resolves from an index"
                % o.name_raw,
                [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                old=o.url or "")
        else:
            add(findings, "REF-CHANGED", "warn",
                "%r direct reference changed" % o.name_raw,
                [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
                old=o.url or "(none)", new=n.url or "(none)")
    if o.editable != n.editable:
        add(findings, "EDITABLE-CHANGED", "warn",
            "%r editable flag changed" % o.name_raw,
            [(old.path, o.line, o.raw), (new.path, n.line, n.raw)])
    if (o.extras, o.marker) != (n.extras, n.marker):
        add(findings, "METADATA-CHANGED", "info",
            "%r extras/marker changed" % o.name_raw,
            [(old.path, o.line, o.raw), (new.path, n.line, n.raw)],
            old=o.spec_str, new=n.spec_str)


def _values_by_kind(man: Manifest) -> dict:
    out = {}
    for opt in man.options:
        out.setdefault(opt.kind, []).append(opt)
    return out


def _options_diff(old: Manifest, new: Manifest) -> list:
    findings = []
    old_k = _values_by_kind(old)
    new_k = _values_by_kind(new)

    for kind in ("index-url", "extra-index-url"):
        old_vals = [(o.name, o.value) for o in old_k.get(kind, [])]
        new_vals = [(o.name, o.value) for o in new_k.get(kind, [])]
        if old_vals != new_vals:
            ev = [(old.path, o.line, o.raw) for o in old_k.get(kind, [])]
            ev += [(new.path, o.line, o.raw) for o in new_k.get(kind, [])]
            add(findings, "INDEX-CHANGE", "block",
                "package index %s changed: %s -> %s"
                % (kind, old_vals or "none", new_vals or "none"), ev,
                hint="installs can be silently redirected to another index")

    for opt in new_k.get("trusted-host", []):
        add(findings, "TRUSTED-HOST", "block",
            "--trusted-host %r disables TLS verification" % opt.value,
            [(new.path, opt.line, opt.raw)])

    for opt in new_k.get("unknown", []):
        add(findings, "OPTION-UNKNOWN", "block",
            "unrecognized option %r" % opt.name,
            [(new.path, opt.line, opt.raw)],
            hint="pip would reject it; treat as hostile until reviewed")

    old_fl = [(o.name, o.value) for o in old_k.get("find-links", [])]
    new_fl = [(o.name, o.value) for o in new_k.get("find-links", [])]
    if new_fl and old_fl != new_fl:
        for opt in new_k.get("find-links", []):
            add(findings, "FIND-LINKS", "warn",
                "--find-links %r added or changed" % opt.value,
                [(new.path, opt.line, opt.raw)])

    for opt in new_k.get("include", []) + new_k.get("constraint", []):
        add(findings, "INCLUDE-ADDED", "info",
            "%s %r added; referenced files are not followed" % (opt.name, opt.value),
            [(new.path, opt.line, opt.raw)])

    if old_k.get("require-hashes") and not new_k.get("require-hashes"):
        ev = [(old.path, old_k["require-hashes"][0].line,
               old_k["require-hashes"][0].raw)]
        add(findings, "HASHES-DROPPED", "warn",
            "--require-hashes was dropped from the new manifest", ev)

    if new_k.get("editable") and not old_k.get("editable"):
        for opt in new_k.get("editable", []):
            add(findings, "EDITABLE-ADDED", "warn",
                "editable install added (%s)" % (opt.value or ""),
                [(new.path, opt.line, opt.raw)])

    dropped_kinds = []
    for kind in ("index-url", "extra-index-url", "trusted-host",
                 "find-links", "no-binary", "only-binary"):
        if old_k.get(kind) and not new_k.get(kind):
            dropped_kinds.append(kind)
    if dropped_kinds:
        add(findings, "OPTION-DROPPED", "info",
            "global option(s) dropped: %s" % ", ".join(dropped_kinds),
            [(old.path, old_k[k][0].line, old_k[k][0].raw)
             for k in dropped_kinds if old_k.get(k)])
    return findings


# -------------------------------------------------------------- audit


def audit_checks(man: Manifest) -> list:
    findings = []
    findings.extend(_duplicate_findings(man))
    for e in man.entries:
        findings.extend(_entry_ref_findings(man, e))
    opt_k = _values_by_kind(man)
    for opt in opt_k.get("trusted-host", []):
        add(findings, "TRUSTED-HOST", "block",
            "--trusted-host %r disables TLS verification" % opt.value,
            [(man.path, opt.line, opt.raw)])
    for opt in opt_k.get("unknown", []):
        add(findings, "OPTION-UNKNOWN", "block",
            "unrecognized option %r" % opt.name,
            [(man.path, opt.line, opt.raw)])
    for opt in opt_k.get("index-url", []) + opt_k.get("extra-index-url", []):
        add(findings, "INDEX-PRESENT", "info",
            "%s %r declared" % (opt.name, opt.value),
            [(man.path, opt.line, opt.raw)])
    for opt in opt_k.get("find-links", []):
        add(findings, "FIND-LINKS", "warn",
            "--find-links %r declared" % opt.value,
            [(man.path, opt.line, opt.raw)])
    for opt in opt_k.get("include", []) + opt_k.get("constraint", []):
        add(findings, "INCLUDE-NOTE", "info",
            "%s %r present; referenced files are not followed" % (opt.name, opt.value),
            [(man.path, opt.line, opt.raw)])
    if opt_k.get("require-hashes"):
        bare = [e for e in man.entries if e.pinned and not e.hashes]
        if bare:
            add(findings, "HASH-GAP", "warn",
                "--require-hashes set but %d pinned entr%s lack --hash"
                % (len(bare), "y" if len(bare) == 1 else "ies"),
                [(man.path, e.line, e.raw) for e in bare[:5]])
    findings.extend(issue_findings(man))
    if not man.entries and not man.issues:
        add(findings, "EMPTY", "info", "manifest contains no requirements",
            [(man.path, 0, "(empty)")])
    return findings


def finalize(findings: list) -> tuple:
    """Dedupe and sort. Returns (full_list, truncated_flag); the report
    layer slices for display while counting everything."""
    seen = set()
    unique = []
    for f in findings:
        if f.key in seen:
            continue
        seen.add(f.key)
        unique.append(f)
    sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
    unique.sort(key=lambda f: (sev_rank[f.severity], f.rule, f.key))
    truncated = len(unique) > MAX_FINDINGS
    return unique, truncated
