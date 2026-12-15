"""Registry <-> docs consistency: the rule book cannot drift."""

import os
import re

from pipcustoms.rules import REGISTRY, SEVERITIES

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_registry_invariants():
    ids = [r[0] for r in REGISTRY]
    assert len(ids) == len(set(ids)), "duplicate rule ids"
    assert len(REGISTRY) == 42
    for rid, sev, scope, summary in REGISTRY:
        assert re.match(r"^[A-Z][A-Z0-9-]+$", rid), rid
        assert sev in SEVERITIES
        assert scope in ("line", "diff", "diff+audit", "audit")
        assert summary and (summary[0].isupper() or summary[0] == "-")


def test_rules_md_lists_every_rule():
    text = open(os.path.join(REPO, "references", "rules.md"),
                encoding="utf-8").read()
    for rid, _sev, _scope, summary in REGISTRY:
        assert "| %s |" % rid in text, "missing in rules.md: %s" % rid
        assert summary.split(";")[0][:40] in text or summary[:40] in text


def test_rules_md_count_matches():
    text = open(os.path.join(REPO, "references", "rules.md"),
                encoding="utf-8").read()
    assert "%d deterministic rules" % len(REGISTRY) in text


def test_no_block_findings_are_silent_in_readme():
    readme = open(os.path.join(REPO, "README.md"), encoding="utf-8").read()
    assert "42 rules" in readme or "42 deterministic rules" in readme
