# Changelog

All notable changes to pipcustoms are documented here. Format follows
Keep a Changelog; versioning follows Semantic Versioning.

## [1.0.0] - 2026-12-15

### Added

- `inspect OLD NEW` diff mode with 18 diff rules: ADDED, ADDED-UNPINNED,
  ADDED-LOCAL, ADDED-VCS (block), ADDED-URL (block), REMOVED, PIN-CHANGED,
  DOWNGRADE, MAJOR-BUMP, BUMP, PIN-REMOVED, PIN-ADDED, SPEC-CHANGED,
  HASH-CHANGED, REF-CHANGED, REF-DROPPED, EDITABLE-CHANGED,
  METADATA-CHANGED.
- `audit MANIFEST` hygiene mode: UNPINNED, VCS-REF, URL-REF, LOCAL-PATH,
  EDITABLE-REF, NAME-NOT-NORMALIZED, DUPLICATE, DUPLICATE-IDENTICAL,
  INDEX-PRESENT, HASH-GAP, INCLUDE-NOTE, UNPARSED, EMPTY.
- Line-level untrusted-input rules (both modes): CONTROL-CHARS (block),
  SHELL-META (block), SUSPECTED-INSTRUCTION (warn).
- Options-diff rules: INDEX-CHANGE (block), TRUSTED-HOST (block),
  OPTION-UNKNOWN (block), FIND-LINKS, INCLUDE-ADDED, HASHES-DROPPED,
  OPTION-DROPPED, EDITABLE-ADDED.
- CLEAR / FLAGGED / DENIED verdicts with exit codes 0/1/2 (usage/IO
  errors always 3).
- `--json` machine report (schema `pipcustoms/v1`), `--report brief.md`
  HTML-escaped Markdown brief, `--max-file-size` cap, `--force`.
- PEP 440 comparison subset with honest unorderable fallback
  (PIN-CHANGED) for wildcards and non-PEP 440 spellings.
- pyproject.toml support via stdlib tomllib (Python 3.11+).
- 162 tests including a 30+ case adversarial suite; regression tests for
  the comparator direction bug fixed before release.
- Agent-skill package: SKILL.md frontmatter, references/rules.md (42
  rules, registry-consistent), references/workflows.md consent flow.
