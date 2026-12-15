# Contributing to pipcustoms

## Ground rules

- Deterministic only: every rule must be reproducible offline with no
  network. No heuristics that invent severities from vibes.
- Evidence over verdicts: a new rule must cite file + line + excerpt.
- Escape untrusted text in every rendering path (Markdown escapes via
  html.escape; JSON stays data).
- No new runtime dependencies, ever. Dev tools (pytest) are fine.

## Adding a rule

1. Add the id/severity/scope/summary tuple to REGISTRY in
   `pipcustoms/rules.py` (keep severity discipline: block = install-source
   or integrity threat; warn = needs review; info = context).
2. Implement the check; emit evidence with the `add()` helper so
   dedupe/capping applies.
3. Tests: rule fires, rule does NOT fire on near-miss input, evidence
   excerpt is capped.
4. Update `references/rules.md` (tests/test_registry.py enforces
   registry consistency: ids unique, severities valid, count matches).
5. Update CHANGELOG.md under an Unreleased heading.

## Before opening a PR

```bash
python -m pytest          # all green
python -m pipcustoms rules
python -m pipcustoms inspect examples/agent-edit-before.txt examples/agent-edit-after.txt
```

Keep pull requests single-purpose; the rule book changes are versioned as
minor bumps (new capability), severity changes as major.
