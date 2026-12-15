# pipcustoms - design document

Status: implemented as described (v1.0.0). This file records the Phase 2
design decisions and why they were made.

## 1. Problem

AI coding agents edit dependency manifests constantly, and dependency
edits are the quietest dangerous change a repository can receive:

- Package hallucination ("slopsquatting") is a documented supply-chain
  attack: agents invent plausible package names, attackers register them
  (Cloud Security Alliance research note, 2026; Trend Micro white paper
  on slopsquatting; Endor Labs write-ups).
- Human reviewers read dependency diffs without tooling that rates
  severity; GitHub documents dependency review as a first-class PR
  workflow because added/removed/redirected packages slip past eyeballs.
- Existing diff tools (depdiff, lockdiff, requirements-diff forks) print
  what changed but do not rate it, do not defend against hostile manifest
  content, and are not packaged for agent workflows.

## 2. Product definition

- **Name**: pipcustoms (GitHub name search: no collisions at design time).
- **Users**: developers reviewing agent-generated dependency edits;
  maintainers triaging dependency PRs offline; AI agents that must gate
  their own dependency proposals with human consent.
- **Trigger**: any dependency-review / requirements-audit / pre-install
  check request.
- **Core loop**: keep old manifest -> run inspect -> read verdict ->
  human decides -> (optional) pip-audit after approval.
- **USP**: offline + stdlib-only + untrusted-input protocol + evidence
  line numbers + CLEAR/FLAGGED/DENIED verdict with exit codes.

## 3. Inputs / outputs

- Inputs: two manifests (inspect) or one (audit); `-` = stdin; format
  auto-detected (`.toml` / leading `[` -> pyproject, else requirements).
- Outputs: console summary, `--json` (schema `pipcustoms/v1`), `--report`
  Markdown brief. Every finding: rule id, severity, neutral message,
  evidence list `{file, line, excerpt(<=160 chars, control-stripped)}`,
  optional old/new renderings and a hint.

## 4. Architecture (9 modules, stdlib only)

```
manifest.py   Entry / Option / Issue / Manifest dataclasses; PEP 503 names
pep440.py     documented PEP 440 subset: epoch, release, a/b/rc, post,
              dev, v-prefix, legacy c/alpha/beta/preview aliases; honest
              None for anything unorderable (wildcards, junk)
reqparse.py   requirements parser: continuations, comments, global option
              table, --option=value form, inline/standalone --hash, URL
              and VCS forms, editable #egg, specifier validation; never
              follows -r/-c; every failure becomes an Issue
pyproj.py     pyproject.toml via stdlib tomllib; [project].dependencies
              + optional-dependencies; TOML errors -> clean ToolError
rules.py      the rule book: 42 rules in 4 scopes; findings carry
              evidence; finalize() dedupes/sorts, report layer caps
engine.py     load (size caps, sha256, strict UTF-8), inspect/audit
              orchestration, verdict decision, report file guards
report.py     JSON (ensure_ascii), Markdown (html.escape everywhere),
              console; cap display but keep complete counts
cli.py        argparse subcommands; error() overridden so usage errors
              exit 3 and can never collide with DENIED (2)
__main__.py   python -m entry point
```

Key data decision: entries are keyed by PEP 503-normalized name; diff
uses last-occurrence-wins (matches pip behavior) while duplicates inside
a file surface as findings.

## 5. Verdict and exit codes

- verdict = DENIED if any block, FLAGGED if any warn, else CLEAR.
- exit codes 0/1/2/3 (usage errors are 3, never 2 - deliberate
  argparse override, regression-tested).
- The verdict is advisory; enforcement belongs to humans/CI.

## 6. Failure scenarios handled

missing/unreadable file, oversized file (default 2 MiB cap), stdin
overrun, invalid UTF-8 (flagged lossy decode), invalid TOML (clean exit
3), unparseable lines (UNPARSED findings, both modes), lines too long,
line-count cap, duplicate entries, unorderable versions, report-write
guards (no clobber, no input overwrite, missing parent).

## 7. Testing strategy

166 tests in 7 files: parser (34), PEP 440 subset (26), rules (30+),
CLI end-to-end (22), adversarial (30+), registry consistency (4),
conftest helpers. CI runs
pytest on 3.11/3.12 + selfcheck + demo. Skill-foundry preflight (24
checks) passed 24/24 before publication. Adversarial coverage listed in
docs/THREAT-MODEL.md.
