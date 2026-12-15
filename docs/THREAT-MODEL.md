# pipcustoms - threat model

Scope: the pipcustoms code, its inputs (dependency manifests), and its
outputs (console, JSON, Markdown). Out of scope: pip itself, the
runtimes that install packages, and the agent platform that hosts the
skill.

## 1. Assets to protect

- The reviewing human's attention (no fabricated or hidden findings).
- The agent executing the skill (must not receive executable
  instructions from manifests).
- The filesystem (report writes must not clobber inputs or escape
  intent).
- Confidentiality of manifest contents (never transmitted anywhere).

## 2. Trust boundaries

```
untrusted: manifest bytes (any line: requirement, comment, option value)
     |  parsed only - never evaluated, followed, or executed
     v
pipcustoms engine  -->  findings/evidence  -->  human or CI
                        (escaped rendering)
trusted:   CLI arguments (supplied by the calling user/agent)
```

Manifest text crosses the boundary as DATA. The only strings pipcustoms
treats as instructions are its own CLI arguments; and even those are
only ever passed to argparse and os.path/os.open - never to a shell.

## 3. Attack surface and defenses

| Attack | Defense | Rule |
|---|---|---|
| Prompt injection in comments/requirement text | pattern scan; text kept as escaped evidence; never interpreted | SUSPECTED-INSTRUCTION (warn) |
| Invisible instruction smuggling (ESC, NUL, CR, bidi) | control/bidi scan on every logical line | CONTROL-CHARS (block) |
| Shell out via backticks/$()/&&/\| in content | metachar scan; content invalid PEP 508 anyway | SHELL-META (block) |
| Option injection (unknown pip flags, `--upload-pack`-style) | option allowlist; unknown -> block | OPTION-UNKNOWN (block) |
| Redirect installs to attacker index | index/extra-index diff | INDEX-CHANGE (block) |
| Disable TLS verification | trusted-host anywhere in new | TRUSTED-HOST (block) |
| Bypass index via git/URL cargo | direct-ref detection on add | ADDED-VCS / ADDED-URL (block) |
| Path traversal via -r/-c includes | includes reported, never opened | INCLUDE-ADDED/NOTE (info) |
| Resource exhaustion (huge file, 10k-line list) | 2 MiB default cap, 20k line cap, 4096 logical-line cap, 500-finding display cap with complete counts | engine caps |
| Report clobbering (overwrite source/inputs) | refuses existing report without --force; refuses any input path as report target; parent must exist | engine.write_report_file |
| Data exfiltration  <!-- foundry:ignore threat documentation --> | no network code paths in the package at all (imports audited: argparse/json/re/os/hashlib/html/dataclasses/sys/tomllib/typing only) | design |
| Code execution | no subprocess/eval/exec/py imports anywhere | design |
| Credential leakage in output | findings quote only the caller-supplied file; excerpts capped; JSON is ensure_ascii; error messages single-line | report/engine |

## 4. Residual risks (honest)

- A hostile manifest can still *look* clean to every rule; pipcustoms is
  a triage lens, not a sandbox. It cannot detect a malicious package
  that is real, pinned, and hash-consistent.
- Instruction-shaped text detection is heuristic (six patterns); novel
  phrasings can evade it. This is why CONTROL-CHARS and SHELL-META exist
  as deterministic nets, and why the protocol says: manifest text is
  data, period - regardless of scanning.
- The PEP 440 subset mislabels nothing silently: unorderable versions
  surface as PIN-CHANGED (info), never as a confident downgrade/major.
- `pyproject.toml` scanning is line-granular (whole file scanned for
  line-level rules) but entry-level for requirement rules; build-system
  tables are out of scope.

## 5. Security testing performed

30+ adversarial tests (tests/test_adversarial.py): the five injection
families above, control/bidi/escape/NUL bytes, backtick/$() payloads,
option-value metacharacters, oversized and binary inputs, stdin overrun,
duplicate-execution idempotence, report-clobber refusal, credential-
shaped comments, and two regression tests for a comparator direction
bug found and fixed during development (upgrade 1.26.4 -> 2.1.0 was
momentarily reported as a downgrade).

Tooling limits, stated plainly: static review and pytest verify the
*implementation* of these defenses; neither constitutes proof that the
skill is secure. The zero-dependency, zero-network design is the
primary control.
