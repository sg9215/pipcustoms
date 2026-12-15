# pipcustoms rule book

42 deterministic rules. Severities: **block** -> verdict DENIED,
**warn** -> FLAGGED, **info** -> context only. This file is rendered
from the in-code registry and checked by tests/test_registry.py.

| id | severity | scope | what it reports |
|---|---|---|---|
| CONTROL-CHARS | block | line | Control or bidi characters hidden in a manifest line (invisible instruction smuggling). |
| SHELL-META | block | line | Shell metacharacters in requirement content or option values. |
| SUSPECTED-INSTRUCTION | warn | line | Text that resembles an embedded instruction to an AI agent; reported as data and never followed. |
| ADDED | info | diff | Package appears in the new manifest. |
| ADDED-UNPINNED | warn | diff | New package without an exact pin; the resolved version can drift. |
| ADDED-LOCAL | warn | diff | New package resolved from a local filesystem path. |
| ADDED-URL | block | diff | New package pinned to a direct URL; bypasses index review. |
| ADDED-VCS | block | diff | New package installed from a VCS repository; bypasses index review. |
| REMOVED | info | diff | Package disappeared from the new manifest. |
| PIN-CHANGED | info | diff | Exact pin changed but the versions cannot be ordered (non-PEP 440 or wildcard); reported neutrally. |
| DOWNGRADE | warn | diff | Exact pin moved to a lower version. |
| MAJOR-BUMP | warn | diff | Upgrade crosses a major (first release-segment or epoch) boundary. |
| BUMP | info | diff | Upgrade within the same major segment. |
| PIN-REMOVED | warn | diff | Exact pin replaced by a floating requirement. |
| PIN-ADDED | info | diff | Floating requirement became an exact pin. |
| SPEC-CHANGED | info | diff | Specifier set changed shape. |
| HASH-CHANGED | warn | diff | Same version with different --hash values; the artifact changed. |
| REF-CHANGED | warn | diff | Direct URL / VCS reference changed. |
| REF-DROPPED | info | diff | Direct URL / VCS reference removed. |
| EDITABLE-CHANGED | warn | diff | Editable flag changed. |
| METADATA-CHANGED | info | diff | Extras or environment marker changed. |
| INDEX-CHANGE | block | diff | Package index (re)pointed; installs can be redirected to another source. |
| TRUSTED-HOST | block | diff+audit | --trusted-host disables TLS verification for a host. |
| OPTION-UNKNOWN | block | diff+audit | Unrecognized pip option; treated as hostile until reviewed. |
| FIND-LINKS | warn | diff+audit | --find-links source added or changed. |
| INCLUDE-ADDED | info | diff | -r/-c include added; pipcustoms never opens referenced files. |
| HASHES-DROPPED | warn | diff | --require-hashes dropped. |
| OPTION-DROPPED | info | diff | Global option present before but absent now. |
| EDITABLE-ADDED | warn | diff | Editable install added. |
| UNPINNED | warn | audit | Requirement is not exactly pinned. |
| VCS-REF | warn | audit | Direct VCS reference. |
| URL-REF | warn | audit | Direct URL reference. |
| LOCAL-PATH | warn | audit | Local filesystem path reference. |
| EDITABLE-REF | warn | audit | Editable install. |
| NAME-NOT-NORMALIZED | info | audit | Name not normalized per PEP 503 (case or -_. spelling variants). |
| DUPLICATE | warn | audit | Same package listed twice with different specifiers; pip silently applies the last one. |
| DUPLICATE-IDENTICAL | info | audit | Same package and specifier twice. |
| INDEX-PRESENT | info | audit | Custom package index declared. |
| HASH-GAP | warn | audit | --require-hashes is set but pinned entries lack --hash values. |
| INCLUDE-NOTE | info | audit | -r/-c include present; referenced files are not followed. |
| UNPARSED | warn | audit | Line could not be parsed as a requirement. |
| EMPTY | info | audit | Manifest contains no requirements. |

## Notes

- Evidence for every finding: file, line, and a capped excerpt of the
  offending text (control characters stripped, HTML-escaped in the
  Markdown brief).
- Line-level rules run in both modes over every logical line,
  including comments and option values, on both sides of a diff.
- Unparseable lines always surface as UNPARSED (warn) - never silent.
