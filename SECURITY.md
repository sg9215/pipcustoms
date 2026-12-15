# Security Policy

## Reporting

Open a GitHub issue for anything non-sensitive. For anything you believe
is exploitable, mark the issue clearly and limit detail to what is needed
for triage. No separate security contact exists for this portfolio
project; issues are the channel.

## Supported versions

Only the latest release line (v1.0.x) receives security fixes.

## Security posture (summary)

- **Zero runtime dependencies** - the entire supply chain is the Python
  standard library. Dev-only: pytest for tests, GitHub Actions for CI.
- **Zero network code paths** - the package imports no networking
  modules; manifests are never transmitted anywhere.
- **No subprocess, no eval/exec** - manifest content is parsed with
  regexes and string operations only.
- **Untrusted-input protocol** - manifest text is data; line-level rules
  flag control/bidi characters, shell metacharacters and
  instruction-shaped text; Markdown output HTML-escapes every excerpt.
- **Resource caps** - 2 MiB default input cap (configurable), 20k-line
  parse cap, 160-char evidence excerpts, 500-finding display cap with
  complete counts.
- **Write guards** - report files refuse to overwrite inputs, refuse to
  overwrite without `--force`, and require an existing parent directory.

Full analysis in docs/THREAT-MODEL.md, including residual risks.

## Known non-features

pipcustoms does not query PyPI, does not resolve transitive
dependencies, and does not check CVE databases. It is an offline triage
gate for *changes*, complementary to `pip-audit`.
