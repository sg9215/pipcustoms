"""CLI entry point.

Exit codes (documented contract, tested):
  0 = CLEAR, 1 = FLAGGED (warns), 2 = DENIED (blocks), 3 = usage/IO error.
argparse's default error exit (2) is overridden so usage errors can
never be confused with a DENIED verdict.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional

from . import __version__, engine
from .engine import ToolError
from .pyproj import PyProjectError
from .rules import REGISTRY
from .report import to_console, to_json, to_markdown


class UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # type: (str) -> None
        raise UsageError(message)


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true",
                   help="print the full JSON report on stdout")
    p.add_argument("--report", metavar="PATH", default=None,
                   help="also write a Markdown review brief to PATH")
    p.add_argument("--force", action="store_true",
                   help="overwrite an existing report file")
    p.add_argument("--format", choices=("auto", "requirements", "pyproject"),
                   default="auto",
                   help="manifest format (default: auto-detect)")
    p.add_argument("--max-file-size", type=int, default=engine.DEFAULT_MAX_BYTES,
                   metavar="BYTES",
                   help="reject inputs larger than this (default 2097152)")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="pipcustoms",
                     description="Offline customs checkpoint for Python "
                                 "dependency manifests.")
    parser.add_argument("--version", action="version",
                        version="pipcustoms %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    p_ins = sub.add_parser("inspect", help="diff two manifest versions")
    p_ins.add_argument("old", help="previous manifest path, or - for stdin")
    p_ins.add_argument("new", help="new manifest path, or - for stdin")
    _add_common(p_ins)

    p_aud = sub.add_parser("audit", help="hygiene audit of one manifest")
    p_aud.add_argument("manifest", help="manifest path, or - for stdin")
    _add_common(p_aud)

    p_rules = sub.add_parser("rules", help="list the rule book")
    p_rules.add_argument("--json", action="store_true",
                         help="print the registry as JSON")

    return parser


def _run_report(report: dict, args) -> int:
    if args.report:
        input_paths = [inp["path"] for inp in report["inputs"]]
        engine.write_report_file(args.report, to_markdown(report),
                                 input_paths, args.force)
        print("report written: %s" % args.report, file=sys.stderr)
    if getattr(args, "json", False):
        print(to_json(report))
    else:
        print(to_console(report))
    return report["exit_code"]


def _cmd_rules(args) -> int:
    if args.json:
        print(to_json({"rules": [
            {"id": r[0], "severity": r[1], "scope": r[2], "summary": r[3]}
            for r in REGISTRY]}))
    else:
        for rid, sev, scope, summary in REGISTRY:
            print("%-22s %-6s %-11s %s" % (rid, sev, scope, summary))
        print("%d rules" % len(REGISTRY), file=sys.stderr)
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "inspect":
            report = engine.inspect(args.old, args.new, args.format,
                                    args.max_file_size)
            return _run_report(report, args)
        if args.command == "audit":
            report = engine.audit(args.manifest, args.format,
                                  args.max_file_size)
            return _run_report(report, args)
        if args.command == "rules":
            return _cmd_rules(args)
        raise UsageError("a command is required: inspect, audit or rules "
                         "(see --help)")
    except UsageError as exc:
        print("pipcustoms: error: %s" % exc, file=sys.stderr)
        return 3
    except ToolError as exc:
        print("pipcustoms: error: %s" % exc, file=sys.stderr)
        return 3
    except PyProjectError as exc:
        print("pipcustoms: error: %s" % exc, file=sys.stderr)
        return 3
    except BrokenPipeError:  # pragma: no cover
        return 3


if __name__ == "__main__":
    sys.exit(main())
