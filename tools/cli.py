# -*- coding: utf-8 -*-
"""Command-line entry point for the dependency risk & license audit.

Usage::

    python -m tools.cli audit path/to/package.json --license MIT --out report.md
    python -m tools.cli audit ./my-project --offline --json report.json
    python -m tools.cli knowledge --since 2026-01-01

Run ``python -m tools.cli --help`` for the full reference.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import audit_harness, knowledge_updater


def _cmd_audit(args: argparse.Namespace) -> int:
    report = audit_harness.run_audit(
        manifest_path=args.path,
        project_name=args.name,
        project_license=args.license or "",
        offline=args.offline,
        output_json=args.json,
        output_md=args.out,
    )
    if args.out:
        print("[ok] report written to %s" % args.out)
    else:
        print(report.to_markdown())
    if args.json:
        print("[ok] json written to %s" % args.json)
    # exit code reflects gate failures
    failed = [g for g in report.gates if not g.passed]
    return 1 if failed and args.fail_on_gate else 0


def _cmd_knowledge(args: argparse.Namespace) -> int:
    knowledge_updater.main(since=args.since)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tools.cli",
        description="Open-source dependency risk & license compliance audit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit a manifest / project directory.")
    p_audit.add_argument("path", help="Manifest file or directory containing a manifest.")
    p_audit.add_argument("--name", help="Override project name.")
    p_audit.add_argument("--license", help="Project outbound SPDX license (e.g. MIT, Apache-2.0).")
    p_audit.add_argument("--offline", action="store_true",
                         help="Skip all network calls (graceful degradation).")
    p_audit.add_argument("--out", help="Write markdown report to this path.")
    p_audit.add_argument("--json", help="Write JSON report to this path.")
    p_audit.add_argument("--fail-on-gate", action="store_true",
                         help="Exit non-zero if any quality gate fails.")
    p_audit.set_defaults(func=_cmd_audit)

    p_kn = sub.add_parser("knowledge", help="Refresh SECOND-KNOWLEDGE-BRAIN.md.")
    p_kn.add_argument("--since", help="Only include entries since this date (YYYY-MM-DD).")
    p_kn.set_defaults(func=_cmd_knowledge)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
