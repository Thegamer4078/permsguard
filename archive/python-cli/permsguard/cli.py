"""PermsGuard command-line interface."""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .analyzer.rules import RulesEngine
from .config import ConfigError, load_config
from .models import SEVERITIES, severity_rank
from .parser import ParseError, load_input, parse_export
from .reporter import build_report_dict, render_json, render_markdown, render_table
from .scoring import compute_score, grade

RENDERERS = {
    "table": render_table,
    "json": render_json,
    "markdown": render_markdown,
    "md": render_markdown,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="permsguard",
        description="PermsGuard — security scanner for Minecraft permission files "
                    "(LuckPerms exports in JSON/YAML, or storage folders).",
    )
    p.add_argument("--version", action="version", version=f"PermsGuard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a LuckPerms export file or storage folder")
    scan.add_argument("file", help="Export file (.json/.yaml) or storage directory")
    scan.add_argument("--config", "-c", default=None,
                      help="Rule config YAML (default: rules/default_rules.yaml or bundled default)")
    scan.add_argument("--format", "-f", choices=["table", "json", "markdown", "md"],
                      default="table", help="Output format (default: table)")
    scan.add_argument("--output", "-o", default=None,
                      help="Write the report to this file instead of stdout")
    scan.add_argument("--min-severity", choices=list(SEVERITIES), default="LOW",
                      help="Only report findings at/above this severity (default: LOW)")
    scan.add_argument("--fail-level", choices=list(SEVERITIES) + ["none"], default="CRITICAL",
                      help="Exit with code 1 when findings at/above this severity exist "
                           "(default: CRITICAL; use 'none' to always exit 0)")
    scan.add_argument("--no-color", action="store_true", help="Disable colored table output")
    scan.add_argument("--now", type=float, default=None, help=argparse.SUPPRESS)
    return p


def _scan(args) -> int:
    if os.name == "nt":
        os.system("")  # enable ANSI escape sequences on Windows consoles

    try:
        cfg = load_config(args.config)
        data = parse_export(load_input(args.file), source_name=str(args.file))
    except (ConfigError, ParseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = RulesEngine(cfg, data, now=args.now).run()
    min_rank = severity_rank(args.min_severity)
    findings = [f for f in findings if severity_rank(f.severity) >= min_rank]

    score = compute_score(findings, cfg.score_weights, cfg.score_caps)
    meta = {
        "tool": "permsguard",
        "version": __version__,
        "file": str(args.file),
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "summary": {
            "groups": len(data.groups),
            "users": len(data.users),
            "permission_nodes": data.total_nodes,
            "score": score,
            "grade": grade(score),
        },
    }
    report = build_report_dict(meta, findings)

    color = (args.format == "table") and not args.no_color
    text = RENDERERS[args.format](report, color=color)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(text, end="" if text.endswith("\n") else "\n")

    if args.fail_level != "none":
        fail_rank = severity_rank(args.fail_level)
        if any(severity_rank(f.severity) >= fail_rank for f in findings):
            return 1
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
