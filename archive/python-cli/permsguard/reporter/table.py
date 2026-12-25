"""Colored terminal (table) reporter — ASCII only, no external dependencies."""
from __future__ import annotations

import os
import sys
import textwrap

WIDTH = 100
SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
COLORS = {"CRITICAL": "1;91", "HIGH": "1;93", "MEDIUM": "1;95", "LOW": "1;94"}


def use_color() -> bool:
    if "NO_COLOR" in os.environ:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


def _c(enabled: bool, code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _wrap_line(text: str, width: int, indent: str) -> list:
    return textwrap.wrap(text, width=width, initial_indent=indent,
                         subsequent_indent=" " * len(indent))


def render_table(report: dict, color: bool = True) -> str:
    on = color and use_color()
    lines: list = []
    bar = "=" * WIDTH

    lines.append(bar)
    lines.append(_c(on, "1;96", f"  PermsGuard v{report['version']} - Minecraft Permission Security Report"))
    lines.append(bar)

    s = report.get("summary", {})
    lines.append(f"  File     : {report['file']}")
    lines.append(f"  Generated: {report['generated']}")
    lines.append(f"  Scope    : {s.get('groups', 0)} groups | {s.get('users', 0)} users | "
                 f"{s.get('permission_nodes', 0)} permission nodes")
    score_line = f"  SCORE    : {s.get('score', '?')}/100 ({s.get('grade', '?')})"
    lines.append(_c(on, "1;97", score_line))
    counts = report["counts"]
    lines.append("  Counts   : " + " | ".join(f"{k} {v}" for k, v in counts.items()))
    lines.append(bar)

    findings = report["findings"]
    if not findings:
        lines.append("")
        lines.append(_c(on, "1;92", "  No issues found. Your permission tree looks clean."))
        lines.append(bar)
        return "\n".join(lines)

    idx = 0
    for sev in SEV_ORDER:
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        lines.append("")
        lines.append(_c(on, COLORS[sev], f"  {sev} ({len(group)})"))
        lines.append(_c(on, "90", "  " + "-" * (WIDTH - 2)))
        for f in group:
            idx += 1
            subject = f"{f['subject_type']} '{f['subject']}'"
            node = f["node"] if f["node"] else f["message"]
            lines.append(_c(on, COLORS[sev], f"  [{idx}] {subject} -- {node}"))

            details = []
            if f["contexts"]:
                ctx = ", ".join(f"{k}={v}" for k, v in sorted(f["contexts"].items()))
                details.append("Contexts: " + ctx)
            elif f["node"]:
                details.append("Contexts: (global)")
            if f["expiry_iso"]:
                details.append("Expires : " + f["expiry_iso"])
            if f["path"]:
                path_str = " -> ".join(f["path"] + ([f["node"]] if f["node"] else []))
                details.append("Path    : " + path_str + "   [inherited]")
            if f["exceptions"]:
                details.append("Except  : " + ", ".join(f["exceptions"]))
            for d in details:
                lines.extend(_c(on, "90", ln) for ln in _wrap_line(d, WIDTH - 11, "        "))

            for ln in _wrap_line("Risk    : " + f["risk"], WIDTH - 11, "        "):
                lines.append(_c(on, "37", ln))
            for ln in _wrap_line("Fix     : " + f["fix"], WIDTH - 11, "        "):
                lines.append(_c(on, "92", ln))
            lines.append("")

    lines.append(_c(on, "90", "  " + "-" * (WIDTH - 2)))
    lines.append("  Tip: use --format json in CI (exit code 1 when findings >= --fail-level).")
    lines.append(bar)
    return "\n".join(lines)
