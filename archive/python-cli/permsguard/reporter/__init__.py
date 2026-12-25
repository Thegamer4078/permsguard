"""Reporters turn a report dict into table / JSON / Markdown output."""
from __future__ import annotations


def build_report_dict(meta: dict, findings: list) -> dict:
    """Assemble the canonical report structure shared by all reporters."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": meta.get("tool", "permsguard"),
        "version": meta.get("version", "?"),
        "file": meta.get("file", "?"),
        "generated": meta.get("generated", "?"),
        "summary": meta.get("summary", {}),
        "counts": counts,
        "findings": [f.to_dict() for f in findings],
    }


def render_json(report: dict, color: bool = False) -> str:
    import json

    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: dict, color: bool = False) -> str:
    from .markdown import render_markdown as _render

    return _render(report)


def render_table(report: dict, color: bool = True) -> str:
    from .table import render_table as _render

    return _render(report)


__all__ = ["build_report_dict", "render_json", "render_markdown", "render_table"]
