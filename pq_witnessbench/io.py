"""
File I/O utilities for saving benchmark reports.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict

from pq_witnessbench.renderer import render_markdown


def ensure_parent_dirs(path: str) -> None:
    """Create parent directories for path if they do not already exist."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def write_json(report: Dict[str, Any], path: str) -> None:
    """
    Write report to file path as canonical JSON (sorted keys, 2-space indent, POSIX newline).
    """
    ensure_parent_dirs(path)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")


def write_markdown(report: Dict[str, Any], path: str) -> None:
    """
    Write Markdown rendering of report to file path.
    """
    ensure_parent_dirs(path)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_markdown(report))
