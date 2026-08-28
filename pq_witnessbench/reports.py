"""
Report data structure assembly.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from pq_witnessbench.constants import HARNESS_VERSION


def build_report(
    result: Dict[str, Any],
    profile: Dict[str, Any],
    comparison: Optional[Dict[str, Any]],
    cli_args: Dict[str, Any],
    *,
    generated_at: str,
) -> Dict[str, Any]:
    """
    Assemble complete structured report dictionary.
    """
    return {
        "harness": "PQ-WitnessBench",
        "version": HARNESS_VERSION,
        "generated_at": generated_at,
        "disclaimer": (
            "EXPERIMENTAL. Not consensus validation. Not a cryptographic implementation. "
            "Results are profile-based and assumption-driven. "
            "No transaction represented here is claimed to be consensus-valid on Bitcoin."
        ),
        "cli_args": cli_args,
        "profile_source": profile.get("source", ""),
        "profile_notes": profile.get("notes", []),
        "result": result,
        "comparison_to_baseline": comparison,
    }
