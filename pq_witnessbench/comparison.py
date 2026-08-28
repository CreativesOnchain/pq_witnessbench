"""
Baseline profile comparison logic.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from pq_witnessbench.models import ComparisonResult


def compare_results(
    result: Dict[str, Any],
    baseline: Dict[str, Any],
) -> ComparisonResult:
    """
    Compare a benchmark result dict against a baseline result dict.
    """
    def _ratio(a: int, b: int) -> Optional[float]:
        return round(a / b, 2) if b else None

    return ComparisonResult(
        vs_profile=baseline["profile_id"],
        vbytes_ratio=_ratio(result["vbytes"], baseline["vbytes"]),
        weight_ratio=_ratio(result["weight_units"], baseline["weight_units"]),
        fee_ratio=_ratio(result["fee_sats"], baseline["fee_sats"]),
        sig_size_ratio=_ratio(result["per_input_sig_bytes"], baseline["per_input_sig_bytes"]),
        pubkey_size_ratio=_ratio(result["per_input_pubkey_bytes"], baseline["per_input_pubkey_bytes"]),
        witness_size_ratio=_ratio(result["per_input_witness_bytes"], baseline["per_input_witness_bytes"]),
    )


def compare_to_baseline(
    result: Dict[str, Any],
    baseline: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Return baseline comparison dictionary for backwards compatibility.
    """
    return compare_results(result, baseline).to_dict()
