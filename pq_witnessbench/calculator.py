"""
Resource-cost calculation engine for PQ-WitnessBench.
"""

from __future__ import annotations

import math
from typing import Any, Dict

from pq_witnessbench.constants import BLOCK_LIMIT_WU, RELAY_LIMIT_WU
from pq_witnessbench.exceptions import InputError
from pq_witnessbench.models import BenchmarkResult


def validate_inputs(n_inputs: int, n_outputs: int, feerate: float) -> None:
    """
    Validate transaction parameters.

    Raises:
        InputError: If parameters are outside allowable bounds.
    """
    if n_inputs < 1:
        raise InputError(f"--inputs must be >= 1, got {n_inputs}.")
    if n_outputs < 1:
        raise InputError(f"--outputs must be >= 1, got {n_outputs}.")
    if feerate <= 0:
        raise InputError(f"--feerate must be > 0, got {feerate}.")


def compute_result(
    profile: Dict[str, Any],
    n_inputs: int,
    n_outputs: int,
    feerate: float,
) -> BenchmarkResult:
    """
    Compute structured BenchmarkResult object for the given profile and parameters.
    """
    validate_inputs(n_inputs, n_outputs, feerate)

    pi = profile["per_input"]
    po = profile["per_output"]
    ov = profile["tx_overhead"]
    wm = profile["weight_model"]

    nw_factor: int = wm["non_witness_weight_factor"]
    w_factor: int = wm["witness_weight_factor"]

    per_input_witness_bytes: int = (
        pi["sig_bytes"]
        + pi["pubkey_bytes"]
        + pi["witness_overhead_bytes"]
    )

    base_overhead: int = (
        ov["version_bytes"]
        + ov["locktime_bytes"]
        + ov["input_count_varint_bytes"]
        + ov["output_count_varint_bytes"]
        + ov["segwit_marker_flag_bytes"]
    )

    base_inputs: int = n_inputs * pi["base_input_bytes"]
    per_output_bytes: int = po["base_output_bytes"] + po["scriptpubkey_bytes"]
    base_outputs: int = n_outputs * per_output_bytes

    base_bytes: int = base_overhead + base_inputs + base_outputs
    witness_bytes_total: int = n_inputs * per_input_witness_bytes

    serialized_bytes: int = base_bytes + witness_bytes_total
    stripped_bytes: int = (
        serialized_bytes
        - witness_bytes_total
        - ov["segwit_marker_flag_bytes"]
    )

    weight_units: int = (base_bytes * nw_factor) + (witness_bytes_total * w_factor)
    vbytes: int = math.ceil(weight_units / 4)
    fee_sats: int = math.ceil(vbytes * feerate)

    fixed_overhead_wu: int = (
        (base_overhead * nw_factor)
        + (n_outputs * per_output_bytes * nw_factor)
    )
    per_input_wu: int = (
        (pi["base_input_bytes"] * nw_factor)
        + (per_input_witness_bytes * w_factor)
    )

    max_inputs_relay: int = max(
        0, math.floor((RELAY_LIMIT_WU - fixed_overhead_wu) / per_input_wu)
    )
    max_inputs_block: int = max(
        0, math.floor((BLOCK_LIMIT_WU - fixed_overhead_wu) / per_input_wu)
    )

    return BenchmarkResult(
        profile_id=profile["profile_id"],
        profile_sha256=profile.get("_sha256", ""),
        display_name=profile["display_name"],
        sig_scheme=profile.get("sig_scheme", "unknown"),
        assumptions_are_draft=profile.get("assumptions_are_draft", False),
        inputs=n_inputs,
        outputs=n_outputs,
        feerate_sat_per_vb=feerate,
        per_input_sig_bytes=pi["sig_bytes"],
        per_input_pubkey_bytes=pi["pubkey_bytes"],
        per_input_witness_bytes=per_input_witness_bytes,
        witness_bytes_total=witness_bytes_total,
        base_bytes=base_bytes,
        stripped_bytes=stripped_bytes,
        serialized_bytes=serialized_bytes,
        weight_units=weight_units,
        vbytes=vbytes,
        fee_sats=fee_sats,
        max_inputs_under_relay_limit_400kWU=max_inputs_relay,
        max_inputs_under_block_limit_4MWU=max_inputs_block,
        relay_limit_WU=RELAY_LIMIT_WU,
        block_limit_WU=BLOCK_LIMIT_WU,
    )


def compute(
    profile: Dict[str, Any],
    n_inputs: int,
    n_outputs: int,
    feerate: float,
) -> Dict[str, Any]:
    """
    Compute dictionary of Bitcoin resource metrics for backwards compatibility.
    """
    return compute_result(profile, n_inputs, n_outputs, feerate).to_dict()
