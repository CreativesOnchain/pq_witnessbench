"""
PQ-WitnessBench: Bitcoin-Shaped Post-Quantum Witness Resource-Cost Harness.
"""

from __future__ import annotations

from pq_witnessbench.calculator import compute, compute_result, validate_inputs
from pq_witnessbench.comparison import compare_results, compare_to_baseline
from pq_witnessbench.constants import (
    BLOCK_LIMIT_WU,
    HARNESS_VERSION,
    PROFILE_SCHEMA_VERSION,
    RELAY_LIMIT_WU,
)
from pq_witnessbench.exceptions import BenchmarkError, InputError, ProfileError
from pq_witnessbench.io import write_json, write_markdown
from pq_witnessbench.models import (
    BenchmarkResult,
    ComparisonResult,
    PerInputModel,
    PerOutputModel,
    ProfileModel,
    TxOverheadModel,
    WeightModelConfig,
)
from pq_witnessbench.profiles import (
    calculate_profile_sha256,
    load_profile,
    parse_profile_model,
    validate_profile_dict,
)
from pq_witnessbench.renderer import format_summary, print_summary, render_markdown
from pq_witnessbench.reports import build_report

__version__ = HARNESS_VERSION

__all__ = [
    "HARNESS_VERSION",
    "PROFILE_SCHEMA_VERSION",
    "RELAY_LIMIT_WU",
    "BLOCK_LIMIT_WU",
    "BenchmarkError",
    "ProfileError",
    "InputError",
    "PerInputModel",
    "PerOutputModel",
    "TxOverheadModel",
    "WeightModelConfig",
    "ProfileModel",
    "BenchmarkResult",
    "ComparisonResult",
    "calculate_profile_sha256",
    "validate_profile_dict",
    "parse_profile_model",
    "load_profile",
    "validate_inputs",
    "compute",
    "compute_result",
    "compare_to_baseline",
    "compare_results",
    "build_report",
    "render_markdown",
    "format_summary",
    "print_summary",
    "write_json",
    "write_markdown",
]
