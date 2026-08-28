"""
Data models and type definitions for PQ-WitnessBench.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class PerInputModel:
    """Per-input sizing parameters."""
    sig_bytes: int
    pubkey_bytes: int
    witness_overhead_bytes: int
    base_input_bytes: int


@dataclass(frozen=True)
class PerOutputModel:
    """Per-output sizing parameters."""
    scriptpubkey_bytes: int
    base_output_bytes: int


@dataclass(frozen=True)
class TxOverheadModel:
    """Fixed transaction-level overhead parameters."""
    version_bytes: int
    locktime_bytes: int
    input_count_varint_bytes: int
    output_count_varint_bytes: int
    segwit_marker_flag_bytes: int


@dataclass(frozen=True)
class WeightModelConfig:
    """SegWit weight scaling factors."""
    non_witness_weight_factor: int
    witness_weight_factor: int


@dataclass
class ProfileModel:
    """Parsed profile representing a signature scheme's witness and output format."""
    schema_version: str
    profile_id: str
    display_name: str
    per_input: PerInputModel
    per_output: PerOutputModel
    tx_overhead: TxOverheadModel
    weight_model: WeightModelConfig
    sig_scheme: str = "unknown"
    source: str = ""
    assumptions_are_draft: bool = False
    notes: List[str] = field(default_factory=list)
    sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to standard profile dictionary."""
        d = {
            "schema_version": self.schema_version,
            "profile_id": self.profile_id,
            "display_name": self.display_name,
            "sig_scheme": self.sig_scheme,
            "source": self.source,
            "assumptions_are_draft": self.assumptions_are_draft,
            "notes": self.notes,
            "per_input": asdict(self.per_input),
            "per_output": asdict(self.per_output),
            "tx_overhead": asdict(self.tx_overhead),
            "weight_model": asdict(self.weight_model),
        }
        if self.sha256:
            d["_sha256"] = self.sha256
        return d


@dataclass
class BenchmarkResult:
    """Computed sizing, weight, fee, and capacity metrics."""
    profile_id: str
    profile_sha256: str
    display_name: str
    sig_scheme: str
    assumptions_are_draft: bool

    inputs: int
    outputs: int
    feerate_sat_per_vb: float

    per_input_sig_bytes: int
    per_input_pubkey_bytes: int
    per_input_witness_bytes: int

    witness_bytes_total: int
    base_bytes: int
    stripped_bytes: int
    serialized_bytes: int

    weight_units: int
    vbytes: int
    fee_sats: int

    max_inputs_under_relay_limit_400kWU: int
    max_inputs_under_block_limit_4MWU: int

    relay_limit_WU: int
    block_limit_WU: int

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class ComparisonResult:
    """Ratio metrics relative to a baseline profile."""
    vs_profile: str
    vbytes_ratio: Optional[float]
    weight_ratio: Optional[float]
    fee_ratio: Optional[float]
    sig_size_ratio: Optional[float]
    pubkey_size_ratio: Optional[float]
    witness_size_ratio: Optional[float]

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)
