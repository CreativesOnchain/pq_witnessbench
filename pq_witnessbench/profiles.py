"""
Profile loading, parsing, and schema validation.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Tuple

from pq_witnessbench.constants import PROFILE_SCHEMA_VERSION
from pq_witnessbench.exceptions import ProfileError
from pq_witnessbench.models import (
    PerInputModel,
    PerOutputModel,
    ProfileModel,
    TxOverheadModel,
    WeightModelConfig,
)

#: All top-level keys required in a profile document.
REQUIRED_TOP_LEVEL: Tuple[str, ...] = (
    "schema_version",
    "profile_id",
    "display_name",
    "per_input",
    "per_output",
    "tx_overhead",
    "weight_model",
)

#: Required keys within each nested section, with their expected Python type.
REQUIRED_NESTED: Dict[str, List[Tuple[str, type]]] = {
    "per_input": [
        ("sig_bytes", int),
        ("pubkey_bytes", int),
        ("witness_overhead_bytes", int),
        ("base_input_bytes", int),
    ],
    "per_output": [
        ("scriptpubkey_bytes", int),
        ("base_output_bytes", int),
    ],
    "tx_overhead": [
        ("version_bytes", int),
        ("locktime_bytes", int),
        ("input_count_varint_bytes", int),
        ("output_count_varint_bytes", int),
        ("segwit_marker_flag_bytes", int),
    ],
    "weight_model": [
        ("non_witness_weight_factor", int),
        ("witness_weight_factor", int),
    ],
}


def calculate_profile_sha256(profile_dict: Dict[str, Any]) -> str:
    """
    Return a stable SHA-256 hex digest of a profile's content.

    Computed over canonical JSON (sort_keys=True, compact separators)
    excluding any dynamic/internal fields starting with an underscore.
    """
    clean_dict = {k: v for k, v in profile_dict.items() if not k.startswith("_")}
    canonical = json.dumps(clean_dict, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_profile_dict(profile_dict: Dict[str, Any], source_label: str = "<in-memory>") -> None:
    """
    Validate structure and types of a raw profile dictionary.

    Raises:
        ProfileError: If required keys are missing, types are wrong, or values are negative.
    """
    missing_top = [k for k in REQUIRED_TOP_LEVEL if k not in profile_dict]
    if missing_top:
        raise ProfileError(
            f"Profile '{source_label}' is missing required top-level key(s): "
            + ", ".join(f"'{k}'" for k in missing_top)
        )

    for section, fields in REQUIRED_NESTED.items():
        section_data = profile_dict.get(section)
        if not isinstance(section_data, dict):
            raise ProfileError(
                f"Profile '{source_label}': '{section}' must be an object, "
                f"got {type(section_data).__name__!r}."
            )
        for field, expected_type in fields:
            if field not in section_data:
                raise ProfileError(
                    f"Profile '{source_label}': '{section}.{field}' is required but missing."
                )
            value = section_data[field]
            if not isinstance(value, expected_type):
                raise ProfileError(
                    f"Profile '{source_label}': '{section}.{field}' must be "
                    f"{expected_type.__name__}, got {type(value).__name__!r} (value: {value!r})."
                )
            if value < 0:
                raise ProfileError(
                    f"Profile '{source_label}': '{section}.{field}' must be >= 0, got {value}."
                )

    nw = profile_dict["weight_model"]["non_witness_weight_factor"]
    w = profile_dict["weight_model"]["witness_weight_factor"]
    if nw <= 0 or w <= 0:
        raise ProfileError(
            f"Profile '{source_label}': weight factors must be > 0 "
            f"(got non_witness={nw}, witness={w})."
        )


def parse_profile_model(profile_dict: Dict[str, Any], source_label: str = "<in-memory>") -> ProfileModel:
    """Validate and convert a raw dictionary into a typed ProfileModel."""
    validate_profile_dict(profile_dict, source_label)
    sha256 = calculate_profile_sha256(profile_dict)

    return ProfileModel(
        schema_version=str(profile_dict["schema_version"]),
        profile_id=str(profile_dict["profile_id"]),
        display_name=str(profile_dict["display_name"]),
        sig_scheme=str(profile_dict.get("sig_scheme", "unknown")),
        source=str(profile_dict.get("source", "")),
        assumptions_are_draft=bool(profile_dict.get("assumptions_are_draft", False)),
        notes=list(profile_dict.get("notes", [])),
        sha256=sha256,
        per_input=PerInputModel(**profile_dict["per_input"]),
        per_output=PerOutputModel(**profile_dict["per_output"]),
        tx_overhead=TxOverheadModel(**profile_dict["tx_overhead"]),
        weight_model=WeightModelConfig(**profile_dict["weight_model"]),
    )


def load_profile(path: str) -> Dict[str, Any]:
    """
    Load, parse, and validate a JSON profile from a file path.

    Returns:
        The validated profile dict, augmented with a '_sha256' field.

    Raises:
        ProfileError: If the file does not exist, has bad JSON, or fails validation.
    """
    if not os.path.isfile(path):
        raise ProfileError(f"Profile file not found: '{path}'")

    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw_data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ProfileError(f"Invalid JSON in '{path}': {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ProfileError(f"Profile '{path}' must be a JSON object, not an array or scalar.")

    validate_profile_dict(raw_data, source_label=path)

    if raw_data.get("schema_version") != PROFILE_SCHEMA_VERSION:
        print(
            f"[pq-witnessbench] WARNING: Profile '{path}' has "
            f"schema_version={raw_data.get('schema_version')!r}; "
            f"expected {PROFILE_SCHEMA_VERSION!r}. Results may differ.",
            file=sys.stderr,
        )

    raw_data["_sha256"] = calculate_profile_sha256(raw_data)
    return raw_data
