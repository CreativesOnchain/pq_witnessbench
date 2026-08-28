#!/usr/bin/env python3
"""
PQ-WitnessBench v0.1.0
=======================
Bitcoin-Shaped Post-Quantum Witness Resource-Cost Harness

IMPORTANT DISCLAIMERS
---------------------
- This is EXPERIMENTAL software.
- This is NOT consensus validation. No output represents or implies a
  consensus-valid Bitcoin transaction.
- This is NOT a cryptographic implementation. No signatures are created
  or verified.
- This does NOT rank or recommend signature schemes.
- Results are PROFILE-BASED and ASSUMPTION-DRIVEN. Inputs come from
  public PQ proposal documents and NIST FIPS 204. Changing assumptions
  changes results. Authors are invited to correct assumptions publicly.

Purpose
-------
Translate public post-quantum witness/signature assumptions into
deterministic, Bitcoin-shaped resource-cost reports:

  - witness bytes, serialized bytes, stripped bytes
  - weight units (WU), virtual bytes (vbytes)
  - fee estimate at a given feerate
  - per-input witness size
  - estimated max inputs under Bitcoin's relay limit (400 kWU)
  - estimated max inputs under the block consensus limit (4 MWU)
  - optional comparison to a baseline profile

Usage
-----
  python3 pq_witnessbench.py \\
      --profile profiles/mldsa65_witness_v3.json \\
      --inputs 1 \\
      --outputs 1 \\
      --feerate 10 \\
      --json-out reports/mldsa65_1in1out.json \\
      --md-out   reports/mldsa65_1in1out.md

Requirements
------------
  Python >= 3.8. Zero external dependencies (stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Version & constants
# ---------------------------------------------------------------------------

HARNESS_VERSION: str = "0.1.0"
PROFILE_SCHEMA_VERSION: str = "1"

#: Bitcoin Core default relay limit per transaction (policy, not consensus).
RELAY_LIMIT_WU: int = 400_000
#: Consensus maximum block weight.
BLOCK_LIMIT_WU: int = 4_000_000


# ---------------------------------------------------------------------------
# Custom exceptions  — raised by library code, caught/reported by CLI layer
# ---------------------------------------------------------------------------

class ProfileError(ValueError):
    """Raised when a profile file is missing, malformed, or invalid."""


class InputError(ValueError):
    """Raised when CLI arguments fail validation."""


# ---------------------------------------------------------------------------
# Profile loading & validation
# ---------------------------------------------------------------------------

#: All top-level keys required in a profile document.
_REQUIRED_TOP_LEVEL: Tuple[str, ...] = (
    "schema_version",
    "profile_id",
    "display_name",
    "per_input",
    "per_output",
    "tx_overhead",
    "weight_model",
)

#: Required keys within each nested section, with their expected Python type.
_REQUIRED_NESTED: Dict[str, List[Tuple[str, type]]] = {
    "per_input": [
        ("sig_bytes",              int),
        ("pubkey_bytes",           int),
        ("witness_overhead_bytes", int),
        ("base_input_bytes",       int),
    ],
    "per_output": [
        ("scriptpubkey_bytes", int),
        ("base_output_bytes",  int),
    ],
    "tx_overhead": [
        ("version_bytes",             int),
        ("locktime_bytes",            int),
        ("input_count_varint_bytes",  int),
        ("output_count_varint_bytes", int),
        ("segwit_marker_flag_bytes",  int),
    ],
    "weight_model": [
        ("non_witness_weight_factor", int),
        ("witness_weight_factor",     int),
    ],
}


def _validate_profile(profile: Dict[str, Any], source: str) -> None:
    """
    Raise :class:`ProfileError` if *profile* is missing required fields or
    contains values of the wrong type.

    Args:
        profile: The parsed profile dict.
        source: A human-readable label (e.g. file path) used in error messages.

    Raises:
        ProfileError: On any structural or type violation.
    """
    # --- Top-level keys -------------------------------------------------------
    missing_top = [k for k in _REQUIRED_TOP_LEVEL if k not in profile]
    if missing_top:
        raise ProfileError(
            f"Profile '{source}' is missing required top-level key(s): "
            + ", ".join(f"'{k}'" for k in missing_top)
        )

    # --- Nested section keys & types ------------------------------------------
    for section, fields in _REQUIRED_NESTED.items():
        section_data = profile.get(section)
        if not isinstance(section_data, dict):
            raise ProfileError(
                f"Profile '{source}': '{section}' must be an object, "
                f"got {type(section_data).__name__!r}."
            )
        for field, expected_type in fields:
            if field not in section_data:
                raise ProfileError(
                    f"Profile '{source}': '{section}.{field}' is required but missing."
                )
            value = section_data[field]
            if not isinstance(value, expected_type):
                raise ProfileError(
                    f"Profile '{source}': '{section}.{field}' must be "
                    f"{expected_type.__name__}, got {type(value).__name__!r} "
                    f"(value: {value!r})."
                )
            if value < 0:
                raise ProfileError(
                    f"Profile '{source}': '{section}.{field}' must be >= 0, "
                    f"got {value}."
                )

    # --- Logical constraints ---------------------------------------------------
    nw = profile["weight_model"]["non_witness_weight_factor"]
    w  = profile["weight_model"]["witness_weight_factor"]
    if nw <= 0 or w <= 0:
        raise ProfileError(
            f"Profile '{source}': weight factors must be > 0 "
            f"(got non_witness={nw}, witness={w})."
        )


def _profile_sha256(profile: Dict[str, Any]) -> str:
    """
    Return a stable SHA-256 hex digest of a profile's content.

    The digest is computed over the canonical JSON serialisation
    (``sort_keys=True``, no trailing whitespace) so it is independent of
    key-insertion order and Python version.
    """
    canonical = json.dumps(profile, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_profile(path: str) -> Dict[str, Any]:
    """
    Load, parse, and validate a JSON profile from *path*.

    Args:
        path: Filesystem path to the ``.json`` profile file.

    Returns:
        The validated profile dict, augmented with a ``_sha256`` field
        containing a stable content hash.

    Raises:
        ProfileError: If the file is missing, contains invalid JSON, or
            fails schema validation.
    """
    if not os.path.isfile(path):
        raise ProfileError(f"Profile file not found: '{path}'")

    try:
        with open(path, "r", encoding="utf-8") as fh:
            profile: Dict[str, Any] = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ProfileError(f"Invalid JSON in '{path}': {exc}") from exc

    if not isinstance(profile, dict):
        raise ProfileError(f"Profile '{path}' must be a JSON object, not an array or scalar.")

    _validate_profile(profile, source=path)

    if profile.get("schema_version") != PROFILE_SCHEMA_VERSION:
        # Warn, but do not abort — future-compatible tolerance.
        print(
            f"[pq-witnessbench] WARNING: Profile '{path}' has "
            f"schema_version={profile.get('schema_version')!r}; "
            f"expected {PROFILE_SCHEMA_VERSION!r}. Results may differ.",
            file=sys.stderr,
        )

    # Attach a stable content hash so reports can be traced back to the exact
    # profile version that produced them.
    profile["_sha256"] = _profile_sha256({k: v for k, v in profile.items()
                                          if not k.startswith("_")})
    return profile


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_inputs(n_inputs: int, n_outputs: int, feerate: float) -> None:
    """
    Validate transaction parameters.

    Args:
        n_inputs:  Number of transaction inputs.
        n_outputs: Number of transaction outputs.
        feerate:   Fee rate in sat/vB.

    Raises:
        InputError: If any parameter is out of the valid range.
    """
    if n_inputs < 1:
        raise InputError(f"--inputs must be >= 1, got {n_inputs}.")
    if n_outputs < 1:
        raise InputError(f"--outputs must be >= 1, got {n_outputs}.")
    if feerate <= 0:
        raise InputError(f"--feerate must be > 0, got {feerate}.")


# ---------------------------------------------------------------------------
# Core calculation engine
# ---------------------------------------------------------------------------

def compute(
    profile: Dict[str, Any],
    n_inputs: int,
    n_outputs: int,
    feerate: float,
) -> Dict[str, Any]:
    """
    Compute Bitcoin-shaped resource costs for a transaction modelled by *profile*.

    Weight model (SegWit / BIP 141):

    .. code-block:: text

        weight_units = (base_bytes × non_witness_factor) + (witness_bytes × witness_factor)
        vbytes       = ceil(weight_units / 4)
        fee_sats     = ceil(vbytes × feerate)

    No cryptographic operations are performed. All sizes come from the profile.

    Capacity estimates solve:

    .. code-block:: text

        max_inputs = floor((limit_WU - fixed_overhead_WU) / per_input_WU)

    Args:
        profile:  A validated profile dict (as returned by :func:`load_profile`).
        n_inputs: Number of transaction inputs (>= 1).
        n_outputs: Number of transaction outputs (>= 1).
        feerate:  Fee rate in sat/vB (> 0).

    Returns:
        A flat dict of computed metrics. All integer fields are Python ``int``;
        ``feerate_sat_per_vb`` is ``float``. The dict is fully JSON-serialisable.
    """
    pi = profile["per_input"]
    po = profile["per_output"]
    ov = profile["tx_overhead"]
    wm = profile["weight_model"]

    nw_factor: int = wm["non_witness_weight_factor"]   # 4 for Bitcoin mainnet
    w_factor:  int = wm["witness_weight_factor"]        # 1 for Bitcoin mainnet

    # ------------------------------------------------------------------
    # Per-input witness size
    # Each input's witness stack: [sig, pubkey] + framing varints.
    # ------------------------------------------------------------------
    per_input_witness_bytes: int = (
        pi["sig_bytes"]
        + pi["pubkey_bytes"]
        + pi["witness_overhead_bytes"]
    )

    # ------------------------------------------------------------------
    # Non-witness (base) transaction bytes
    # ------------------------------------------------------------------
    # Fixed per-transaction overhead
    base_overhead: int = (
        ov["version_bytes"]
        + ov["locktime_bytes"]
        + ov["input_count_varint_bytes"]
        + ov["output_count_varint_bytes"]
        + ov["segwit_marker_flag_bytes"]
    )

    # Per-input base bytes: outpoint (36) + scriptSig len varint (1, empty) + sequence (4) = 41
    base_inputs: int = n_inputs * pi["base_input_bytes"]

    # Per-output bytes: value (8) + scriptPubKey length varint (1) + scriptPubKey
    per_output_bytes: int = po["base_output_bytes"] + po["scriptpubkey_bytes"]
    base_outputs: int = n_outputs * per_output_bytes

    base_bytes: int = base_overhead + base_inputs + base_outputs

    # ------------------------------------------------------------------
    # Witness bytes
    # ------------------------------------------------------------------
    witness_bytes_total: int = n_inputs * per_input_witness_bytes

    # ------------------------------------------------------------------
    # Serialized & stripped sizes
    # ------------------------------------------------------------------
    # Full on-wire serialisation (BIP 144): base + witness
    serialized_bytes: int = base_bytes + witness_bytes_total

    # Stripped size: no witness data, no segwit marker/flag bytes.
    # Used for legacy txid computation and pre-segwit size references.
    stripped_bytes: int = (
        serialized_bytes
        - witness_bytes_total
        - ov["segwit_marker_flag_bytes"]
    )

    # ------------------------------------------------------------------
    # Weight units & vbytes  (BIP 141)
    # ------------------------------------------------------------------
    weight_units: int = (base_bytes * nw_factor) + (witness_bytes_total * w_factor)
    vbytes: int       = math.ceil(weight_units / 4)

    # ------------------------------------------------------------------
    # Fee estimate
    # ------------------------------------------------------------------
    fee_sats: int = math.ceil(vbytes * feerate)

    # ------------------------------------------------------------------
    # Block / relay capacity estimates
    # ------------------------------------------------------------------
    # Solve: fixed_overhead_WU + n * per_input_WU <= limit
    # Fixed overhead includes tx overhead bytes (non-witness) + all outputs.
    fixed_overhead_wu: int = (
        (base_overhead * nw_factor)
        + (n_outputs * per_output_bytes * nw_factor)
    )
    per_input_wu: int = (
        (pi["base_input_bytes"]     * nw_factor)
        + (per_input_witness_bytes  * w_factor)
    )

    max_inputs_relay: int = max(
        0, math.floor((RELAY_LIMIT_WU - fixed_overhead_wu) / per_input_wu)
    )
    max_inputs_block: int = max(
        0, math.floor((BLOCK_LIMIT_WU - fixed_overhead_wu) / per_input_wu)
    )

    return {
        # Profile identity
        "profile_id":             profile["profile_id"],
        "profile_sha256":         profile.get("_sha256", ""),
        "display_name":           profile["display_name"],
        "sig_scheme":             profile.get("sig_scheme", "unknown"),
        "assumptions_are_draft":  profile.get("assumptions_are_draft", False),

        # Transaction parameters
        "inputs":              n_inputs,
        "outputs":             n_outputs,
        "feerate_sat_per_vb":  feerate,

        # Per-input sizes
        "per_input_sig_bytes":     pi["sig_bytes"],
        "per_input_pubkey_bytes":  pi["pubkey_bytes"],
        "per_input_witness_bytes": per_input_witness_bytes,

        # Transaction-level sizes
        "witness_bytes_total": witness_bytes_total,
        "base_bytes":          base_bytes,
        "stripped_bytes":      stripped_bytes,
        "serialized_bytes":    serialized_bytes,

        # Weight & fee
        "weight_units": weight_units,
        "vbytes":        vbytes,
        "fee_sats":      fee_sats,

        # Capacity
        "max_inputs_under_relay_limit_400kWU": max_inputs_relay,
        "max_inputs_under_block_limit_4MWU":   max_inputs_block,

        # Reference constants (carried for report self-sufficiency)
        "relay_limit_WU": RELAY_LIMIT_WU,
        "block_limit_WU": BLOCK_LIMIT_WU,
    }


# ---------------------------------------------------------------------------
# Comparison helper
# ---------------------------------------------------------------------------

def compare_to_baseline(
    result: Dict[str, Any],
    baseline: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Return ratio metrics comparing *result* against *baseline*.

    A ratio of 1.0 means identical; > 1.0 means *result* is larger/costlier.

    Args:
        result:   The computed result dict for the primary profile.
        baseline: The computed result dict for the baseline profile.

    Returns:
        A dict of named ratios, rounded to 2 decimal places. Any ratio
        whose denominator is zero is reported as ``None``.
    """
    def _ratio(a: int, b: int) -> Optional[float]:
        return round(a / b, 2) if b else None

    return {
        "vs_profile":         baseline["profile_id"],
        "vbytes_ratio":       _ratio(result["vbytes"],                   baseline["vbytes"]),
        "weight_ratio":       _ratio(result["weight_units"],              baseline["weight_units"]),
        "fee_ratio":          _ratio(result["fee_sats"],                  baseline["fee_sats"]),
        "sig_size_ratio":     _ratio(result["per_input_sig_bytes"],       baseline["per_input_sig_bytes"]),
        "pubkey_size_ratio":  _ratio(result["per_input_pubkey_bytes"],    baseline["per_input_pubkey_bytes"]),
        "witness_size_ratio": _ratio(result["per_input_witness_bytes"],   baseline["per_input_witness_bytes"]),
    }


# ---------------------------------------------------------------------------
# Report builders
# ---------------------------------------------------------------------------

def build_report(
    result: Dict[str, Any],
    profile: Dict[str, Any],
    comparison: Optional[Dict[str, Any]],
    cli_args: Dict[str, Any],
    *,
    generated_at: str,
) -> Dict[str, Any]:
    """
    Assemble the full report dict that is serialised as JSON and used as
    the data source for the Markdown renderer.

    The ``generated_at`` timestamp is injected by the caller so that tests
    can pass a fixed value and verify determinism of the *structure* without
    the timestamp causing false diffs.

    Args:
        result:       Output of :func:`compute`.
        profile:      The validated profile dict.
        comparison:   Output of :func:`compare_to_baseline`, or ``None``.
        cli_args:     The CLI arguments dict (logged for reproducibility).
        generated_at: ISO-8601 UTC timestamp string.

    Returns:
        A fully JSON-serialisable dict.
    """
    return {
        "harness":      "PQ-WitnessBench",
        "version":      HARNESS_VERSION,
        "generated_at": generated_at,
        "disclaimer": (
            "EXPERIMENTAL. Not consensus validation. Not a cryptographic implementation. "
            "Results are profile-based and assumption-driven. "
            "No transaction represented here is claimed to be consensus-valid on Bitcoin."
        ),
        "cli_args":          cli_args,
        "profile_source":    profile.get("source", ""),
        "profile_notes":     profile.get("notes", []),
        "result":            result,
        "comparison_to_baseline": comparison,
    }


# ---------------------------------------------------------------------------
# Markdown formatter
# ---------------------------------------------------------------------------

def _fmt_int(n: int) -> str:
    """Format an integer with thousands separators."""
    return f"{n:,}"


def _fmt_ratio(r: Optional[float]) -> str:
    """Format a ratio with a '×' suffix, or 'n/a' if None."""
    return f"{r:.2f}×" if r is not None else "n/a"


def render_markdown(report: Dict[str, Any]) -> str:
    """
    Render a human-readable Markdown report from a fully assembled *report* dict.

    Args:
        report: Output of :func:`build_report`.

    Returns:
        A UTF-8 Markdown string, terminated with a single newline.
    """
    r   = report["result"]
    cmp = report["comparison_to_baseline"]
    ts  = report["generated_at"]

    draft_banner = (
        "\n> ⚠️ **Draft assumptions** — figures are based on an active BIP draft and may change.\n"
        if r["assumptions_are_draft"]
        else ""
    )

    # --- Comparison section ---------------------------------------------------
    cmp_md = ""
    if cmp:
        cmp_md = f"""
## Comparison to `{cmp['vs_profile']}`

| Metric | Ratio |
|---|---|
| vbytes | {_fmt_ratio(cmp['vbytes_ratio'])} |
| Weight units | {_fmt_ratio(cmp['weight_ratio'])} |
| Fee (same feerate) | {_fmt_ratio(cmp['fee_ratio'])} |
| Signature size | {_fmt_ratio(cmp['sig_size_ratio'])} |
| Public key size | {_fmt_ratio(cmp['pubkey_size_ratio'])} |
| Total witness / input | {_fmt_ratio(cmp['witness_size_ratio'])} |
"""

    # --- Profile notes section ------------------------------------------------
    notes_md = ""
    raw_notes: List[str] = report.get("profile_notes") or []
    if raw_notes:
        notes_md = "\n## Profile Notes\n\n" + "\n".join(f"- {n}" for n in raw_notes) + "\n"

    profile_sha = r.get("profile_sha256", "")
    sha_display = f"`{profile_sha[:16]}…`" if profile_sha else "n/a"

    return f"""\
# PQ-WitnessBench Report

> **EXPERIMENTAL** — Not consensus validation. Not a cryptographic implementation.
> Results are profile-based and assumption-driven. No transaction represented here
> is claimed to be consensus-valid on Bitcoin.
{draft_banner}
---

## Profile

| Field | Value |
|---|---|
| Profile ID | `{r['profile_id']}` |
| Display Name | {r['display_name']} |
| Signature Scheme | {r['sig_scheme']} |
| Profile SHA-256 | {sha_display} |
| Source | {report.get('profile_source', '')} |
| Generated | {ts} |
| Harness Version | {report['version']} |

---

## Transaction Parameters

| Field | Value |
|---|---|
| Inputs | {_fmt_int(r['inputs'])} |
| Outputs | {_fmt_int(r['outputs'])} |
| Feerate | {r['feerate_sat_per_vb']} sat/vB |

---

## Size Metrics

| Metric | Bytes |
|---|---|
| Signature (per input) | {_fmt_int(r['per_input_sig_bytes'])} |
| Public key (per input) | {_fmt_int(r['per_input_pubkey_bytes'])} |
| Total witness per input | {_fmt_int(r['per_input_witness_bytes'])} |
| Total witness bytes | {_fmt_int(r['witness_bytes_total'])} |
| Base (non-witness) bytes | {_fmt_int(r['base_bytes'])} |
| Stripped bytes | {_fmt_int(r['stripped_bytes'])} |
| **Serialized bytes** | **{_fmt_int(r['serialized_bytes'])}** |

---

## Weight & Fee

| Metric | Value |
|---|---|
| **Weight units (WU)** | **{_fmt_int(r['weight_units'])}** |
| **Virtual bytes (vbytes)** | **{_fmt_int(r['vbytes'])}** |
| Fee estimate | {_fmt_int(r['fee_sats'])} sat @ {r['feerate_sat_per_vb']} sat/vB |

---

## Block Capacity Estimates

| Limit | Max Inputs |
|---|---|
| Relay limit ({_fmt_int(r['relay_limit_WU'])} WU) | {_fmt_int(r['max_inputs_under_relay_limit_400kWU'])} |
| Block limit ({_fmt_int(r['block_limit_WU'])} WU) | {_fmt_int(r['max_inputs_under_block_limit_4MWU'])} |

> These estimates assume {r['outputs']} output(s) and are independent of feerate.
> Relay policy and consensus limits are those of Bitcoin mainnet as of the harness version above.
{cmp_md}{notes_md}
---

*Generated by [PQ-WitnessBench v{report['version']}](https://github.com/CreativesOnchain/galaxy-bitcoin)*
"""


# ---------------------------------------------------------------------------
# File utilities
# ---------------------------------------------------------------------------

def _ensure_parent_dirs(path: str) -> None:
    """Create all parent directories for *path* if they do not exist."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def write_json(report: Dict[str, Any], path: str) -> None:
    """
    Write *report* to *path* as canonical JSON (sorted keys, 2-space indent).

    Args:
        report: The report dict from :func:`build_report`.
        path:   Destination file path (parent directories created if needed).
    """
    _ensure_parent_dirs(path)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")   # POSIX: files end with a newline


def write_markdown(report: Dict[str, Any], path: str) -> None:
    """
    Write the Markdown rendering of *report* to *path*.

    Args:
        report: The report dict from :func:`build_report`.
        path:   Destination file path (parent directories created if needed).
    """
    _ensure_parent_dirs(path)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_markdown(report))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pq_witnessbench",
        description=(
            "PQ-WitnessBench: Bitcoin-shaped post-quantum witness resource-cost harness.\n\n"
            "DISCLAIMER: Experimental. Not consensus validation. Not a cryptographic\n"
            "implementation. Results are profile-based and assumption-driven."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 pq_witnessbench.py --profile profiles/mldsa65_witness_v3.json\n"
            "  python3 pq_witnessbench.py \\\n"
            "      --profile  profiles/mldsa65_witness_v3.json \\\n"
            "      --baseline profiles/p2wpkh_baseline.json \\\n"
            "      --inputs 1 --outputs 1 --feerate 10 \\\n"
            "      --json-out reports/mldsa65_1in1out.json \\\n"
            "      --md-out   reports/mldsa65_1in1out.md"
        ),
    )
    parser.add_argument(
        "--profile",
        required=True,
        metavar="PATH",
        help="Path to the JSON profile file to benchmark.",
    )
    parser.add_argument(
        "--inputs",
        type=int,
        default=1,
        metavar="N",
        help="Number of transaction inputs (default: 1, min: 1).",
    )
    parser.add_argument(
        "--outputs",
        type=int,
        default=1,
        metavar="N",
        help="Number of transaction outputs (default: 1, min: 1).",
    )
    parser.add_argument(
        "--feerate",
        type=float,
        default=10.0,
        metavar="SAT_PER_VB",
        help="Fee rate in sat/vB (default: 10, must be > 0).",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        metavar="PATH",
        help="Optional path to a second profile for side-by-side comparison.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        dest="json_out",
        metavar="PATH",
        help="Write the JSON report to this file.",
    )
    parser.add_argument(
        "--md-out",
        default=None,
        dest="md_out",
        metavar="PATH",
        help="Write the Markdown report to this file.",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Print a compact summary to stdout even when writing to files.",
    )
    return parser


def _print_summary(result: Dict[str, Any], comparison: Optional[Dict[str, Any]]) -> None:
    """Print a compact human-readable summary to stdout."""
    r = result
    sep = "=" * 62
    print(f"\n{sep}")
    print(f"  PQ-WitnessBench v{HARNESS_VERSION} — {r['display_name']}")
    print(sep)
    print(f"  Inputs:  {r['inputs']:>6}  |  Outputs: {r['outputs']}")
    print(f"  Feerate: {r['feerate_sat_per_vb']:>6} sat/vB")
    print()
    print(f"  Sig bytes / input  : {_fmt_int(r['per_input_sig_bytes'])}")
    print(f"  Pubkey bytes / input: {_fmt_int(r['per_input_pubkey_bytes'])}")
    print(f"  Witness / input    : {_fmt_int(r['per_input_witness_bytes'])} B")
    print(f"  Stripped           : {_fmt_int(r['stripped_bytes'])} B")
    print(f"  Serialized         : {_fmt_int(r['serialized_bytes'])} B")
    print(f"  Weight             : {_fmt_int(r['weight_units'])} WU")
    print(f"  vbytes             : {_fmt_int(r['vbytes'])} vB")
    print(f"  Fee estimate       : {_fmt_int(r['fee_sats'])} sat")
    print()
    print(f"  Max inputs (relay 400 kWU) : {_fmt_int(r['max_inputs_under_relay_limit_400kWU'])}")
    print(f"  Max inputs (block   4 MWU) : {_fmt_int(r['max_inputs_under_block_limit_4MWU'])}")
    if comparison:
        print()
        print(f"  vs {comparison['vs_profile']}:")
        print(f"    vbytes ratio  : {_fmt_ratio(comparison['vbytes_ratio'])}")
        print(f"    fee ratio     : {_fmt_ratio(comparison['fee_ratio'])}")
        print(f"    sig ratio     : {_fmt_ratio(comparison['sig_size_ratio'])}")
    if r["assumptions_are_draft"]:
        print()
        print("  ⚠  DRAFT assumptions — figures may change when the proposal is finalised.")
    print(f"{sep}\n")


def main(argv: Optional[List[str]] = None) -> int:
    """
    CLI entry point.

    Args:
        argv: Argument list (defaults to ``sys.argv[1:]``). Exposed for testing.

    Returns:
        Exit code: 0 on success, 1 on user error, 2 on internal error.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        validate_inputs(args.inputs, args.outputs, args.feerate)
    except InputError as exc:
        parser.error(str(exc))   # prints usage + message, exits with code 2

    try:
        profile = load_profile(args.profile)
    except ProfileError as exc:
        print(f"[pq-witnessbench] ERROR: {exc}", file=sys.stderr)
        return 1

    result = compute(profile, args.inputs, args.outputs, args.feerate)

    # --- Optional baseline comparison ----------------------------------------
    comparison: Optional[Dict[str, Any]] = None
    if args.baseline:
        try:
            bl_profile = load_profile(args.baseline)
        except ProfileError as exc:
            print(f"[pq-witnessbench] ERROR (baseline): {exc}", file=sys.stderr)
            return 1
        bl_result  = compute(bl_profile, args.inputs, args.outputs, args.feerate)
        comparison = compare_to_baseline(result, bl_result)

    # --- Assemble report ------------------------------------------------------
    cli_args_record = {
        "profile":  args.profile,
        "inputs":   args.inputs,
        "outputs":  args.outputs,
        "feerate":  args.feerate,
        "baseline": args.baseline,
    }
    generated_at = datetime.now(timezone.utc).isoformat()
    report = build_report(result, profile, comparison, cli_args_record,
                          generated_at=generated_at)

    # --- Write outputs --------------------------------------------------------
    wrote_file = False

    if args.json_out:
        write_json(report, args.json_out)
        print(f"[pq-witnessbench] JSON  → {args.json_out}", file=sys.stderr)
        wrote_file = True

    if args.md_out:
        write_markdown(report, args.md_out)
        print(f"[pq-witnessbench] MD    → {args.md_out}", file=sys.stderr)
        wrote_file = True

    # Print summary if requested, or if no output file was written.
    if args.pretty or not wrote_file:
        _print_summary(result, comparison)

    return 0


if __name__ == "__main__":
    sys.exit(main())
