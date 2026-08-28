#!/usr/bin/env python3
"""
PQ-WitnessBench v0.1
====================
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
  - comparison to the P2WPKH Schnorr baseline

Usage
-----
  python3 pq_witnessbench.py \\
      --profile profiles/mldsa65_witness_v3.json \\
      --inputs 1 \\
      --outputs 1 \\
      --feerate 10 \\
      --json-out reports/mldsa65_1in1out.json \\
      --md-out  reports/mldsa65_1in1out.md

Requirements
------------
  Python >= 3.8. Zero external dependencies (stdlib only).
"""

import argparse
import json
import math
import os
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Constants (Bitcoin consensus / policy)
# ---------------------------------------------------------------------------
RELAY_LIMIT_WU = 400_000      # Bitcoin Core default relay limit per transaction
BLOCK_LIMIT_WU = 4_000_000    # Consensus max block weight
HARNESS_VERSION = "0.1.0"
PROFILE_SCHEMA_VERSION = "1"


# ---------------------------------------------------------------------------
# Profile loading & validation
# ---------------------------------------------------------------------------

def load_profile(path: str) -> dict:
    """Load and minimally validate a JSON profile."""
    if not os.path.isfile(path):
        sys.exit(f"[error] Profile not found: {path}")

    with open(path, "r", encoding="utf-8") as fh:
        try:
            profile = json.load(fh)
        except json.JSONDecodeError as exc:
            sys.exit(f"[error] Invalid JSON in profile {path}: {exc}")

    required_keys = {"schema_version", "profile_id", "display_name",
                     "per_input", "per_output", "tx_overhead", "weight_model"}
    missing = required_keys - profile.keys()
    if missing:
        sys.exit(f"[error] Profile {path} is missing keys: {missing}")

    if profile.get("schema_version") != PROFILE_SCHEMA_VERSION:
        print(f"[warning] Profile schema_version '{profile.get('schema_version')}' "
              f"!= expected '{PROFILE_SCHEMA_VERSION}'. Results may differ.",
              file=sys.stderr)

    return profile


# ---------------------------------------------------------------------------
# Core calculation engine
# ---------------------------------------------------------------------------

def compute(profile: dict, n_inputs: int, n_outputs: int, feerate: float) -> dict:
    """
    Compute Bitcoin-shaped resource costs for a transaction modelled by `profile`.

    Weight model (SegWit):
      weight = (non_witness_bytes × non_witness_factor) + (witness_bytes × witness_factor)
      vbytes = ceil(weight / 4)

    No cryptographic operations are performed. All sizes come from the profile.
    """
    pi = profile["per_input"]
    po = profile["per_output"]
    ov = profile["tx_overhead"]
    wm = profile["weight_model"]

    nw_factor = wm["non_witness_weight_factor"]   # 4 for Bitcoin
    w_factor  = wm["witness_weight_factor"]        # 1 for Bitcoin

    # --- Witness bytes per input -------------------------------------------------
    # Each input's witness: [ sig, pubkey ] plus per-item length varints + item count
    per_input_witness_bytes = (
        pi["sig_bytes"]
        + pi["pubkey_bytes"]
        + pi["witness_overhead_bytes"]
    )

    # --- Non-witness (base) transaction bytes ------------------------------------
    # Fixed overhead
    base_overhead = (
        ov["version_bytes"]
        + ov["locktime_bytes"]
        + ov["input_count_varint_bytes"]
        + ov["output_count_varint_bytes"]
        + ov["segwit_marker_flag_bytes"]
    )

    # Per-input base bytes (outpoint + scriptSig empty + sequence)
    base_inputs = n_inputs * pi["base_input_bytes"]

    # Per-output bytes (value + length varint + scriptPubKey)
    per_output_bytes = po["base_output_bytes"] + po["scriptpubkey_bytes"]
    base_outputs = n_outputs * per_output_bytes

    base_bytes = base_overhead + base_inputs + base_outputs

    # --- Witness total -----------------------------------------------------------
    witness_bytes_total = n_inputs * per_input_witness_bytes

    # --- Serialized (raw byte) size ----------------------------------------------
    # Full serialized tx includes witness data
    serialized_bytes = base_bytes + witness_bytes_total

    # --- Stripped size (non-witness only) ----------------------------------------
    # Stripped = serialized without the witness fields and segwit marker/flag
    stripped_bytes = serialized_bytes - witness_bytes_total - ov["segwit_marker_flag_bytes"]

    # --- Weight units and vbytes ------------------------------------------------
    weight_units = (base_bytes * nw_factor) + (witness_bytes_total * w_factor)
    vbytes = math.ceil(weight_units / 4)

    # --- Fee estimate -----------------------------------------------------------
    fee_sats = math.ceil(vbytes * feerate)

    # --- Block/relay capacity estimates -----------------------------------------
    # How many inputs can fit in one relay-limit or full-block transaction?
    # We solve: (fixed_base_weight + n * per_input_weight) <= limit
    # per_input_weight = base_input_bytes * nw_factor + witness_bytes * w_factor
    fixed_base_weight = (base_overhead * nw_factor) + (n_outputs * per_output_bytes * nw_factor)
    per_input_weight  = (pi["base_input_bytes"] * nw_factor) + (per_input_witness_bytes * w_factor)

    max_inputs_relay = max(0, math.floor((RELAY_LIMIT_WU - fixed_base_weight) / per_input_weight))
    max_inputs_block = max(0, math.floor((BLOCK_LIMIT_WU - fixed_base_weight) / per_input_weight))

    return {
        "profile_id":            profile["profile_id"],
        "display_name":          profile["display_name"],
        "sig_scheme":            profile.get("sig_scheme", "unknown"),
        "assumptions_are_draft": profile.get("assumptions_are_draft", False),
        "inputs":                n_inputs,
        "outputs":               n_outputs,
        "feerate_sat_per_vb":    feerate,

        # Size metrics
        "per_input_witness_bytes": per_input_witness_bytes,
        "per_input_sig_bytes":     pi["sig_bytes"],
        "per_input_pubkey_bytes":  pi["pubkey_bytes"],
        "witness_bytes_total":     witness_bytes_total,
        "base_bytes":              base_bytes,
        "stripped_bytes":          stripped_bytes,
        "serialized_bytes":        serialized_bytes,

        # Weight / fee
        "weight_units":   weight_units,
        "vbytes":         vbytes,
        "fee_sats":       fee_sats,

        # Block capacity
        "max_inputs_under_relay_limit_400kWU": max_inputs_relay,
        "max_inputs_under_block_limit_4MWU":   max_inputs_block,

        # Metadata
        "relay_limit_WU": RELAY_LIMIT_WU,
        "block_limit_WU": BLOCK_LIMIT_WU,
    }


# ---------------------------------------------------------------------------
# Comparison helper
# ---------------------------------------------------------------------------

def compare_to_baseline(result: dict, baseline: dict) -> dict:
    """Return simple multipliers vs a baseline profile result."""
    def _ratio(a, b):
        return round(a / b, 2) if b else None

    return {
        "vs_profile":          baseline["profile_id"],
        "vbytes_ratio":        _ratio(result["vbytes"],          baseline["vbytes"]),
        "weight_ratio":        _ratio(result["weight_units"],     baseline["weight_units"]),
        "fee_ratio":           _ratio(result["fee_sats"],         baseline["fee_sats"]),
        "sig_size_ratio":      _ratio(result["per_input_sig_bytes"],    baseline["per_input_sig_bytes"]),
        "pubkey_size_ratio":   _ratio(result["per_input_pubkey_bytes"], baseline["per_input_pubkey_bytes"]),
        "witness_size_ratio":  _ratio(result["per_input_witness_bytes"],baseline["per_input_witness_bytes"]),
    }


# ---------------------------------------------------------------------------
# Output formatters
# ---------------------------------------------------------------------------

def build_json_output(result: dict, profile: dict, comparison: dict | None,
                      cli_args: dict) -> dict:
    """Build the full JSON report dict."""
    return {
        "harness":    "PQ-WitnessBench",
        "version":    HARNESS_VERSION,
        "generated":  datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "EXPERIMENTAL. Not consensus validation. Not a cryptographic implementation. "
            "Results are profile-based and assumption-driven. "
            "No transaction represented here is claimed to be consensus-valid on Bitcoin."
        ),
        "cli_args":   cli_args,
        "profile_source": profile.get("source", ""),
        "profile_notes":  profile.get("notes", []),
        "result":     result,
        "comparison_to_baseline": comparison,
    }


def _fmt_int(n: int) -> str:
    return f"{n:,}"


def _fmt_ratio(r) -> str:
    return f"{r:.2f}×" if r is not None else "n/a"


def build_markdown(json_report: dict) -> str:
    """Render a human-readable Markdown report from the JSON report."""
    r   = json_report["result"]
    cmp = json_report["comparison_to_baseline"]
    ts  = json_report["generated"]
    draft_warn = "\n> ⚠️ **Draft assumptions** — figures are based on an active BIP draft and may change.\n" \
                 if r["assumptions_are_draft"] else ""

    # --- Comparison table rows --------------------------------------------------
    cmp_section = ""
    if cmp:
        cmp_section = f"""
## Comparison to {cmp['vs_profile']}

| Metric | Ratio |
|--------|-------|
| vbytes | {_fmt_ratio(cmp['vbytes_ratio'])} |
| Weight units | {_fmt_ratio(cmp['weight_ratio'])} |
| Fee (same feerate) | {_fmt_ratio(cmp['fee_ratio'])} |
| Signature size | {_fmt_ratio(cmp['sig_size_ratio'])} |
| Public key size | {_fmt_ratio(cmp['pubkey_size_ratio'])} |
| Total witness / input | {_fmt_ratio(cmp['witness_size_ratio'])} |
"""

    notes_md = ""
    if json_report.get("profile_notes"):
        notes_md = "\n## Profile Notes\n\n" + "\n".join(
            f"- {n}" for n in json_report["profile_notes"]
        ) + "\n"

    return f"""# PQ-WitnessBench Report

> **EXPERIMENTAL** — Not consensus validation. Not a cryptographic implementation.
> Results are profile-based and assumption-driven. No transaction represented here
> is claimed to be consensus-valid on Bitcoin.
{draft_warn}
---

## Profile

| Field | Value |
|-------|-------|
| Profile ID | `{r['profile_id']}` |
| Display Name | {r['display_name']} |
| Signature Scheme | {r['sig_scheme']} |
| Source | {json_report.get('profile_source', '')} |
| Generated | {ts} |
| Harness Version | {json_report['version']} |

---

## Transaction Parameters

| Field | Value |
|-------|-------|
| Inputs | {_fmt_int(r['inputs'])} |
| Outputs | {_fmt_int(r['outputs'])} |
| Feerate | {r['feerate_sat_per_vb']} sat/vB |

---

## Size Metrics

| Metric | Bytes |
|--------|-------|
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
|--------|-------|
| **Weight units (WU)** | **{_fmt_int(r['weight_units'])}** |
| **Virtual bytes (vbytes)** | **{_fmt_int(r['vbytes'])}** |
| Fee estimate | {_fmt_int(r['fee_sats'])} sat @ {r['feerate_sat_per_vb']} sat/vB |

---

## Block Capacity Estimates

| Limit | Max Inputs |
|-------|------------|
| Relay limit ({_fmt_int(r['relay_limit_WU'])} WU) | {_fmt_int(r['max_inputs_under_relay_limit_400kWU'])} |
| Block limit ({_fmt_int(r['block_limit_WU'])} WU) | {_fmt_int(r['max_inputs_under_block_limit_4MWU'])} |

> These are capacity estimates for {r['outputs']} output(s). Actual limits depend on
> Bitcoin's relay policy and consensus rules at the time any proposal is considered.
{cmp_section}{notes_md}
---

*Generated by [PQ-WitnessBench v{json_report['version']}](https://github.com/your-org/pq-witnessbench)*
"""


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        prog="pq_witnessbench",
        description=(
            "PQ-WitnessBench: Bitcoin-shaped post-quantum witness resource-cost harness.\n\n"
            "DISCLAIMER: Experimental. Not consensus validation. Not a cryptographic "
            "implementation. Results are profile-based and assumption-driven."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--profile",    required=True, help="Path to a JSON profile file.")
    p.add_argument("--inputs",     type=int,   default=1,  help="Number of transaction inputs (default: 1).")
    p.add_argument("--outputs",    type=int,   default=1,  help="Number of transaction outputs (default: 1).")
    p.add_argument("--feerate",    type=float, default=10, help="Feerate in sat/vB (default: 10).")
    p.add_argument("--baseline",   default=None,
                   help="Optional path to a baseline profile JSON for comparison.")
    p.add_argument("--json-out",   default=None, dest="json_out",
                   help="Write JSON report to this file path.")
    p.add_argument("--md-out",     default=None, dest="md_out",
                   help="Write Markdown report to this file path.")
    p.add_argument("--pretty",     action="store_true",
                   help="Print a summary to stdout even when writing to files.")
    return p.parse_args()


def ensure_dir(path: str):
    """Create parent directories for a file path if they don't exist."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def main():
    args = parse_args()

    profile  = load_profile(args.profile)
    result   = compute(profile, args.inputs, args.outputs, args.feerate)

    # Optional baseline comparison
    comparison = None
    if args.baseline:
        bl_profile = load_profile(args.baseline)
        bl_result  = compute(bl_profile, args.inputs, args.outputs, args.feerate)
        comparison = compare_to_baseline(result, bl_result)

    cli_args_dict = {
        "profile":  args.profile,
        "inputs":   args.inputs,
        "outputs":  args.outputs,
        "feerate":  args.feerate,
        "baseline": args.baseline,
    }

    json_report = build_json_output(result, profile, comparison, cli_args_dict)
    md_report   = build_markdown(json_report)

    # --- Write outputs ----------------------------------------------------------
    wrote_something = False

    if args.json_out:
        ensure_dir(args.json_out)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(json_report, fh, indent=2, sort_keys=True, ensure_ascii=False)
        print(f"[pq-witnessbench] JSON report written to: {args.json_out}")
        wrote_something = True

    if args.md_out:
        ensure_dir(args.md_out)
        with open(args.md_out, "w", encoding="utf-8") as fh:
            fh.write(md_report)
        print(f"[pq-witnessbench] Markdown report written to: {args.md_out}")
        wrote_something = True

    # Always print a compact summary (or when --pretty is set)
    if args.pretty or not wrote_something:
        r = result
        print(f"\n{'='*60}")
        print(f"  PQ-WitnessBench v{HARNESS_VERSION} — {r['display_name']}")
        print(f"{'='*60}")
        print(f"  Inputs:           {r['inputs']}  |  Outputs: {r['outputs']}")
        print(f"  Feerate:          {r['feerate_sat_per_vb']} sat/vB")
        print(f"  Sig bytes/input:  {_fmt_int(r['per_input_sig_bytes'])}")
        print(f"  Pubkey bytes/in:  {_fmt_int(r['per_input_pubkey_bytes'])}")
        print(f"  Witness/input:    {_fmt_int(r['per_input_witness_bytes'])} B")
        print(f"  Serialized:       {_fmt_int(r['serialized_bytes'])} B")
        print(f"  Weight:           {_fmt_int(r['weight_units'])} WU")
        print(f"  vbytes:           {_fmt_int(r['vbytes'])} vB")
        print(f"  Fee estimate:     {_fmt_int(r['fee_sats'])} sat")
        print(f"  Max inputs (relay 400kWU): {_fmt_int(r['max_inputs_under_relay_limit_400kWU'])}")
        print(f"  Max inputs (block  4MWU):  {_fmt_int(r['max_inputs_under_block_limit_4MWU'])}")
        if comparison:
            print(f"\n  vs {comparison['vs_profile']}:")
            print(f"    vbytes ratio:  {_fmt_ratio(comparison['vbytes_ratio'])}")
            print(f"    fee ratio:     {_fmt_ratio(comparison['fee_ratio'])}")
            print(f"    sig ratio:     {_fmt_ratio(comparison['sig_size_ratio'])}")
        if r["assumptions_are_draft"]:
            print("\n  ⚠ DRAFT assumptions — figures may change.")
        print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
