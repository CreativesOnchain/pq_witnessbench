"""
Command Line Interface (CLI) driver for PQ-WitnessBench.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pq_witnessbench.calculator import compute, validate_inputs
from pq_witnessbench.comparison import compare_to_baseline
from pq_witnessbench.constants import HARNESS_VERSION
from pq_witnessbench.exceptions import InputError, ProfileError
from pq_witnessbench.io import write_json, write_markdown
from pq_witnessbench.profiles import load_profile
from pq_witnessbench.renderer import print_summary
from pq_witnessbench.reports import build_report


def build_parser() -> argparse.ArgumentParser:
    """Construct argument parser."""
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
            "  python3 -m pq_witnessbench --profile profiles/mldsa65_witness_v3.json\n"
            "  python3 -m pq_witnessbench \\\n"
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
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {HARNESS_VERSION}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """
    CLI entry point.

    Returns:
        Exit code: 0 on success, 1 on profile/runtime error, 2 on argument validation error.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        validate_inputs(args.inputs, args.outputs, args.feerate)
    except InputError as exc:
        parser.error(str(exc))

    try:
        profile = load_profile(args.profile)
    except ProfileError as exc:
        print(f"[pq-witnessbench] ERROR: {exc}", file=sys.stderr)
        return 1

    result = compute(profile, args.inputs, args.outputs, args.feerate)

    comparison: Optional[Dict[str, Any]] = None
    if args.baseline:
        try:
            bl_profile = load_profile(args.baseline)
        except ProfileError as exc:
            print(f"[pq-witnessbench] ERROR (baseline): {exc}", file=sys.stderr)
            return 1
        bl_result = compute(bl_profile, args.inputs, args.outputs, args.feerate)
        comparison = compare_to_baseline(result, bl_result)

    cli_args_record = {
        "profile": args.profile,
        "inputs": args.inputs,
        "outputs": args.outputs,
        "feerate": args.feerate,
        "baseline": args.baseline,
    }
    generated_at = datetime.now(timezone.utc).isoformat()
    report = build_report(
        result,
        profile,
        comparison,
        cli_args_record,
        generated_at=generated_at,
    )

    wrote_file = False

    if args.json_out:
        write_json(report, args.json_out)
        print(f"[pq-witnessbench] JSON  → {args.json_out}", file=sys.stderr)
        wrote_file = True

    if args.md_out:
        write_markdown(report, args.md_out)
        print(f"[pq-witnessbench] MD    → {args.md_out}", file=sys.stderr)
        wrote_file = True

    if args.pretty or not wrote_file:
        print_summary(result, comparison)

    return 0
