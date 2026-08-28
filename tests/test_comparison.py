"""
Unit tests for pq_witnessbench.comparison (baseline ratios, multipliers).
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pq_witnessbench.calculator import compute
from pq_witnessbench.comparison import compare_results, compare_to_baseline
from pq_witnessbench.models import ComparisonResult


def make_profile(sig_bytes: int, pubkey_bytes: int, name: str = "profile") -> dict:
    return {
        "schema_version": "1",
        "profile_id": name,
        "display_name": name,
        "sig_scheme": "Test",
        "per_input": {
            "sig_bytes": sig_bytes,
            "pubkey_bytes": pubkey_bytes,
            "witness_overhead_bytes": 4,
            "base_input_bytes": 41,
        },
        "per_output": {
            "scriptpubkey_bytes": 34,
            "base_output_bytes": 9,
        },
        "tx_overhead": {
            "version_bytes": 4,
            "locktime_bytes": 4,
            "input_count_varint_bytes": 1,
            "output_count_varint_bytes": 1,
            "segwit_marker_flag_bytes": 2,
        },
        "weight_model": {
            "non_witness_weight_factor": 4,
            "witness_weight_factor": 1,
        },
    }


class TestComparison(unittest.TestCase):

    def setUp(self):
        self.pq = make_profile(sig_bytes=3309, pubkey_bytes=1952, name="mldsa65")
        self.bl = make_profile(sig_bytes=64, pubkey_bytes=32, name="p2wpkh")

    def test_pq_ratios_greater_than_one(self):
        r_pq = compute(self.pq, 1, 1, 10.0)
        r_bl = compute(self.bl, 1, 1, 10.0)
        cmp = compare_to_baseline(r_pq, r_bl)

        self.assertGreater(cmp["vbytes_ratio"], 5.0)
        self.assertGreater(cmp["fee_ratio"], 5.0)
        self.assertGreater(cmp["sig_size_ratio"], 10.0)
        self.assertGreater(cmp["witness_size_ratio"], 5.0)

    def test_self_comparison_is_one(self):
        r = compute(self.pq, 1, 1, 10.0)
        cmp = compare_to_baseline(r, r)
        self.assertAlmostEqual(cmp["vbytes_ratio"], 1.0)
        self.assertAlmostEqual(cmp["fee_ratio"], 1.0)
        self.assertAlmostEqual(cmp["sig_size_ratio"], 1.0)

    def test_compare_results_returns_model(self):
        r_pq = compute(self.pq, 1, 1, 10.0)
        r_bl = compute(self.bl, 1, 1, 10.0)
        res = compare_results(r_pq, r_bl)
        self.assertIsInstance(res, ComparisonResult)
        self.assertEqual(res.vs_profile, "p2wpkh")

    def test_zero_denominator_returns_none(self):
        zero_bl = make_profile(sig_bytes=0, pubkey_bytes=0, name="zero")
        r_pq = compute(self.pq, 1, 1, 10.0)
        r_bl = compute(zero_bl, 1, 1, 10.0)
        cmp = compare_to_baseline(r_pq, r_bl)
        self.assertIsNone(cmp["sig_size_ratio"])
        self.assertIsNone(cmp["pubkey_size_ratio"])


if __name__ == "__main__":
    unittest.main()
