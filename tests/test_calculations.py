#!/usr/bin/env python3
"""
tests/test_calculations.py
--------------------------
Unit tests for the PQ-WitnessBench calculation engine.
Zero external dependencies — uses stdlib `unittest` only.

Run:
    python3 -m unittest tests/test_calculations.py -v
"""

import sys
import os
import math
import unittest

# Add project root to path so we can import pq_witnessbench
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pq_witnessbench import compute, load_profile, compare_to_baseline, RELAY_LIMIT_WU, BLOCK_LIMIT_WU

# ---------------------------------------------------------------------------
# Minimal inline profiles so tests don't depend on file I/O
# ---------------------------------------------------------------------------

_MLDSA65_PROFILE = {
    "schema_version": "1",
    "profile_id": "mldsa65_witness_v3",
    "display_name": "ML-DSA-65 Witness v3 (test)",
    "sig_scheme": "ML-DSA-65",
    "assumptions_are_draft": True,
    "per_input": {
        "sig_bytes": 3309,
        "pubkey_bytes": 1952,
        "witness_overhead_bytes": 12,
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

_MLDSA87_PROFILE = {
    "schema_version": "1",
    "profile_id": "mldsa87_observed_payload",
    "display_name": "ML-DSA-87 Observed (test)",
    "sig_scheme": "ML-DSA-87",
    "assumptions_are_draft": False,
    "per_input": {
        "sig_bytes": 4627,
        "pubkey_bytes": 2592,
        "witness_overhead_bytes": 12,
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

_P2WPKH_PROFILE = {
    "schema_version": "1",
    "profile_id": "p2wpkh_baseline",
    "display_name": "P2WPKH Baseline (test)",
    "sig_scheme": "Schnorr",
    "assumptions_are_draft": False,
    "per_input": {
        "sig_bytes": 64,
        "pubkey_bytes": 32,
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


class TestWeightModel(unittest.TestCase):
    """Tests for the core weight / vbytes calculation."""

    def test_mldsa65_1in1out_weight_near_5600_wu(self):
        """ML-DSA-65 simple spend should land near ~5600 WU (project spec target)."""
        r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        # Project spec: "~5600 WU". Allow ±200 WU tolerance.
        self.assertAlmostEqual(r["weight_units"], 5600, delta=200,
                               msg=f"WU was {r['weight_units']}")

    def test_mldsa65_1in1out_vbytes_near_1400(self):
        """ML-DSA-65 simple spend should land near ~1400 vbytes (project spec target)."""
        r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        self.assertAlmostEqual(r["vbytes"], 1400, delta=50,
                               msg=f"vbytes was {r['vbytes']}")

    def test_vbytes_equals_ceil_weight_over_4(self):
        """vbytes must always equal ceil(weight / 4)."""
        for profile in [_MLDSA65_PROFILE, _MLDSA87_PROFILE, _P2WPKH_PROFILE]:
            for n in [1, 10, 100]:
                r = compute(profile, n_inputs=n, n_outputs=1, feerate=10)
                expected_vb = math.ceil(r["weight_units"] / 4)
                self.assertEqual(r["vbytes"], expected_vb,
                                 msg=f"Profile {profile['profile_id']}, inputs={n}")

    def test_weight_formula(self):
        """
        Weight = (non_witness_bytes * 4) + (witness_bytes * 1).
        Manually verify for ML-DSA-65 1-in 1-out.
        """
        r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        # non_witness = base_bytes; witness = witness_bytes_total
        expected_weight = (r["base_bytes"] * 4) + (r["witness_bytes_total"] * 1)
        self.assertEqual(r["weight_units"], expected_weight)

    def test_serialized_equals_base_plus_witness(self):
        """serialized_bytes = base_bytes + witness_bytes_total."""
        for profile in [_MLDSA65_PROFILE, _MLDSA87_PROFILE, _P2WPKH_PROFILE]:
            r = compute(profile, n_inputs=3, n_outputs=2, feerate=10)
            self.assertEqual(r["serialized_bytes"],
                             r["base_bytes"] + r["witness_bytes_total"])

    def test_stripped_less_than_serialized(self):
        """Stripped bytes (no witness) must be less than serialized bytes."""
        r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        self.assertLess(r["stripped_bytes"], r["serialized_bytes"])


class TestFeeCalculation(unittest.TestCase):
    """Tests for fee estimation."""

    def test_fee_equals_ceil_vbytes_times_feerate(self):
        """fee_sats must equal ceil(vbytes * feerate)."""
        for feerate in [1, 5, 10, 50, 100]:
            r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=feerate)
            expected_fee = math.ceil(r["vbytes"] * feerate)
            self.assertEqual(r["fee_sats"], expected_fee,
                             msg=f"feerate={feerate}")

    def test_fee_scales_with_inputs(self):
        """Fee for 10 inputs should be approximately 10× fee for 1 input."""
        r1  = compute(_MLDSA65_PROFILE, n_inputs=1,  n_outputs=1, feerate=10)
        r10 = compute(_MLDSA65_PROFILE, n_inputs=10, n_outputs=1, feerate=10)
        ratio = r10["fee_sats"] / r1["fee_sats"]
        # Not exactly 10× because of fixed overhead, but should be close
        self.assertGreater(ratio, 9.0)
        self.assertLess(ratio, 11.0)


class TestBlockCapacity(unittest.TestCase):
    """Tests for block/relay capacity estimates."""

    def test_max_inputs_relay_bounded_by_400kwu(self):
        """
        (fixed_overhead_weight + max_relay * per_input_weight) must be <= 400,000 WU.
        """
        r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        n = r["max_inputs_under_relay_limit_400kWU"]
        r_at_max = compute(_MLDSA65_PROFILE, n_inputs=n, n_outputs=1, feerate=10)
        self.assertLessEqual(r_at_max["weight_units"], RELAY_LIMIT_WU,
                             msg=f"At max_relay ({n} inputs), WU={r_at_max['weight_units']}")

    def test_max_inputs_block_bounded_by_4mwu(self):
        """
        (fixed_overhead_weight + max_block * per_input_weight) must be <= 4,000,000 WU.
        """
        r = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        n = r["max_inputs_under_block_limit_4MWU"]
        r_at_max = compute(_MLDSA65_PROFILE, n_inputs=n, n_outputs=1, feerate=10)
        self.assertLessEqual(r_at_max["weight_units"], BLOCK_LIMIT_WU,
                             msg=f"At max_block ({n} inputs), WU={r_at_max['weight_units']}")

    def test_p2wpkh_block_capacity_much_higher_than_mldsa65(self):
        """Baseline should fit far more inputs per block than ML-DSA-65."""
        r_pq = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        r_bl = compute(_P2WPKH_PROFILE,  n_inputs=1, n_outputs=1, feerate=10)
        self.assertGreater(r_bl["max_inputs_under_block_limit_4MWU"],
                           r_pq["max_inputs_under_block_limit_4MWU"] * 5)

    def test_mldsa87_per_input_larger_than_mldsa65(self):
        """ML-DSA-87 per-input witness must be larger than ML-DSA-65."""
        r65 = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        r87 = compute(_MLDSA87_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        self.assertGreater(r87["per_input_witness_bytes"], r65["per_input_witness_bytes"])


class TestDeterminism(unittest.TestCase):
    """Results must be identical across repeated calls."""

    def test_repeated_calls_same_result(self):
        """Running compute() twice with the same args must return identical dicts."""
        r1 = compute(_MLDSA65_PROFILE, n_inputs=5, n_outputs=2, feerate=15)
        r2 = compute(_MLDSA65_PROFILE, n_inputs=5, n_outputs=2, feerate=15)
        self.assertEqual(r1, r2)


class TestMldsa87ObservedScale(unittest.TestCase):
    """ML-DSA-87 4000-input result should reflect ~7268 bytes/input."""

    def test_per_input_witness_bytes_near_7268(self):
        """
        The KVANTA5 stress test showed ~7268 bytes per input.
        Our profile: sig=4627 + pubkey=2592 + overhead=12 = 7231 B/input.
        Allow ±200 bytes tolerance for overhead modelling variance.
        """
        r = compute(_MLDSA87_PROFILE, n_inputs=4000, n_outputs=1, feerate=10)
        self.assertAlmostEqual(r["per_input_witness_bytes"], 7268, delta=200,
                               msg=f"Got {r['per_input_witness_bytes']}")


class TestComparison(unittest.TestCase):
    """Tests for the baseline comparison helper."""

    def test_comparison_ratios_greater_than_one_for_pq(self):
        """PQ vbytes and fee ratios vs baseline must be >> 1."""
        r_pq = compute(_MLDSA65_PROFILE, n_inputs=1, n_outputs=1, feerate=10)
        r_bl = compute(_P2WPKH_PROFILE,  n_inputs=1, n_outputs=1, feerate=10)
        cmp  = compare_to_baseline(r_pq, r_bl)
        self.assertGreater(cmp["vbytes_ratio"],   5.0)
        self.assertGreater(cmp["fee_ratio"],      5.0)
        self.assertGreater(cmp["sig_size_ratio"], 10.0)


if __name__ == "__main__":
    unittest.main()
