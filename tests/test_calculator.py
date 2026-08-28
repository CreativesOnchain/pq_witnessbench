"""
Unit tests for pq_witnessbench.calculator (weight, sizing, fee, capacity).
"""

from __future__ import annotations

import math
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pq_witnessbench.calculator import compute, compute_result, validate_inputs
from pq_witnessbench.constants import BLOCK_LIMIT_WU, RELAY_LIMIT_WU
from pq_witnessbench.exceptions import InputError


def make_profile(
    profile_id: str = "test_profile",
    sig_bytes: int = 100,
    pubkey_bytes: int = 50,
    witness_overhead: int = 4,
    base_input: int = 41,
    scriptpubkey: int = 34,
    base_output: int = 9,
    nw_factor: int = 4,
    w_factor: int = 1,
    draft: bool = False,
) -> dict:
    return {
        "schema_version": "1",
        "profile_id": profile_id,
        "display_name": f"Test profile: {profile_id}",
        "sig_scheme": "Test",
        "source": "unit test",
        "assumptions_are_draft": draft,
        "per_input": {
            "sig_bytes": sig_bytes,
            "pubkey_bytes": pubkey_bytes,
            "witness_overhead_bytes": witness_overhead,
            "base_input_bytes": base_input,
        },
        "per_output": {
            "scriptpubkey_bytes": scriptpubkey,
            "base_output_bytes": base_output,
        },
        "tx_overhead": {
            "version_bytes": 4,
            "locktime_bytes": 4,
            "input_count_varint_bytes": 1,
            "output_count_varint_bytes": 1,
            "segwit_marker_flag_bytes": 2,
        },
        "weight_model": {
            "non_witness_weight_factor": nw_factor,
            "witness_weight_factor": w_factor,
        },
    }


MLDSA65 = make_profile(
    "mldsa65_witness_v3",
    sig_bytes=3309,
    pubkey_bytes=1952,
    witness_overhead=12,
    base_input=41,
    draft=True,
)

MLDSA87 = make_profile(
    "mldsa87_observed_payload",
    sig_bytes=4627,
    pubkey_bytes=2592,
    witness_overhead=12,
    base_input=41,
    draft=False,
)

P2WPKH = make_profile(
    "p2wpkh_baseline",
    sig_bytes=64,
    pubkey_bytes=32,
    witness_overhead=4,
    base_input=41,
    draft=False,
)


class TestInputValidation(unittest.TestCase):

    def test_valid_inputs_no_error(self):
        validate_inputs(1, 1, 10.0)

    def test_zero_inputs_raises(self):
        with self.assertRaises(InputError):
            validate_inputs(0, 1, 10.0)

    def test_negative_inputs_raises(self):
        with self.assertRaises(InputError):
            validate_inputs(-1, 1, 10.0)

    def test_zero_outputs_raises(self):
        with self.assertRaises(InputError):
            validate_inputs(1, 0, 10.0)

    def test_zero_feerate_raises(self):
        with self.assertRaises(InputError):
            validate_inputs(1, 1, 0.0)

    def test_negative_feerate_raises(self):
        with self.assertRaises(InputError):
            validate_inputs(1, 1, -1.0)

    def test_small_positive_feerate_ok(self):
        validate_inputs(1, 1, 0.001)


class TestWeightModel(unittest.TestCase):

    def test_mldsa65_1in1out_weight_near_5600_wu(self):
        r = compute(MLDSA65, 1, 1, 10.0)
        self.assertAlmostEqual(r["weight_units"], 5600, delta=200)

    def test_mldsa65_1in1out_vbytes_near_1400(self):
        r = compute(MLDSA65, 1, 1, 10.0)
        self.assertAlmostEqual(r["vbytes"], 1400, delta=50)

    def test_vbytes_always_ceil_weight_over_4(self):
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            for n in [1, 5, 10, 100, 1000]:
                with self.subTest(profile=profile["profile_id"], n=n):
                    r = compute(profile, n, 1, 10.0)
                    self.assertEqual(r["vbytes"], math.ceil(r["weight_units"] / 4))

    def test_weight_formula_base_times_4_plus_witness_times_1(self):
        r = compute(MLDSA65, 1, 1, 10.0)
        expected = (r["base_bytes"] * 4) + (r["witness_bytes_total"] * 1)
        self.assertEqual(r["weight_units"], expected)

    def test_compute_result_returns_model_instance(self):
        res = compute_result(MLDSA65, 1, 1, 10.0)
        self.assertEqual(res.profile_id, "mldsa65_witness_v3")
        self.assertEqual(res.weight_units, 5657)

    def test_serialized_is_base_plus_witness(self):
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            r = compute(profile, 3, 2, 10.0)
            self.assertEqual(r["serialized_bytes"], r["base_bytes"] + r["witness_bytes_total"])

    def test_stripped_is_serialized_minus_witness_minus_marker(self):
        r = compute(MLDSA65, 1, 1, 10.0)
        expected = r["serialized_bytes"] - r["witness_bytes_total"] - 2
        self.assertEqual(r["stripped_bytes"], expected)

    def test_stripped_less_than_serialized(self):
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            r = compute(profile, 1, 1, 10.0)
            self.assertLess(r["stripped_bytes"], r["serialized_bytes"])

    def test_witness_bytes_total_scales_linearly_with_inputs(self):
        r1 = compute(MLDSA65, 1, 1, 10.0)
        r10 = compute(MLDSA65, 10, 1, 10.0)
        self.assertEqual(r10["witness_bytes_total"], r1["witness_bytes_total"] * 10)

    def test_weight_increases_with_inputs_and_outputs(self):
        r1 = compute(MLDSA65, 1, 1, 10.0)
        r_in = compute(MLDSA65, 2, 1, 10.0)
        r_out = compute(MLDSA65, 1, 2, 10.0)
        self.assertGreater(r_in["weight_units"], r1["weight_units"])
        self.assertGreater(r_out["weight_units"], r1["weight_units"])

    def test_single_input_minimum(self):
        r = compute(P2WPKH, 1, 1, 1.0)
        for key in ("vbytes", "weight_units", "fee_sats", "serialized_bytes"):
            self.assertGreater(r[key], 0)


class TestFeeCalculation(unittest.TestCase):

    def test_fee_is_ceil_vbytes_times_feerate(self):
        for feerate in [1, 5, 10, 50, 100, 0.5]:
            with self.subTest(feerate=feerate):
                r = compute(MLDSA65, 1, 1, feerate)
                self.assertEqual(r["fee_sats"], math.ceil(r["vbytes"] * feerate))

    def test_fee_scales_with_feerate(self):
        r1 = compute(MLDSA65, 1, 1, 1.0)
        r10 = compute(MLDSA65, 1, 1, 10.0)
        self.assertGreater(r10["fee_sats"], r1["fee_sats"])


class TestBlockCapacity(unittest.TestCase):

    def _check_bounded(self, profile: dict, limit: int, key: str):
        r = compute(profile, 1, 1, 10.0)
        n = r[key]
        if n == 0:
            return
        r_at_max = compute(profile, n, 1, 10.0)
        self.assertLessEqual(
            r_at_max["weight_units"],
            limit,
            msg=f"At n={n} inputs, WU={r_at_max['weight_units']} > limit {limit}",
        )

    def test_relay_capacity_within_400kwu_mldsa65(self):
        self._check_bounded(MLDSA65, RELAY_LIMIT_WU, "max_inputs_under_relay_limit_400kWU")

    def test_block_capacity_within_4mwu_mldsa65(self):
        self._check_bounded(MLDSA65, BLOCK_LIMIT_WU, "max_inputs_under_block_limit_4MWU")

    def test_p2wpkh_fits_far_more_inputs_per_block_than_mldsa65(self):
        r_pq = compute(MLDSA65, 1, 1, 10.0)
        r_bl = compute(P2WPKH, 1, 1, 10.0)
        self.assertGreater(
            r_bl["max_inputs_under_block_limit_4MWU"],
            r_pq["max_inputs_under_block_limit_4MWU"] * 5,
        )


class TestMldsa87ObservedScale(unittest.TestCase):

    def test_per_input_witness_near_7268(self):
        r = compute(MLDSA87, 4000, 1, 10.0)
        self.assertAlmostEqual(r["per_input_witness_bytes"], 7268, delta=200)

    def test_mldsa87_serialized_near_29m_bytes(self):
        r = compute(MLDSA87, 4000, 1, 10.0)
        self.assertAlmostEqual(r["serialized_bytes"], 29_072_055, delta=29_072_055 * 0.05)


if __name__ == "__main__":
    unittest.main()
