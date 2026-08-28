#!/usr/bin/env python3
"""
tests/test_calculations.py
--------------------------
Comprehensive test suite for PQ-WitnessBench.

Coverage:
  - Weight / vbytes / fee calculation correctness
  - Block & relay capacity bounds
  - Stripped / serialized / base byte identities
  - Profile loading: valid, missing file, bad JSON, missing keys,
    wrong types, negative values, schema version mismatch
  - CLI integration: correct invocation, missing --profile, bad values,
    --pretty, --json-out, --md-out, --baseline
  - Output determinism: same call → identical report dict AND identical
    JSON bytes on disk
  - Baseline comparison ratios
  - Edge cases: 1 input, very large input counts, feerate = 0.001

Run:
    python3 -m unittest tests/test_calculations.py -v
"""

from __future__ import annotations

import io
import json
import math
import os
import sys
import tempfile
import unittest

# ---------------------------------------------------------------------------
# Path setup — allow running from repo root or tests/ directory
# ---------------------------------------------------------------------------
_TESTS_DIR   = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_TESTS_DIR)
sys.path.insert(0, _PROJECT_ROOT)

from pq_witnessbench import (
    BLOCK_LIMIT_WU,
    HARNESS_VERSION,
    RELAY_LIMIT_WU,
    InputError,
    ProfileError,
    build_report,
    compare_to_baseline,
    compute,
    load_profile,
    render_markdown,
    validate_inputs,
    write_json,
    write_markdown,
    main,
)


# ---------------------------------------------------------------------------
# Shared profile fixtures
# ---------------------------------------------------------------------------
# Defined once here and imported by all test classes.
# Never duplicate these inline — any drift would silently corrupt tests.

def _make_profile(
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
    """Return a minimal but fully valid profile dict."""
    return {
        "schema_version": "1",
        "profile_id":     profile_id,
        "display_name":   f"Test profile: {profile_id}",
        "sig_scheme":     "Test",
        "source":         "unit test",
        "assumptions_are_draft": draft,
        "per_input": {
            "sig_bytes":              sig_bytes,
            "pubkey_bytes":           pubkey_bytes,
            "witness_overhead_bytes": witness_overhead,
            "base_input_bytes":       base_input,
        },
        "per_output": {
            "scriptpubkey_bytes": scriptpubkey,
            "base_output_bytes":  base_output,
        },
        "tx_overhead": {
            "version_bytes":             4,
            "locktime_bytes":            4,
            "input_count_varint_bytes":  1,
            "output_count_varint_bytes": 1,
            "segwit_marker_flag_bytes":  2,
        },
        "weight_model": {
            "non_witness_weight_factor": nw_factor,
            "witness_weight_factor":     w_factor,
        },
    }


# NIST FIPS 204 exact values — the spec's ground truth.
MLDSA65 = _make_profile(
    "mldsa65_witness_v3",
    sig_bytes=3309, pubkey_bytes=1952, witness_overhead=12,
    base_input=41, draft=True,
)

MLDSA87 = _make_profile(
    "mldsa87_observed_payload",
    sig_bytes=4627, pubkey_bytes=2592, witness_overhead=12,
    base_input=41, draft=False,
)

P2WPKH = _make_profile(
    "p2wpkh_baseline",
    sig_bytes=64, pubkey_bytes=32, witness_overhead=4,
    base_input=41, draft=False,
)

# Path helpers
_PROFILES_DIR = os.path.join(_PROJECT_ROOT, "profiles")


# ===========================================================================
# 1. Input validation
# ===========================================================================

class TestInputValidation(unittest.TestCase):

    def test_valid_inputs_no_error(self):
        validate_inputs(1, 1, 10.0)   # must not raise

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

    def test_very_small_positive_feerate_ok(self):
        validate_inputs(1, 1, 0.001)  # must not raise


# ===========================================================================
# 2. Profile loading & validation
# ===========================================================================

class TestProfileLoadingFromDisk(unittest.TestCase):

    def test_load_mldsa65_from_disk(self):
        path = os.path.join(_PROFILES_DIR, "mldsa65_witness_v3.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        p = load_profile(path)
        self.assertEqual(p["profile_id"], "mldsa65_witness_v3")
        self.assertIn("_sha256", p)
        self.assertEqual(len(p["_sha256"]), 64)   # SHA-256 hex digest

    def test_load_mldsa87_from_disk(self):
        path = os.path.join(_PROFILES_DIR, "mldsa87_observed_payload.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        p = load_profile(path)
        self.assertEqual(p["per_input"]["sig_bytes"], 4627)
        self.assertEqual(p["per_input"]["pubkey_bytes"], 2592)

    def test_load_p2wpkh_from_disk(self):
        path = os.path.join(_PROFILES_DIR, "p2wpkh_baseline.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        p = load_profile(path)
        self.assertEqual(p["per_input"]["sig_bytes"], 64)

    def test_missing_file_raises_profile_error(self):
        with self.assertRaises(ProfileError):
            load_profile("/tmp/_pq_witnessbench_does_not_exist_1234.json")

    def test_invalid_json_raises_profile_error(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("{not valid json}")
            fname = f.name
        try:
            with self.assertRaises(ProfileError):
                load_profile(fname)
        finally:
            os.unlink(fname)

    def test_array_json_raises_profile_error(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump([], f)
            fname = f.name
        try:
            with self.assertRaises(ProfileError):
                load_profile(fname)
        finally:
            os.unlink(fname)

    def test_missing_top_level_key_raises(self):
        p = _make_profile()
        del p["per_input"]
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(p, f)
            fname = f.name
        try:
            with self.assertRaises(ProfileError) as ctx:
                load_profile(fname)
            self.assertIn("per_input", str(ctx.exception))
        finally:
            os.unlink(fname)

    def test_missing_nested_key_raises(self):
        p = _make_profile()
        del p["per_input"]["sig_bytes"]
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(p, f)
            fname = f.name
        try:
            with self.assertRaises(ProfileError) as ctx:
                load_profile(fname)
            self.assertIn("sig_bytes", str(ctx.exception))
        finally:
            os.unlink(fname)

    def test_wrong_type_raises(self):
        p = _make_profile()
        p["per_input"]["sig_bytes"] = "3309"   # str, not int
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(p, f)
            fname = f.name
        try:
            with self.assertRaises(ProfileError) as ctx:
                load_profile(fname)
            self.assertIn("sig_bytes", str(ctx.exception))
        finally:
            os.unlink(fname)

    def test_negative_value_raises(self):
        p = _make_profile()
        p["per_input"]["sig_bytes"] = -1
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(p, f)
            fname = f.name
        try:
            with self.assertRaises(ProfileError):
                load_profile(fname)
        finally:
            os.unlink(fname)

    def test_schema_version_mismatch_warns_not_raises(self):
        """A wrong schema_version should warn on stderr but not raise."""
        p = _make_profile()
        p["schema_version"] = "99"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(p, f)
            fname = f.name
        try:
            captured = io.StringIO()
            old_stderr = sys.stderr
            sys.stderr = captured
            try:
                result = load_profile(fname)   # must not raise
            finally:
                sys.stderr = old_stderr
            self.assertIn("WARNING", captured.getvalue())
            self.assertIn("schema_version", captured.getvalue())
        finally:
            os.unlink(fname)


# ===========================================================================
# 3. Core weight / vbytes / fee calculations
# ===========================================================================

class TestWeightModel(unittest.TestCase):

    def test_mldsa65_1in1out_weight_near_5600_wu(self):
        """Project spec target: ~5600 WU for ML-DSA-65 simple spend."""
        r = compute(MLDSA65, 1, 1, 10.0)
        self.assertAlmostEqual(r["weight_units"], 5600, delta=200)

    def test_mldsa65_1in1out_vbytes_near_1400(self):
        """Project spec target: ~1400 vbytes for ML-DSA-65 simple spend."""
        r = compute(MLDSA65, 1, 1, 10.0)
        self.assertAlmostEqual(r["vbytes"], 1400, delta=50)

    def test_vbytes_always_ceil_weight_over_4(self):
        """vbytes = ceil(weight / 4) for all profiles and input counts."""
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            for n in [1, 5, 10, 100, 1000]:
                with self.subTest(profile=profile["profile_id"], n=n):
                    r = compute(profile, n, 1, 10.0)
                    self.assertEqual(r["vbytes"], math.ceil(r["weight_units"] / 4))

    def test_weight_formula_base_times_4_plus_witness_times_1(self):
        """Weight = base_bytes * 4 + witness_bytes * 1 (BIP 141)."""
        r = compute(MLDSA65, 1, 1, 10.0)
        expected = (r["base_bytes"] * 4) + (r["witness_bytes_total"] * 1)
        self.assertEqual(r["weight_units"], expected)

    def test_serialized_is_base_plus_witness(self):
        """serialized_bytes = base_bytes + witness_bytes_total."""
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            r = compute(profile, 3, 2, 10.0)
            self.assertEqual(r["serialized_bytes"],
                             r["base_bytes"] + r["witness_bytes_total"])

    def test_stripped_is_serialized_minus_witness_minus_marker(self):
        """stripped_bytes excludes witness data and the segwit 2-byte marker/flag."""
        r = compute(MLDSA65, 1, 1, 10.0)
        expected = r["serialized_bytes"] - r["witness_bytes_total"] - 2
        self.assertEqual(r["stripped_bytes"], expected)

    def test_stripped_less_than_serialized(self):
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            r = compute(profile, 1, 1, 10.0)
            self.assertLess(r["stripped_bytes"], r["serialized_bytes"])

    def test_witness_bytes_total_scales_linearly_with_inputs(self):
        r1  = compute(MLDSA65, 1,  1, 10.0)
        r10 = compute(MLDSA65, 10, 1, 10.0)
        self.assertEqual(r10["witness_bytes_total"], r1["witness_bytes_total"] * 10)

    def test_weight_increases_with_inputs(self):
        r1 = compute(MLDSA65, 1, 1, 10.0)
        r2 = compute(MLDSA65, 2, 1, 10.0)
        self.assertGreater(r2["weight_units"], r1["weight_units"])

    def test_weight_increases_with_outputs(self):
        r1 = compute(MLDSA65, 1, 1, 10.0)
        r2 = compute(MLDSA65, 1, 2, 10.0)
        self.assertGreater(r2["weight_units"], r1["weight_units"])

    def test_single_input_minimum(self):
        """Boundary: 1 input, 1 output — must return positive values."""
        r = compute(P2WPKH, 1, 1, 1.0)
        for key in ("vbytes", "weight_units", "fee_sats", "serialized_bytes"):
            self.assertGreater(r[key], 0, msg=f"{key} should be > 0")


# ===========================================================================
# 4. Fee calculation
# ===========================================================================

class TestFeeCalculation(unittest.TestCase):

    def test_fee_is_ceil_vbytes_times_feerate(self):
        """fee_sats = ceil(vbytes * feerate) for all fee rates."""
        for feerate in [1, 5, 10, 50, 100, 0.5]:
            with self.subTest(feerate=feerate):
                r = compute(MLDSA65, 1, 1, feerate)
                self.assertEqual(r["fee_sats"], math.ceil(r["vbytes"] * feerate))

    def test_fee_scales_with_feerate(self):
        r1  = compute(MLDSA65, 1, 1, 1.0)
        r10 = compute(MLDSA65, 1, 1, 10.0)
        self.assertGreater(r10["fee_sats"], r1["fee_sats"])

    def test_fee_proportional_to_inputs(self):
        """Fee for N inputs should be ≈N× fee for 1 input (with small overhead)."""
        r1 = compute(MLDSA65, 1,  1, 10.0)
        rN = compute(MLDSA65, 10, 1, 10.0)
        ratio = rN["fee_sats"] / r1["fee_sats"]
        self.assertGreater(ratio, 9.0)
        self.assertLess(ratio, 11.0)


# ===========================================================================
# 5. Block / relay capacity
# ===========================================================================

class TestBlockCapacity(unittest.TestCase):

    def _check_bounded(self, profile: dict, limit: int, key: str):
        r = compute(profile, 1, 1, 10.0)
        n = r[key]
        if n == 0:
            return  # edge case: even 0 inputs doesn't fit (pathological profile)
        r_at_max = compute(profile, n, 1, 10.0)
        self.assertLessEqual(
            r_at_max["weight_units"], limit,
            msg=f"At n={n} inputs, WU={r_at_max['weight_units']} > limit {limit}",
        )

    def test_relay_capacity_within_400kwu_mldsa65(self):
        self._check_bounded(MLDSA65, RELAY_LIMIT_WU,
                            "max_inputs_under_relay_limit_400kWU")

    def test_block_capacity_within_4mwu_mldsa65(self):
        self._check_bounded(MLDSA65, BLOCK_LIMIT_WU,
                            "max_inputs_under_block_limit_4MWU")

    def test_relay_capacity_within_400kwu_mldsa87(self):
        self._check_bounded(MLDSA87, RELAY_LIMIT_WU,
                            "max_inputs_under_relay_limit_400kWU")

    def test_block_capacity_within_4mwu_p2wpkh(self):
        self._check_bounded(P2WPKH, BLOCK_LIMIT_WU,
                            "max_inputs_under_block_limit_4MWU")

    def test_p2wpkh_fits_far_more_inputs_per_block_than_mldsa65(self):
        r_pq = compute(MLDSA65, 1, 1, 10.0)
        r_bl = compute(P2WPKH,  1, 1, 10.0)
        self.assertGreater(
            r_bl["max_inputs_under_block_limit_4MWU"],
            r_pq["max_inputs_under_block_limit_4MWU"] * 5,
        )

    def test_mldsa87_relay_capacity_less_than_mldsa65(self):
        r65 = compute(MLDSA65, 1, 1, 10.0)
        r87 = compute(MLDSA87, 1, 1, 10.0)
        self.assertLess(
            r87["max_inputs_under_relay_limit_400kWU"],
            r65["max_inputs_under_relay_limit_400kWU"],
        )

    def test_capacity_non_negative(self):
        for profile in [MLDSA65, MLDSA87, P2WPKH]:
            r = compute(profile, 1, 1, 10.0)
            self.assertGreaterEqual(r["max_inputs_under_relay_limit_400kWU"], 0)
            self.assertGreaterEqual(r["max_inputs_under_block_limit_4MWU"], 0)


# ===========================================================================
# 6. Determinism
# ===========================================================================

class TestDeterminism(unittest.TestCase):

    def test_compute_is_deterministic(self):
        """compute() called twice with same args returns identical dicts."""
        r1 = compute(MLDSA65, 5, 2, 15.0)
        r2 = compute(MLDSA65, 5, 2, 15.0)
        self.assertEqual(r1, r2)

    def test_json_report_structure_is_deterministic(self):
        """build_report() with a fixed timestamp produces an identical dict."""
        r    = compute(MLDSA65, 1, 1, 10.0)
        cmp  = compare_to_baseline(r, compute(P2WPKH, 1, 1, 10.0))
        ts   = "2026-01-01T00:00:00+00:00"
        cli  = {"profile": "test", "inputs": 1, "outputs": 1,
                "feerate": 10.0, "baseline": None}
        rep1 = build_report(r, MLDSA65, cmp, cli, generated_at=ts)
        rep2 = build_report(r, MLDSA65, cmp, cli, generated_at=ts)
        self.assertEqual(rep1, rep2)

    def test_json_file_bytes_are_deterministic(self):
        """Writing the same report twice produces byte-identical files."""
        r   = compute(MLDSA65, 1, 1, 10.0)
        cmp = compare_to_baseline(r, compute(P2WPKH, 1, 1, 10.0))
        ts  = "2026-01-01T00:00:00+00:00"
        cli = {"profile": "test", "inputs": 1, "outputs": 1,
               "feerate": 10.0, "baseline": None}
        report = build_report(r, MLDSA65, cmp, cli, generated_at=ts)

        with tempfile.TemporaryDirectory() as tmpdir:
            path1 = os.path.join(tmpdir, "r1.json")
            path2 = os.path.join(tmpdir, "r2.json")
            write_json(report, path1)
            write_json(report, path2)
            with open(path1, "rb") as f1, open(path2, "rb") as f2:
                self.assertEqual(f1.read(), f2.read())

    def test_markdown_is_deterministic(self):
        """render_markdown() on identical reports produces identical strings."""
        r   = compute(MLDSA65, 1, 1, 10.0)
        ts  = "2026-01-01T00:00:00+00:00"
        cli = {"profile": "test", "inputs": 1, "outputs": 1,
               "feerate": 10.0, "baseline": None}
        rep = build_report(r, MLDSA65, None, cli, generated_at=ts)
        self.assertEqual(render_markdown(rep), render_markdown(rep))


# ===========================================================================
# 7. ML-DSA-87 observed scale
# ===========================================================================

class TestMldsa87ObservedScale(unittest.TestCase):

    def test_per_input_witness_near_7268(self):
        """
        KVANTA5 stress test: ~7268 bytes/input.
        Profile gives: 4627 + 2592 + 12 = 7231 B. Within ±200 tolerance.
        """
        r = compute(MLDSA87, 4000, 1, 10.0)
        self.assertAlmostEqual(r["per_input_witness_bytes"], 7268, delta=200)

    def test_mldsa87_serialized_near_29m_bytes(self):
        """
        KVANTA5 reported 29,072,055 bytes total.
        Our model: 4000 * 7231 witness + base ≈ 29.1 MB. Allow ±5% tolerance.
        """
        r = compute(MLDSA87, 4000, 1, 10.0)
        self.assertAlmostEqual(r["serialized_bytes"], 29_072_055,
                               delta=29_072_055 * 0.05)


# ===========================================================================
# 8. Comparison helper
# ===========================================================================

class TestComparison(unittest.TestCase):

    def _run(self) -> tuple:
        r_pq = compute(MLDSA65, 1, 1, 10.0)
        r_bl = compute(P2WPKH,  1, 1, 10.0)
        return compare_to_baseline(r_pq, r_bl), r_pq, r_bl

    def test_pq_ratios_greater_than_one(self):
        cmp, _, _ = self._run()
        self.assertGreater(cmp["vbytes_ratio"],       5.0)
        self.assertGreater(cmp["fee_ratio"],          5.0)
        self.assertGreater(cmp["sig_size_ratio"],    10.0)
        self.assertGreater(cmp["witness_size_ratio"], 5.0)

    def test_self_comparison_is_one(self):
        r = compute(MLDSA65, 1, 1, 10.0)
        cmp = compare_to_baseline(r, r)
        self.assertAlmostEqual(cmp["vbytes_ratio"],  1.0)
        self.assertAlmostEqual(cmp["fee_ratio"],     1.0)
        self.assertAlmostEqual(cmp["sig_size_ratio"], 1.0)

    def test_vs_profile_field_is_baseline_id(self):
        cmp, _, _ = self._run()
        self.assertEqual(cmp["vs_profile"], "p2wpkh_baseline")

    def test_zero_denominator_returns_none(self):
        # Use a profile with sig_bytes=0 as denominator
        bl = _make_profile(sig_bytes=0, pubkey_bytes=0, witness_overhead=0)
        r  = compute(MLDSA65, 1, 1, 10.0)
        r_bl = compute(bl, 1, 1, 10.0)
        cmp = compare_to_baseline(r, r_bl)
        self.assertIsNone(cmp["sig_size_ratio"])
        self.assertIsNone(cmp["pubkey_size_ratio"])


# ===========================================================================
# 9. Report builder and renderer
# ===========================================================================

class TestReportBuilder(unittest.TestCase):

    def _build(self, draft: bool = False) -> dict:
        profile = dict(MLDSA65)
        profile["assumptions_are_draft"] = draft
        r   = compute(profile, 1, 1, 10.0)
        cli = {"profile": "p", "inputs": 1, "outputs": 1,
               "feerate": 10.0, "baseline": None}
        return build_report(r, profile, None, cli,
                            generated_at="2026-01-01T00:00:00+00:00")

    def test_report_has_required_top_level_keys(self):
        rep = self._build()
        for key in ("harness", "version", "generated_at", "disclaimer",
                    "cli_args", "result", "comparison_to_baseline"):
            self.assertIn(key, rep)

    def test_harness_name_and_version(self):
        rep = self._build()
        self.assertEqual(rep["harness"],  "PQ-WitnessBench")
        self.assertEqual(rep["version"],  HARNESS_VERSION)

    def test_draft_banner_present_when_draft(self):
        rep = self._build(draft=True)
        md  = render_markdown(rep)
        self.assertIn("Draft assumptions", md)

    def test_draft_banner_absent_when_not_draft(self):
        rep = self._build(draft=False)
        md  = render_markdown(rep)
        self.assertNotIn("Draft assumptions", md)

    def test_markdown_contains_profile_id(self):
        rep = self._build()
        md  = render_markdown(rep)
        self.assertIn("mldsa65_witness_v3", md)

    def test_markdown_contains_disclaimer(self):
        rep = self._build()
        md  = render_markdown(rep)
        self.assertIn("EXPERIMENTAL", md)
        self.assertIn("consensus validation", md)

    def test_markdown_contains_sha256_prefix(self):
        rep = self._build()
        md  = render_markdown(rep)
        self.assertIn("SHA-256", md)


# ===========================================================================
# 10. File I/O
# ===========================================================================

class TestFileIO(unittest.TestCase):

    def _report(self) -> dict:
        r = compute(MLDSA65, 1, 1, 10.0)
        cli = {"profile": "test", "inputs": 1, "outputs": 1,
               "feerate": 10.0, "baseline": None}
        return build_report(r, MLDSA65, None, cli,
                            generated_at="2026-01-01T00:00:00+00:00")

    def test_write_json_is_valid_json(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.json")
            write_json(self._report(), path)
            with open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertIn("harness", loaded)

    def test_json_ends_with_newline(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.json")
            write_json(self._report(), path)
            with open(path, "rb") as f:
                self.assertEqual(f.read()[-1:], b"\n")

    def test_json_has_sorted_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.json")
            write_json(self._report(), path)
            with open(path, encoding="utf-8") as f:
                raw = f.read()
            # "cli_args" should appear before "disclaimer" (alphabetical)
            self.assertLess(raw.index('"cli_args"'), raw.index('"disclaimer"'))

    def test_write_markdown_creates_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.md")
            write_markdown(self._report(), path)
            self.assertTrue(os.path.isfile(path))
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertIn("# PQ-WitnessBench Report", content)

    def test_write_creates_parent_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "deep", "nested", "out.json")
            write_json(self._report(), path)
            self.assertTrue(os.path.isfile(path))


# ===========================================================================
# 11. CLI integration
# ===========================================================================

class TestCLIIntegration(unittest.TestCase):

    def _profile_path(self, name: str) -> str:
        return os.path.join(_PROFILES_DIR, name)

    def _run(self, argv: list[str]) -> int:
        """Run main() with the given argv list and return exit code."""
        return main(argv)

    def test_missing_profile_exits_nonzero(self):
        code = self._run(["--profile", "/no/such/file.json"])
        self.assertNotEqual(code, 0)

    def test_valid_profile_no_output_files_exits_zero(self):
        path = self._profile_path("mldsa65_witness_v3.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        code = self._run(["--profile", path])
        self.assertEqual(code, 0)

    def test_json_out_creates_file(self):
        path = self._profile_path("mldsa65_witness_v3.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            code = self._run(["--profile", path, "--json-out", out])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(out))

    def test_md_out_creates_file(self):
        path = self._profile_path("p2wpkh_baseline.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.md")
            code = self._run(["--profile", path, "--md-out", out])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(out))

    def test_baseline_flag_works(self):
        main_path = self._profile_path("mldsa65_witness_v3.json")
        bl_path   = self._profile_path("p2wpkh_baseline.json")
        if not (os.path.isfile(main_path) and os.path.isfile(bl_path)):
            self.skipTest("profile files not present")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.json")
            code = self._run([
                "--profile",  main_path,
                "--baseline", bl_path,
                "--json-out", out,
            ])
            self.assertEqual(code, 0)
            with open(out, encoding="utf-8") as f:
                rep = json.load(f)
            self.assertIsNotNone(rep["comparison_to_baseline"])

    def test_invalid_inputs_exits_nonzero(self):
        path = self._profile_path("mldsa65_witness_v3.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        # argparse will call sys.exit(2) for bad int; we catch SystemExit
        with self.assertRaises(SystemExit) as cm:
            self._run(["--profile", path, "--inputs", "abc"])
        self.assertNotEqual(cm.exception.code, 0)

    def test_zero_inputs_exits_nonzero(self):
        path = self._profile_path("mldsa65_witness_v3.json")
        if not os.path.isfile(path):
            self.skipTest("profile file not present")
        with self.assertRaises(SystemExit) as cm:
            self._run(["--profile", path, "--inputs", "0"])
        self.assertNotEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
