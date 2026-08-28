"""
Unit tests for pq_witnessbench.profiles (loading, validation, schema).
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pq_witnessbench.exceptions import ProfileError
from pq_witnessbench.models import ProfileModel
from pq_witnessbench.profiles import (
    calculate_profile_sha256,
    load_profile,
    parse_profile_model,
    validate_profile_dict,
)

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PROFILES_DIR = os.path.join(_PROJECT_ROOT, "profiles")


def make_valid_profile_dict() -> dict:
    return {
        "schema_version": "1",
        "profile_id": "test_profile",
        "display_name": "Test Profile",
        "sig_scheme": "TestScheme",
        "source": "unit test",
        "assumptions_are_draft": False,
        "notes": ["Note 1"],
        "per_input": {
            "sig_bytes": 100,
            "pubkey_bytes": 50,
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


class TestProfileValidation(unittest.TestCase):

    def test_valid_profile_passes(self):
        validate_profile_dict(make_valid_profile_dict())

    def test_missing_top_level_key_raises(self):
        p = make_valid_profile_dict()
        del p["per_input"]
        with self.assertRaises(ProfileError) as ctx:
            validate_profile_dict(p)
        self.assertIn("per_input", str(ctx.exception))

    def test_missing_nested_key_raises(self):
        p = make_valid_profile_dict()
        del p["per_input"]["sig_bytes"]
        with self.assertRaises(ProfileError) as ctx:
            validate_profile_dict(p)
        self.assertIn("sig_bytes", str(ctx.exception))

    def test_wrong_type_raises(self):
        p = make_valid_profile_dict()
        p["per_input"]["sig_bytes"] = "100"
        with self.assertRaises(ProfileError) as ctx:
            validate_profile_dict(p)
        self.assertIn("sig_bytes", str(ctx.exception))

    def test_negative_value_raises(self):
        p = make_valid_profile_dict()
        p["per_input"]["sig_bytes"] = -1
        with self.assertRaises(ProfileError):
            validate_profile_dict(p)

    def test_invalid_weight_factor_raises(self):
        p = make_valid_profile_dict()
        p["weight_model"]["non_witness_weight_factor"] = 0
        with self.assertRaises(ProfileError):
            validate_profile_dict(p)

    def test_parse_profile_model_success(self):
        p = make_valid_profile_dict()
        model = parse_profile_model(p)
        self.assertIsInstance(model, ProfileModel)
        self.assertEqual(model.profile_id, "test_profile")
        self.assertEqual(model.per_input.sig_bytes, 100)
        self.assertTrue(len(model.sha256) == 64)

    def test_sha256_stability(self):
        p1 = make_valid_profile_dict()
        p2 = make_valid_profile_dict()
        p2["_extra_internal_field"] = 123
        self.assertEqual(calculate_profile_sha256(p1), calculate_profile_sha256(p2))


class TestProfileLoadingFromDisk(unittest.TestCase):

    def test_load_mldsa65_from_disk(self):
        path = os.path.join(_PROFILES_DIR, "mldsa65_witness_v3.json")
        p = load_profile(path)
        self.assertEqual(p["profile_id"], "mldsa65_witness_v3")
        self.assertIn("_sha256", p)
        self.assertEqual(len(p["_sha256"]), 64)

    def test_load_mldsa87_from_disk(self):
        path = os.path.join(_PROFILES_DIR, "mldsa87_observed_payload.json")
        p = load_profile(path)
        self.assertEqual(p["per_input"]["sig_bytes"], 4627)
        self.assertEqual(p["per_input"]["pubkey_bytes"], 2592)

    def test_load_p2wpkh_from_disk(self):
        path = os.path.join(_PROFILES_DIR, "p2wpkh_baseline.json")
        p = load_profile(path)
        self.assertEqual(p["per_input"]["sig_bytes"], 64)

    def test_missing_file_raises_profile_error(self):
        with self.assertRaises(ProfileError):
            load_profile("/tmp/_nonexistent_pq_bench_file.json")

    def test_invalid_json_raises_profile_error(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("{not json")
            fname = f.name
        try:
            with self.assertRaises(ProfileError):
                load_profile(fname)
        finally:
            os.unlink(fname)

    def test_schema_version_mismatch_warns(self):
        p = make_valid_profile_dict()
        p["schema_version"] = "99"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(p, f)
            fname = f.name
        try:
            captured = io.StringIO()
            old_stderr = sys.stderr
            sys.stderr = captured
            try:
                load_profile(fname)
            finally:
                sys.stderr = old_stderr
            self.assertIn("WARNING", captured.getvalue())
        finally:
            os.unlink(fname)


if __name__ == "__main__":
    unittest.main()
