"""
Unit tests for pq_witnessbench.renderer, reports, io, and cli.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pq_witnessbench.calculator import compute
from pq_witnessbench.cli import main
from pq_witnessbench.comparison import compare_to_baseline
from pq_witnessbench.constants import HARNESS_VERSION
from pq_witnessbench.io import write_json, write_markdown
from pq_witnessbench.renderer import format_summary, render_markdown
from pq_witnessbench.reports import build_report

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PROFILES_DIR = os.path.join(_PROJECT_ROOT, "profiles")


def make_profile(name: str = "test", draft: bool = False) -> dict:
    return {
        "schema_version": "1",
        "profile_id": name,
        "display_name": f"Test {name}",
        "sig_scheme": "SchemeX",
        "source": "https://example.com",
        "assumptions_are_draft": draft,
        "notes": ["Sample note"],
        "per_input": {
            "sig_bytes": 1000,
            "pubkey_bytes": 500,
            "witness_overhead_bytes": 8,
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


class TestRendererAndReports(unittest.TestCase):

    def setUp(self):
        self.profile = make_profile("mldsa", draft=True)
        self.result = compute(self.profile, 1, 1, 10.0)
        self.report = build_report(
            self.result,
            self.profile,
            None,
            {"profile": "mldsa", "inputs": 1, "outputs": 1, "feerate": 10.0, "baseline": None},
            generated_at="2026-01-01T00:00:00+00:00",
        )

    def test_report_structure(self):
        self.assertEqual(self.report["harness"], "PQ-WitnessBench")
        self.assertEqual(self.report["version"], HARNESS_VERSION)
        self.assertIn("result", self.report)

    def test_markdown_rendering(self):
        md = render_markdown(self.report)
        self.assertIn("# PQ-WitnessBench Report", md)
        self.assertIn("Draft assumptions", md)
        self.assertIn("mldsa", md)

    def test_format_summary_contains_key_metrics(self):
        txt = format_summary(self.result, None)
        self.assertIn("PQ-WitnessBench", txt)
        self.assertIn("vbytes", txt)
        self.assertIn("Weight", txt)

    def test_file_io_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = os.path.join(tmpdir, "out.json")
            md_path = os.path.join(tmpdir, "out.md")

            write_json(self.report, json_path)
            write_markdown(self.report, md_path)

            self.assertTrue(os.path.isfile(json_path))
            self.assertTrue(os.path.isfile(md_path))

            with open(json_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded["harness"], "PQ-WitnessBench")

    def test_determinism_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f1 = os.path.join(tmpdir, "f1.json")
            f2 = os.path.join(tmpdir, "f2.json")
            write_json(self.report, f1)
            write_json(self.report, f2)
            with open(f1, "rb") as fp1, open(f2, "rb") as fp2:
                self.assertEqual(fp1.read(), fp2.read())


class TestCLIIntegration(unittest.TestCase):

    def test_cli_execution_with_output_files(self):
        prof_path = os.path.join(_PROFILES_DIR, "mldsa65_witness_v3.json")
        base_path = os.path.join(_PROFILES_DIR, "p2wpkh_baseline.json")

        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = os.path.join(tmpdir, "res.json")
            md_out = os.path.join(tmpdir, "res.md")

            code = main([
                "--profile", prof_path,
                "--baseline", base_path,
                "--inputs", "1",
                "--outputs", "1",
                "--feerate", "10",
                "--json-out", json_out,
                "--md-out", md_out,
            ])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(json_out))
            self.assertTrue(os.path.isfile(md_out))

    def test_cli_invalid_inputs_exits_nonzero(self):
        prof_path = os.path.join(_PROFILES_DIR, "mldsa65_witness_v3.json")
        with self.assertRaises(SystemExit):
            main(["--profile", prof_path, "--inputs", "0"])


if __name__ == "__main__":
    unittest.main()
