#!/usr/bin/env bash
# examples/run_all.sh
# -------------------
# Run all three profiles and generate JSON + Markdown reports.
# This script is the single-command reproducibility check for PQ-WitnessBench.
#
# Usage:
#   bash examples/run_all.sh
#
# Requirements: Python 3.8+. No external dependencies.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
HARNESS="${ROOT_DIR}/pq_witnessbench.py"
PROFILES="${ROOT_DIR}/profiles"
REPORTS="${ROOT_DIR}/reports"

echo "========================================"
echo "  PQ-WitnessBench — run_all.sh"
echo "========================================"
echo "Root:    ${ROOT_DIR}"
echo "Reports: ${REPORTS}"
echo ""

mkdir -p "${REPORTS}"

# ─── 1. ML-DSA-65 Witness v3 — 1 input, 1 output ────────────────────────────
echo "[1/4] ML-DSA-65 Witness v3 (1 in, 1 out)"
python3 "${HARNESS}" \
  --profile  "${PROFILES}/mldsa65_witness_v3.json" \
  --baseline "${PROFILES}/p2wpkh_baseline.json" \
  --inputs   1 \
  --outputs  1 \
  --feerate  10 \
  --json-out "${REPORTS}/mldsa65_1in1out.json" \
  --md-out   "${REPORTS}/mldsa65_1in1out.md" \
  --pretty

# ─── 2. ML-DSA-87 Observed Payload — 4000 inputs, 1 output ──────────────────
echo "[2/4] ML-DSA-87 Observed Payload (4000 in, 1 out — KVANTA5 stress-test scale)"
python3 "${HARNESS}" \
  --profile  "${PROFILES}/mldsa87_observed_payload.json" \
  --baseline "${PROFILES}/p2wpkh_baseline.json" \
  --inputs   4000 \
  --outputs  1 \
  --feerate  10 \
  --json-out "${REPORTS}/mldsa87_4000in1out.json" \
  --md-out   "${REPORTS}/mldsa87_4000in1out.md" \
  --pretty

# ─── 3. P2WPKH Baseline — 1 input, 1 output ─────────────────────────────────
echo "[3/4] P2WPKH Baseline (1 in, 1 out)"
python3 "${HARNESS}" \
  --profile  "${PROFILES}/p2wpkh_baseline.json" \
  --inputs   1 \
  --outputs  1 \
  --feerate  10 \
  --json-out "${REPORTS}/p2wpkh_1in1out.json" \
  --md-out   "${REPORTS}/p2wpkh_1in1out.md" \
  --pretty

# ─── 4. ML-DSA-65 — 1 input, 1 output, higher feerate ───────────────────────
echo "[4/4] ML-DSA-65 Witness v3 (1 in, 1 out, 50 sat/vB feerate)"
python3 "${HARNESS}" \
  --profile  "${PROFILES}/mldsa65_witness_v3.json" \
  --baseline "${PROFILES}/p2wpkh_baseline.json" \
  --inputs   1 \
  --outputs  1 \
  --feerate  50 \
  --json-out "${REPORTS}/mldsa65_1in1out_50svb.json" \
  --md-out   "${REPORTS}/mldsa65_1in1out_50svb.md" \
  --pretty

echo ""
echo "========================================"
echo "  All reports written to: ${REPORTS}/"
echo "========================================"
