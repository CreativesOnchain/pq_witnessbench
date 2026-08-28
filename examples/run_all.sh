#!/usr/bin/env bash
# examples/run_all.sh
# -------------------
# Run all three canonical profiles and write JSON + Markdown reports.
#
# This is the primary reproducibility check for PQ-WitnessBench.
# Run it, commit the reports alongside the profiles, and reviewers
# can verify them by re-running this script on a clean clone.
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

log() { printf '[run_all] %s\n' "$*"; }

echo "========================================"
echo "  PQ-WitnessBench — run_all.sh"
echo "========================================"
log "Root    : ${ROOT_DIR}"
log "Reports : ${REPORTS}"
echo ""

mkdir -p "${REPORTS}"

# Helper — run one profile combination.
# Usage: run_profile <label> <profile> <baseline> <inputs> <outputs> <feerate> <stem>
run_profile() {
  local label="$1" profile="$2" baseline="$3" \
        inputs="$4" outputs="$5" feerate="$6" stem="$7"

  log "${label}"

  local extra_args=()
  if [[ -n "${baseline}" ]]; then
    extra_args+=("--baseline" "${baseline}")
  fi

  python3 "${HARNESS}" \
    --profile  "${profile}" \
    "${extra_args[@]}" \
    --inputs   "${inputs}" \
    --outputs  "${outputs}" \
    --feerate  "${feerate}" \
    --json-out "${REPORTS}/${stem}.json" \
    --md-out   "${REPORTS}/${stem}.md"
}

# ─── 1. ML-DSA-65 Witness v3 — 1 input, 1 output ────────────────────────────
run_profile \
  "[1/3] ML-DSA-65 Witness v3 (1 in, 1 out)" \
  "${PROFILES}/mldsa65_witness_v3.json" \
  "${PROFILES}/p2wpkh_baseline.json" \
  1 1 10 \
  "mldsa65_1in1out"

# ─── 2. ML-DSA-87 Observed Payload — 4000 inputs, 1 output ──────────────────
run_profile \
  "[2/3] ML-DSA-87 Observed Payload (4000 in, 1 out — KVANTA5 stress-test scale)" \
  "${PROFILES}/mldsa87_observed_payload.json" \
  "${PROFILES}/p2wpkh_baseline.json" \
  4000 1 10 \
  "mldsa87_4000in1out"

# ─── 3. P2WPKH Baseline — 1 input, 1 output ─────────────────────────────────
run_profile \
  "[3/3] P2WPKH Baseline (1 in, 1 out)" \
  "${PROFILES}/p2wpkh_baseline.json" \
  "" \
  1 1 10 \
  "p2wpkh_1in1out"

echo ""
echo "========================================"
log "Done. Reports written to: ${REPORTS}/"
ls -lh "${REPORTS}"/*.json "${REPORTS}"/*.md 2>/dev/null || true
echo "========================================"
