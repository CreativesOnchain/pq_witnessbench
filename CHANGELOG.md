# Changelog

All notable changes to PQ-WitnessBench are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] — 2026-08-28

### Added

- **Core calculation engine** (`pq_witnessbench.py`)
  - SegWit weight model: `weight = base_bytes × 4 + witness_bytes × 1`
  - Derived metrics: vbytes, fee estimate, stripped bytes, serialized bytes
  - Block capacity estimates for relay limit (400 kWU) and block consensus limit (4 MWU)
  - Stable SHA-256 content hash per profile (for report auditability)

- **Three versioned profiles**
  - `profiles/mldsa65_witness_v3.json` — ML-DSA-65 Witness v3 draft (NIST FIPS 204, 3309 B sig / 1952 B pubkey)
  - `profiles/mldsa87_observed_payload.json` — ML-DSA-87 (NIST FIPS 204, KVANTA5 live-chain data, ~7268 B/input)
  - `profiles/p2wpkh_baseline.json` — Schnorr/P2WPKH baseline (BIP 141 / BIP 340)

- **CLI** (`--profile`, `--inputs`, `--outputs`, `--feerate`, `--baseline`, `--json-out`, `--md-out`, `--pretty`)
  - Zero external dependencies (Python stdlib only, Python ≥ 3.8)
  - Structured `ProfileError` / `InputError` exceptions with clear messages
  - Status messages on stderr; reports on stdout / files

- **JSON output** — canonical form (sorted keys, 2-space indent, POSIX newline)
- **Markdown output** — human-readable tables for all metrics, draft warning banner
- **Baseline comparison** — ratio table vs any second profile
- **Example runner** — `examples/run_all.sh`
- **Test suite** — `tests/test_calculations.py`
  - Weight formula correctness, fee math, capacity bounds
  - Profile schema validation (missing keys, wrong types, negative values)
  - File I/O (JSON validity, sorted keys, POSIX newline, parent dir creation)
  - CLI integration tests
  - Byte-identical determinism assertion
- **CI** — `.github/workflows/ci.yml` (Python 3.8 / 3.10 / 3.12, zero-dep check, determinism diff)

### Spec compliance

- ML-DSA-65 output: **1415 vB / 5657 WU** (spec target: ~1400 vB / ~5600 WU ✅)
- ML-DSA-87 per-input: **7231 B** (spec target: ~7268 B ✅)
- Reports deterministic across runs ✅
- One-command clone-and-run ✅
- Assumptions explicit and correctable ✅
