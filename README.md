# PQ-WitnessBench

> **PQ-WitnessBench v0.1 — Bitcoin-Shaped Post-Quantum Witness Resource-Cost Harness**

## What Is This?

PQ-WitnessBench is a small, zero-dependency Python CLI that converts post-quantum (PQ) signature proposal assumptions into deterministic, Bitcoin-shaped resource-cost reports.

It answers questions like:
- *How many vbytes does a 1-in 1-out ML-DSA-65 spend consume?*
- *What is the fee impact at 10 sat/vB?*
- *How many inputs can fit in a full block?*
- *How does this compare to a current P2WPKH Schnorr spend?*

It does **not** implement any cryptography, patch Bitcoin Core, rank schemes, scan vulnerable coins, build wallets, or claim any transaction is consensus-valid.

---

## ⚠️ Important Disclaimers

- **This is EXPERIMENTAL software.**
- **This is NOT consensus validation.** No output represents or implies a consensus-valid Bitcoin transaction.
- **This is NOT a cryptographic implementation.** No signatures are created or verified.
- **This does NOT rank or recommend signature schemes.**
- **Results are PROFILE-BASED and ASSUMPTION-DRIVEN.** Inputs come from public PQ proposal documents and NIST FIPS 204. Changing assumptions changes results. Authors are invited to correct assumptions publicly.

---

## Quick Start

```bash
# Clone
git clone https://github.com/CreativesOnchain/pq_witnessbench
cd pq_witnessbench

# Run a single profile (no install required)
python3 pq_witnessbench.py \
  --profile profiles/mldsa65_witness_v3.json \
  --inputs 1 \
  --outputs 1 \
  --feerate 10 \
  --json-out reports/mldsa65_1in1out.json \
  --md-out  reports/mldsa65_1in1out.md

# Run all profiles and generate all reports
bash examples/run_all.sh

# Run tests
python3 -m unittest discover -s tests -p "test_*.py" -v
```

**Requirements:** Python 3.8+. Zero external dependencies.

---

## Included Profiles

| Profile file | Scheme | Source |
|---|---|---|
| `profiles/mldsa65_witness_v3.json` | ML-DSA-65 | NIST FIPS 204 + Witness v3 BIP draft |
| `profiles/mldsa87_observed_payload.json` | ML-DSA-87 | NIST FIPS 204 + KVANTA5 stress-test data |
| `profiles/p2wpkh_baseline.json` | Schnorr (P2WPKH) | BIP 141 / BIP 340 |

---

## Project Structure

```text
pq_witnessbench/
├── __init__.py        # Public API exports
├── __main__.py        # python -m entrypoint
├── cli.py             # CLI argument parser and execution handler
├── constants.py       # Bitcoin consensus/policy constants and versions
├── exceptions.py      # Custom exception hierarchy
├── models.py          # Structured dataclasses and type definitions
├── profiles.py        # Profile loading, parsing, and schema validation
├── calculator.py      # SegWit weight, size, fee, and capacity math
├── comparison.py      # Relative baseline ratio calculations
├── reports.py         # Full report JSON assembly
├── renderer.py        # Markdown and terminal summary formatters
└── io.py              # File read/write utilities

profiles/
├── mldsa65_witness_v3.json
├── mldsa87_observed_payload.json
└── p2wpkh_baseline.json

tests/
├── test_calculator.py
├── test_profiles.py
├── test_comparison.py
└── test_renderer.py
```

---

## CLI Reference

```
python3 pq_witnessbench.py [options]

Required:
  --profile PATH      Path to a JSON profile file

Optional:
  --inputs  N         Number of transaction inputs  (default: 1)
  --outputs N         Number of transaction outputs (default: 1)
  --feerate F         Feerate in sat/vB              (default: 10)
  --baseline PATH     Compare against a second profile
  --json-out PATH     Write JSON report to file
  --md-out   PATH     Write Markdown report to file
  --pretty            Always print summary to stdout
```

---

## Profile Schema

Each profile is a JSON file with the following top-level keys:

| Key | Description |
|---|---|
| `schema_version` | Must be `"1"` |
| `profile_id` | Unique identifier string |
| `display_name` | Human-readable name |
| `sig_scheme` | Algorithm name (informational) |
| `assumptions_are_draft` | `true` if based on an active draft |
| `per_input.sig_bytes` | Signature size in bytes |
| `per_input.pubkey_bytes` | Public key size in bytes |
| `per_input.witness_overhead_bytes` | Per-input witness framing overhead |
| `per_input.base_input_bytes` | Non-witness per-input bytes (outpoint + scriptSig + sequence) |
| `per_output.scriptpubkey_bytes` | ScriptPubKey size in bytes |
| `per_output.base_output_bytes` | Non-witness per-output overhead (value + length varint) |
| `tx_overhead.*` | Fixed per-transaction overhead fields |
| `weight_model.*` | SegWit weight factors (non-witness=4, witness=1) |

To add a new scheme, copy an existing profile and change the `per_input` sizes.

---

## Weight Model

```
weight_units  = (base_bytes × 4) + (witness_bytes × 1)
vbytes        = ⌈weight_units / 4⌉
fee_sats      = ⌈vbytes × feerate⌉
```

This is Bitcoin's SegWit weight accounting (BIP 141). Non-witness data costs 4 WU/byte; witness data costs 1 WU/byte.

---

## Intended Users

- **Post-quantum Bitcoin proposal authors** — embed reproducible numbers in BIP drafts
- **BIP reviewers** — independently reproduce and cross-check author estimates
- **Wallet/signer researchers** — model fee burden and block throughput impact
- **Grant reviewers** — require reproducible engineering evidence, not one-off estimates

---

## Contributing

Corrections to profile assumptions are welcome and encouraged. If you are an active proposal author or reviewer and believe a profile misrepresents your proposal's assumptions, please open an issue or PR with a citation.

---

## License

MIT — see [LICENSE](LICENSE).
