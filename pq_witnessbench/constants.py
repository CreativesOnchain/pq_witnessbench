"""
Constants for PQ-WitnessBench.
"""

from __future__ import annotations

HARNESS_NAME = "PQ-WitnessBench"

#: Version of the PQ-WitnessBench harness.
HARNESS_VERSION: str = "0.1.0"

#: Expected schema version for profile files.
PROFILE_SCHEMA_VERSION: str = "1"

#: Bitcoin Core default relay limit per transaction (400,000 weight units).
RELAY_LIMIT_WU: int = 400_000

#: Bitcoin consensus maximum block weight (4,000,000 weight units).
BLOCK_LIMIT_WU: int = 4_000_000

#: SegWit weight scale factor for non-witness (base) data.
SEGWIT_NON_WITNESS_SCALE: int = 4

#: SegWit weight scale factor for witness data.
SEGWIT_WITNESS_SCALE: int = 1







# """Application-wide constants."""

# HARNESS_NAME = "PQ-WitnessBench"
# HARNESS_VERSION = "0.2.0"
# PROFILE_SCHEMA_VERSION = "1"

# RELAY_LIMIT_WU = 400_000
# BLOCK_LIMIT_WU = 4_000_000

# DEFAULT_INPUTS = 1
# DEFAULT_OUTPUTS = 1
# DEFAULT_FEERATE = 10.0