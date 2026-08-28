"""
Custom exception hierarchy for PQ-WitnessBench.
"""

from __future__ import annotations


class BenchmarkError(Exception):
    """Base exception for all PQ-WitnessBench errors."""


class ProfileError(BenchmarkError, ValueError):
    """Raised when a profile file is missing, malformed, or fails schema validation."""


class InputError(BenchmarkError, ValueError):
    """Raised when user-provided input parameters fail validation."""
