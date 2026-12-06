"""Thin re-export shim for root pow_verifier.py."""

from pathlib import Path
import sys

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from pow_verifier import _leading_zero_bits, generate_challenge, verify_pow

__all__ = ["generate_challenge", "verify_pow", "_leading_zero_bits"]
