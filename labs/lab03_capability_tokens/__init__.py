"""Lab 03: Agentic Least-Privilege Capability-Token Verifier."""

from .grader import grade_lab, run_interactive
from .tokens import (
    CapabilityClaims,
    CapabilityVerifier,
    DelegationError,
    NaiveTokenVerifier,
    TokenAuthority,
    VerificationResult,
)

__all__ = [
    "CapabilityClaims",
    "CapabilityVerifier",
    "DelegationError",
    "NaiveTokenVerifier",
    "TokenAuthority",
    "VerificationResult",
    "grade_lab",
    "run_interactive",
]
