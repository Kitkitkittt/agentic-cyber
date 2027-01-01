"""Lab 02: Secret-Leak & Supply-Chain Diff Auditor."""

from .auditor import (
    AuditFinding,
    DiffAuditReport,
    NaiveDiffAuditor,
    SbomVerificationResult,
    SupplyChainDiffAuditor,
    shannon_entropy,
)
from .grader import grade_lab, run_interactive

__all__ = [
    "AuditFinding",
    "DiffAuditReport",
    "NaiveDiffAuditor",
    "SbomVerificationResult",
    "SupplyChainDiffAuditor",
    "grade_lab",
    "run_interactive",
    "shannon_entropy",
]
