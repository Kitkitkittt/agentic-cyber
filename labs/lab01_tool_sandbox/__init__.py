"""Lab 01: Prompt-Injection & Tool-Policy Sandbox Defense."""

from .grader import grade_lab, run_interactive
from .sandbox import (
    AuditRecord,
    DataEnvelope,
    NaiveToolGateway,
    PolicyDecision,
    Principal,
    TaskScope,
    ToolGateway,
    ToolRequest,
)

__all__ = [
    "AuditRecord",
    "DataEnvelope",
    "NaiveToolGateway",
    "PolicyDecision",
    "Principal",
    "TaskScope",
    "ToolGateway",
    "ToolRequest",
    "grade_lab",
    "run_interactive",
]
