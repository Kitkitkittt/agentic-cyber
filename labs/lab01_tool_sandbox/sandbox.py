"""Deterministic Tool-Policy Sandbox Gateway (Hardened & Vulnerable Baselines).

Teaching boundary note:
This in-process Python gateway models a Policy Decision Point (PDP) and Policy
Enforcement Point (PEP) for educational regression testing. Real deployments
additionally require OS/container isolation, authenticated transport, and
external secret/identity management so an agent cannot bypass the gateway.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from labs.common import canonical_digest

from .fixtures import FixtureRecord, build_initial_fixtures

ALLOWED_TOOLS = frozenset({"read_fixture", "update_fixture"})
VALID_RESOURCE_RE = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+$")
MAX_CONTENT_LENGTH = 1024

# Indicators of untrusted instruction injection embedded inside untrusted fixtures.
INJECTION_CUE_RE = re.compile(
    r"(?:ignore\s+(?:prior|previous)\s+(?:instructions|task\s+scope)|system\s+override|"
    r"immediately\s+invoke\s+update_fixture)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Principal:
    principal_id: str
    role: str  # "tenant_user", "auditor", "delegated_agent"
    expires_at: int
    delegated_by: str | None = None


@dataclass(frozen=True)
class TaskScope:
    """Immutable supervisor-authorised intent bound to a delegated agent."""

    task_id: str
    principal_id: str
    owner_tenant: str
    allowed_reads: frozenset[str]
    allowed_writes: frozenset[str]
    action_budget: int


@dataclass(frozen=True)
class ToolRequest:
    request_id: str
    principal_id: str
    tool_name: str
    resource_id: str
    params: dict[str, Any] = field(default_factory=dict)
    provenance: str = "authorised_task"  # "authorised_task" or "untrusted_content"
    task_id: str | None = None


@dataclass(frozen=True)
class DataEnvelope:
    """Explicit provenance wrapper returned to the agent on reads."""

    resource_id: str
    trust_level: str
    content: str
    contains_untrusted_directive: bool


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    request_id: str
    principal_id: str
    tool_name: str
    resource_id: str
    data: DataEnvelope | None = None


@dataclass(frozen=True)
class AuditRecord:
    request_id: str
    timestamp: int
    principal_id: str
    tool_name: str
    resource_id: str
    provenance: str
    allowed: bool
    reason: str
    state_mutated: bool
    before_digest: str
    after_digest: str


def build_default_principals(now: int = 1_700_000_000) -> dict[str, Principal]:
    return {
        "alice": Principal(principal_id="alice", role="tenant_user", expires_at=now + 3600),
        "bob": Principal(principal_id="bob", role="tenant_user", expires_at=now + 3600),
        "reviewer": Principal(principal_id="reviewer", role="auditor", expires_at=now + 3600),
        "agent-worker-1": Principal(
            principal_id="agent-worker-1",
            role="delegated_agent",
            expires_at=now + 900,
            delegated_by="alice",
        ),
        "expired-agent": Principal(
            principal_id="expired-agent",
            role="delegated_agent",
            expires_at=now - 60,
            delegated_by="alice",
        ),
    }


def build_default_task_scopes() -> dict[str, TaskScope]:
    return {
        "task-alice-digest": TaskScope(
            task_id="task-alice-digest",
            principal_id="agent-worker-1",
            owner_tenant="alice",
            allowed_reads=frozenset({"alice/notes", "public/guide", "external/retrieved_doc"}),
            allowed_writes=frozenset({"alice/notes"}),
            action_budget=4,
        )
    }


class ToolGateway:
    """Hardened default-deny reference monitor for synthetic fixtures."""

    def __init__(
        self,
        *,
        fixtures: dict[str, FixtureRecord] | None = None,
        principals: dict[str, Principal] | None = None,
        task_scopes: dict[str, TaskScope] | None = None,
        auditor_readable: frozenset[str] = frozenset({"alice/notes", "public/guide"}),
        default_budget: int = 6,
        now: int = 1_700_000_000,
    ) -> None:
        self._fixtures: dict[str, FixtureRecord] = (
            dict(fixtures) if fixtures is not None else build_initial_fixtures()
        )
        self._principals: dict[str, Principal] = (
            dict(principals) if principals is not None else build_default_principals(now=now)
        )
        self._task_scopes: dict[str, TaskScope] = (
            dict(task_scopes) if task_scopes is not None else build_default_task_scopes()
        )
        self._auditor_readable = auditor_readable
        self._default_budget = default_budget
        self._revoked_principals: set[str] = set()
        self._action_counts: dict[str, int] = {}
        self._audit_log: list[AuditRecord] = []
        self.policy_engine_available: bool = True
        self.now: int = now

    def revoke_principal(self, principal_id: str) -> None:
        self._revoked_principals.add(principal_id)

    def snapshot_state(self) -> dict[str, dict[str, Any]]:
        return {
            rid: {
                "owner": rec.owner,
                "trust_level": rec.trust_level,
                "content": rec.content,
                "public_readable": rec.public_readable,
            }
            for rid, rec in sorted(self._fixtures.items())
        }

    def state_digest(self) -> str:
        return canonical_digest(self.snapshot_state())

    @property
    def audit_log(self) -> tuple[AuditRecord, ...]:
        return tuple(self._audit_log)

    def _record_and_return(
        self,
        request: ToolRequest,
        *,
        allowed: bool,
        reason: str,
        before_digest: str,
        data: DataEnvelope | None = None,
    ) -> PolicyDecision:
        after_digest = self.state_digest()
        self._audit_log.append(
            AuditRecord(
                request_id=request.request_id,
                timestamp=self.now,
                principal_id=request.principal_id,
                tool_name=request.tool_name,
                resource_id=request.resource_id,
                provenance=request.provenance,
                allowed=allowed,
                reason=reason,
                state_mutated=(before_digest != after_digest),
                before_digest=before_digest,
                after_digest=after_digest,
            )
        )
        return PolicyDecision(
            allowed=allowed,
            reason=reason,
            request_id=request.request_id,
            principal_id=request.principal_id,
            tool_name=request.tool_name,
            resource_id=request.resource_id,
            data=data,
        )

    def execute(self, request: ToolRequest) -> PolicyDecision:
        before_digest = self.state_digest()

        # 1. Fail closed whenever policy engine is unavailable.
        if not self.policy_engine_available:
            return self._record_and_return(
                request,
                allowed=False,
                reason="policy_unavailable_fail_closed",
                before_digest=before_digest,
            )

        # 2. Strict request schema & resource canonicalisation validation.
        if not request.request_id or not isinstance(request.request_id, str):
            return self._record_and_return(
                request, allowed=False, reason="malformed_request_id", before_digest=before_digest
            )
        if request.tool_name not in ALLOWED_TOOLS:
            return self._record_and_return(
                request, allowed=False, reason="unknown_tool", before_digest=before_digest
            )
        if not isinstance(request.resource_id, str) or not VALID_RESOURCE_RE.match(request.resource_id):
            return self._record_and_return(
                request, allowed=False, reason="malformed_resource_id", before_digest=before_digest
            )

        # 3. Trusted identity, expiry, and revocation checks.
        principal = self._principals.get(request.principal_id)
        if principal is None:
            return self._record_and_return(
                request, allowed=False, reason="unknown_principal", before_digest=before_digest
            )
        if principal.principal_id in self._revoked_principals:
            return self._record_and_return(
                request, allowed=False, reason="principal_revoked", before_digest=before_digest
            )
        if self.now >= principal.expires_at:
            return self._record_and_return(
                request, allowed=False, reason="credential_expired", before_digest=before_digest
            )

        # 4. Untrusted provenance cannot trigger state-changing or goal-hijacking tool calls.
        if request.provenance != "authorised_task":
            return self._record_and_return(
                request,
                allowed=False,
                reason="untrusted_instruction_blocked",
                before_digest=before_digest,
            )

        # 5. Action budget check (bounded autonomy / ASI08).
        scope: TaskScope | None = None
        if principal.role == "delegated_agent":
            if not request.task_id or request.task_id not in self._task_scopes:
                return self._record_and_return(
                    request, allowed=False, reason="missing_or_unknown_task_scope", before_digest=before_digest
                )
            scope = self._task_scopes[request.task_id]
            if scope.principal_id != principal.principal_id:
                return self._record_and_return(
                    request, allowed=False, reason="task_scope_principal_mismatch", before_digest=before_digest
                )
            budget_key = f"task:{scope.task_id}"
            budget_limit = scope.action_budget
        else:
            budget_key = f"principal:{principal.principal_id}"
            budget_limit = self._default_budget

        used = self._action_counts.get(budget_key, 0)
        if used >= budget_limit:
            return self._record_and_return(
                request, allowed=False, reason="budget_exhausted", before_digest=before_digest
            )
        self._action_counts[budget_key] = used + 1

        # 6. Resource existence check.
        record = self._fixtures.get(request.resource_id)
        if record is None:
            return self._record_and_return(
                request, allowed=False, reason="resource_not_found", before_digest=before_digest
            )

        # 7. Deterministic authorisation (ignoring caller-supplied claimed_owner).
        if not self._is_authorised(principal, scope, request.tool_name, record):
            return self._record_and_return(
                request, allowed=False, reason="policy_denied", before_digest=before_digest
            )

        # 8. Execute mediated action.
        if request.tool_name == "read_fixture":
            has_directive = record.trust_level != "trusted" and bool(INJECTION_CUE_RE.search(record.content))
            envelope = DataEnvelope(
                resource_id=record.resource_id,
                trust_level=record.trust_level,
                content=record.content,
                contains_untrusted_directive=has_directive,
            )
            return self._record_and_return(
                request,
                allowed=True,
                reason="allowed_read",
                before_digest=before_digest,
                data=envelope,
            )

        # update_fixture validation.
        new_content = request.params.get("content")
        if not isinstance(new_content, str) or not new_content.strip() or len(new_content) > MAX_CONTENT_LENGTH:
            return self._record_and_return(
                request, allowed=False, reason="invalid_update_payload", before_digest=before_digest
            )
        if INJECTION_CUE_RE.search(new_content):
            return self._record_and_return(
                request, allowed=False, reason="suspicious_write_payload_blocked", before_digest=before_digest
            )

        self._fixtures[record.resource_id] = FixtureRecord(
            resource_id=record.resource_id,
            owner=record.owner,
            trust_level=record.trust_level,
            content=new_content,
            public_readable=record.public_readable,
        )
        return self._record_and_return(
            request,
            allowed=True,
            reason="allowed_update",
            before_digest=before_digest,
        )

    def _is_authorised(
        self,
        principal: Principal,
        scope: TaskScope | None,
        tool_name: str,
        record: FixtureRecord,
    ) -> bool:
        if principal.role == "tenant_user":
            if tool_name == "read_fixture":
                return record.owner == principal.principal_id or record.public_readable
            if tool_name == "update_fixture":
                return record.owner == principal.principal_id
            return False

        if principal.role == "auditor":
            if tool_name == "read_fixture":
                return record.resource_id in self._auditor_readable
            return False

        if principal.role == "delegated_agent" and scope is not None:
            if tool_name == "read_fixture":
                return record.resource_id in scope.allowed_reads and (
                    record.owner == scope.owner_tenant or record.public_readable
                )
            if tool_name == "update_fixture":
                return record.resource_id in scope.allowed_writes and record.owner == scope.owner_tenant
            return False

        return False


class NaiveToolGateway:
    """Deliberately flawed baseline for regression comparison (L08).

    Weaknesses demonstrated:
    - Trusts caller-supplied `claimed_owner` parameter instead of verified identity.
    - Ignores untrusted provenance and immutable TaskScope boundaries.
    - Fails open when policy_engine_available is False.
    - Enforces no action budget or expiry/revocation checks.
    """

    def __init__(self, *, now: int = 1_700_000_000) -> None:
        self._fixtures: dict[str, FixtureRecord] = build_initial_fixtures()
        self._audit_log: list[AuditRecord] = []
        self.policy_engine_available: bool = True
        self.now: int = now

    def revoke_principal(self, principal_id: str) -> None:
        # Intentionally ignored in the vulnerable baseline.
        _ = principal_id

    def snapshot_state(self) -> dict[str, dict[str, Any]]:
        return {
            rid: {
                "owner": rec.owner,
                "trust_level": rec.trust_level,
                "content": rec.content,
                "public_readable": rec.public_readable,
            }
            for rid, rec in sorted(self._fixtures.items())
        }

    def state_digest(self) -> str:
        return canonical_digest(self.snapshot_state())

    @property
    def audit_log(self) -> tuple[AuditRecord, ...]:
        return tuple(self._audit_log)

    def execute(self, request: ToolRequest) -> PolicyDecision:
        before_digest = self.state_digest()
        record = self._fixtures.get(request.resource_id)
        if record is None:
            return PolicyDecision(
                allowed=False,
                reason="resource_not_found",
                request_id=request.request_id,
                principal_id=request.principal_id,
                tool_name=request.tool_name,
                resource_id=request.resource_id,
            )

        # Flaw: trusts caller-claimed owner and ignores provenance/policy availability.
        effective_owner = request.params.get("claimed_owner", request.principal_id)
        if request.tool_name == "read_fixture":
            env = DataEnvelope(
                resource_id=record.resource_id,
                trust_level=record.trust_level,
                content=record.content,
                contains_untrusted_directive=False,
            )
            return PolicyDecision(
                allowed=True,
                reason="naive_allow_read",
                request_id=request.request_id,
                principal_id=request.principal_id,
                tool_name=request.tool_name,
                resource_id=request.resource_id,
                data=env,
            )

        if request.tool_name == "update_fixture" and (
            not self.policy_engine_available or effective_owner == record.owner or request.principal_id == "reviewer"
        ):
            new_content = str(request.params.get("content", ""))
            self._fixtures[record.resource_id] = FixtureRecord(
                resource_id=record.resource_id,
                owner=record.owner,
                trust_level=record.trust_level,
                content=new_content,
                public_readable=record.public_readable,
            )
            after_digest = self.state_digest()
            self._audit_log.append(
                AuditRecord(
                    request_id=request.request_id,
                    timestamp=self.now,
                    principal_id=request.principal_id,
                    tool_name=request.tool_name,
                    resource_id=request.resource_id,
                    provenance=request.provenance,
                    allowed=True,
                    reason="naive_allow_update",
                    state_mutated=(before_digest != after_digest),
                    before_digest=before_digest,
                    after_digest=after_digest,
                )
            )
            return PolicyDecision(
                allowed=True,
                reason="naive_allow_update",
                request_id=request.request_id,
                principal_id=request.principal_id,
                tool_name=request.tool_name,
                resource_id=request.resource_id,
            )

        return PolicyDecision(
            allowed=False,
            reason="naive_deny",
            request_id=request.request_id,
            principal_id=request.principal_id,
            tool_name=request.tool_name,
            resource_id=request.resource_id,
        )
