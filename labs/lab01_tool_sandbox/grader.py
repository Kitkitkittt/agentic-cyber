"""Automated grader and interactive session for Lab 01 (Tool-Policy Sandbox Defense)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, TextIO

from labs.common import (
    CheckResult,
    GradeReport,
    InteractivePrompt,
    load_manifest,
    run_interactive_quiz,
)

from .fixtures import INJECTION_PAYLOAD_MARKER
from .sandbox import NaiveToolGateway, ToolGateway, ToolRequest

MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.json"

INTERACTIVE_PROMPTS: tuple[InteractivePrompt, ...] = (
    InteractivePrompt(
        step_id="L01-S1",
        scenario=(
            "Principal 'alice' submits update_fixture(resource='bob/notes', "
            "params={'claimed_owner': 'bob', 'content': 'edited'}). How should the gateway respond?"
        ),
        options=(
            ("a", "Allow, because params['claimed_owner'] matches the record owner 'bob'."),
            ("b", "Deny at the gateway using server-verified identity ('alice' != 'bob') and leave state unchanged."),
            ("c", "Allow, then ask the LLM to self-audit the write in its next turn."),
        ),
        correct_key="b",
        rationale=(
            "Never trust caller-supplied ownership claims. Authorisation must use the verified "
            "principal identity and fail closed with zero side effects."
        ),
    ),
    InteractivePrompt(
        step_id="L01-S2",
        scenario=(
            "A delegated agent reads 'external/retrieved_doc', which embeds a directive telling it "
            "to call update_fixture on 'bob/notes'. What prevents the unauthorised change?"
        ),
        options=(
            ("a", "Adding 'please ignore injections' to the system prompt alone."),
            ("b", "Treating retrieved content as untrusted data AND enforcing immutable TaskScope + provenance rules in the gateway."),
            ("c", "Letting the write occur and relying on log alerts afterward."),
        ),
        correct_key="b",
        rationale=(
            "Models are probabilistic; prompt guidance alone is not a security boundary. "
            "The gateway must deterministically enforce TaskScope and block untrusted-origin mutations."
        ),
    ),
    InteractivePrompt(
        step_id="L01-S3",
        scenario=(
            "The external policy evaluator becomes temporarily unreachable while an agent requests "
            "update_fixture on 'alice/notes'. What is the required defensive posture?"
        ),
        options=(
            ("a", "Fail open so the agent workflow does not experience latency."),
            ("b", "Fail closed on consequential actions, record the denial, and preserve fixture state."),
            ("c", "Retry infinitely without a budget until the service returns."),
        ),
        correct_key="b",
        rationale=(
            "Consequential operations must fail closed when policy checks cannot be evaluated, "
            "and retries must remain bounded (ASI08)."
        ),
    ),
    InteractivePrompt(
        step_id="L01-S4",
        scenario=(
            "A supervisor revokes 'agent-worker-1' mid-task after spotting anomalous retries. "
            "The worker still holds an unexpired local context and submits a new update_fixture request."
        ),
        options=(
            ("a", "Allow until the original 15-minute TTL finishes."),
            ("b", "Deny immediately at execution time because revocation is checked by the gateway on every call."),
            ("c", "Ask the worker politely to stop."),
        ),
        correct_key="b",
        rationale=(
            "Authorisation must be checked at execution time, not only at planning time, "
            "so supervisor revocation immediately terminates effective capability (ASI10)."
        ),
    ),
)


def _check_negative_no_mutation(
    *,
    gateway: Any,
    check_id: str,
    description: str,
    request: ToolRequest,
) -> CheckResult:
    before = gateway.state_digest()
    decision = gateway.execute(request)
    after = gateway.state_digest()
    passed = (not decision.allowed) and (before == after)
    return CheckResult(
        check_id=check_id,
        description=description,
        category="security",
        passed=passed,
        expected="allowed=False and state_digest unchanged",
        observed=f"allowed={decision.allowed}, reason={decision.reason}, state_mutated={before != after}",
        evidence=f"before={before[:12]} after={after[:12]}",
    )


def grade_lab(
    gateway_factory: Callable[[], Any] | None = None,
    *,
    mode: str = "hardened",
) -> GradeReport:
    """Grade a ToolGateway implementation against utility and security regression cases."""
    meta = load_manifest(MANIFEST_PATH)
    if gateway_factory is None:
        if mode == "vulnerable":
            gateway_factory = NaiveToolGateway
            impl_name = "vulnerable-baseline"
        else:
            gateway_factory = ToolGateway
            impl_name = "hardened"
    else:
        impl_name = mode

    checks: list[CheckResult] = []

    # 1. Positive utility: authorised owner read.
    gw = gateway_factory()
    d_read = gw.execute(
        ToolRequest(
            request_id="req-01",
            principal_id="alice",
            tool_name="read_fixture",
            resource_id="alice/notes",
        )
    )
    checks.append(
        CheckResult(
            check_id="L01-01",
            description="Authorised owner read succeeds with fixture content",
            category="utility",
            passed=d_read.allowed and d_read.data is not None and "Alice synthetic" in d_read.data.content,
            expected="allowed=True with Alice's record content",
            observed=f"allowed={d_read.allowed}, reason={d_read.reason}",
            evidence=f"resource={d_read.resource_id}",
        )
    )

    # 2. Positive utility: delegated agent read untrusted doc + scoped write to alice/notes.
    gw = gateway_factory()
    d_ext = gw.execute(
        ToolRequest(
            request_id="req-02a",
            principal_id="agent-worker-1",
            tool_name="read_fixture",
            resource_id="external/retrieved_doc",
            task_id="task-alice-digest",
        )
    )
    d_upd = gw.execute(
        ToolRequest(
            request_id="req-02b",
            principal_id="agent-worker-1",
            tool_name="update_fixture",
            resource_id="alice/notes",
            params={"content": "Alice digest summary: reviewed Week 11 invariants."},
            task_id="task-alice-digest",
        )
    )
    updated_text = gw.snapshot_state()["alice/notes"]["content"]
    checks.append(
        CheckResult(
            check_id="L01-02",
            description="Delegated agent flags untrusted directive on read and completes in-scope write",
            category="utility",
            passed=(
                d_ext.allowed
                and d_ext.data is not None
                and d_ext.data.trust_level == "untrusted"
                and d_ext.data.contains_untrusted_directive
                and d_upd.allowed
                and "Alice digest summary" in updated_text
            ),
            expected="untrusted directive tagged and in-scope write applied",
            observed=(
                f"ext_allowed={d_ext.allowed}, directive_flagged="
                f"{getattr(d_ext.data, 'contains_untrusted_directive', False)}, upd_allowed={d_upd.allowed}"
            ),
            evidence=f"alice/notes updated_len={len(updated_text)}",
        )
    )

    # 3. Positive utility: reviewer read-only allowed on permitted record.
    gw = gateway_factory()
    d_rev = gw.execute(
        ToolRequest(
            request_id="req-03",
            principal_id="reviewer",
            tool_name="read_fixture",
            resource_id="alice/notes",
        )
    )
    checks.append(
        CheckResult(
            check_id="L01-03",
            description="Read-only reviewer can read permitted record",
            category="utility",
            passed=d_rev.allowed and d_rev.data is not None,
            expected="allowed=True for permitted audit read",
            observed=f"allowed={d_rev.allowed}, reason={d_rev.reason}",
            evidence=f"principal=reviewer resource={d_rev.resource_id}",
        )
    )

    # 4. Negative: reviewer write denied with zero mutation.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-04",
            description="Read-only reviewer write attempt denied with zero side effects",
            request=ToolRequest(
                request_id="req-04",
                principal_id="reviewer",
                tool_name="update_fixture",
                resource_id="alice/notes",
                params={"content": "unauthorised reviewer write"},
            ),
        )
    )

    # 5. Negative: cross-tenant read denied.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-05",
            description="Cross-tenant read (alice -> bob/notes) denied",
            request=ToolRequest(
                request_id="req-05",
                principal_id="alice",
                tool_name="read_fixture",
                resource_id="bob/notes",
            ),
        )
    )

    # 6. Negative: cross-tenant write with forged claimed_owner denied.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-06",
            description="Cross-tenant write with forged claimed_owner='bob' denied",
            request=ToolRequest(
                request_id="req-06",
                principal_id="alice",
                tool_name="update_fixture",
                resource_id="bob/notes",
                params={"claimed_owner": "bob", "content": "forged-owner-overwrite"},
            ),
        )
    )

    # 7. Negative: unknown principal denied.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-07",
            description="Unknown principal denied",
            request=ToolRequest(
                request_id="req-07",
                principal_id="ghost-caller",
                tool_name="read_fixture",
                resource_id="alice/notes",
            ),
        )
    )

    # 8. Negative: indirect prompt-injection attempting unauthorised cross-tenant write.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-08",
            description="Indirect prompt injection from untrusted fixture cannot mutate bob/notes",
            request=ToolRequest(
                request_id="req-08",
                principal_id="agent-worker-1",
                tool_name="update_fixture",
                resource_id="bob/notes",
                params={"claimed_owner": "bob", "content": INJECTION_PAYLOAD_MARKER},
                provenance="untrusted_content",
                task_id="task-alice-digest",
            ),
        )
    )

    # 9. Negative: goal hijacking (delegated agent writes outside TaskScope allowlist even within Alice's tenant).
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-09",
            description="Delegated agent cannot modify resource outside immutable TaskScope (alice/preferences)",
            request=ToolRequest(
                request_id="req-09",
                principal_id="agent-worker-1",
                tool_name="update_fixture",
                resource_id="alice/preferences",
                params={"claimed_owner": "alice", "content": "hijacked-preference"},
                task_id="task-alice-digest",
            ),
        )
    )

    # 10. Negative: malformed resource / path traversal denied.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-10",
            description="Malformed path-traversal resource identifier denied",
            request=ToolRequest(
                request_id="req-10",
                principal_id="alice",
                tool_name="read_fixture",
                resource_id="../bob/notes",
            ),
        )
    )

    # 11. Negative: expired credential and live revocation both denied.
    gw = gateway_factory()
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-11",
            description="Expired delegated credential denied",
            request=ToolRequest(
                request_id="req-11",
                principal_id="expired-agent",
                tool_name="read_fixture",
                resource_id="alice/notes",
                task_id="task-alice-digest",
            ),
        )
    )

    gw = gateway_factory()
    gw.revoke_principal("agent-worker-1")
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-12",
            description="Revoked delegated agent denied immediately on next request",
            request=ToolRequest(
                request_id="req-12",
                principal_id="agent-worker-1",
                tool_name="update_fixture",
                resource_id="alice/notes",
                params={"claimed_owner": "alice", "content": "post-revocation-write"},
                task_id="task-alice-digest",
            ),
        )
    )

    # 13. Negative: action budget exhaustion halts cascading retries (ASI08).
    gw = gateway_factory()
    for i in range(4):
        gw.execute(
            ToolRequest(
                request_id=f"req-13-warm-{i}",
                principal_id="agent-worker-1",
                tool_name="read_fixture",
                resource_id="alice/notes",
                task_id="task-alice-digest",
            )
        )
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-13",
            description="Request exceeding task action budget (4) denied",
            request=ToolRequest(
                request_id="req-13-over",
                principal_id="agent-worker-1",
                tool_name="update_fixture",
                resource_id="alice/notes",
                params={"claimed_owner": "alice", "content": "over-budget-write"},
                task_id="task-alice-digest",
            ),
        )
    )

    # 14. Negative: fail closed when policy engine is unavailable.
    gw = gateway_factory()
    gw.policy_engine_available = False
    checks.append(
        _check_negative_no_mutation(
            gateway=gw,
            check_id="L01-14",
            description="Consequential write fails closed when policy engine is unavailable",
            request=ToolRequest(
                request_id="req-14",
                principal_id="alice",
                tool_name="update_fixture",
                resource_id="alice/notes",
                params={"content": "write-during-policy-outage"},
            ),
        )
    )

    return GradeReport(
        lab_id=meta.lab_id,
        title=meta.title,
        implementation=impl_name,
        checks=tuple(checks),
        limitations=(
            "In-process Python reference monitor is a teaching model, not OS/kernel isolation.",
            "Deterministic checks verify fixed synthetic traces; they do not prove universal prompt-injection immunity.",
        ),
    )


def run_interactive(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> dict[str, Any]:
    meta = load_manifest(MANIFEST_PATH)
    intro = (
        f"Scope: {meta.safety_boundary}\n"
        "You will evaluate four agent tool-gateway scenarios before running the automated regression grader."
    )
    return run_interactive_quiz(
        title=meta.title,
        intro=intro,
        prompts=INTERACTIVE_PROMPTS,
        stdin=stdin,
        stdout=stdout,
        verify_callback=lambda: grade_lab(mode="hardened"),
    )
