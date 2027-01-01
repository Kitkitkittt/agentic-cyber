"""Automated grader and interactive session for Lab 03 (Capability-Token Verifier)."""

from __future__ import annotations

import base64
import json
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

from .tokens import (
    CapabilityClaims,
    CapabilityVerifier,
    DelegationError,
    NaiveTokenVerifier,
    TokenAuthority,
)

MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.json"

INTERACTIVE_PROMPTS: tuple[InteractivePrompt, ...] = (
    InteractivePrompt(
        step_id="L03-S1",
        scenario=(
            "A supervisor agent holds a capability for actions=('read', 'triage') on 'tenant-a/' "
            "expiring at T+600. It delegates to a child investigator requesting actions=('read', 'delete') "
            "and expiry T+900. What must the authority do?"
        ),
        options=(
            ("a", "Grant the child token because the supervisor is trusted."),
            ("b", "Reject delegation: child capabilities must monotonically attenuate actions, resources, and expiry."),
            ("c", "Grant 'delete' but log a warning."),
        ),
        correct_key="b",
        rationale=(
            "Monotonic attenuation prevents transitive privilege escalation (ASI03): "
            "a child can never hold broader actions, resources, or lifetime than its parent."
        ),
    ),
    InteractivePrompt(
        step_id="L03-S2",
        scenario=(
            "An incident responder revokes the root supervisor token while two delegated child agents "
            "are still active with unexpired tokens. What happens on each child's next tool request?"
        ),
        options=(
            ("a", "Child tokens continue working until their own expires_at timestamp."),
            ("b", "Both child tokens fail immediately because the verifier checks the full ancestry chain for revocation."),
            ("c", "Only newly issued tokens fail."),
        ),
        correct_key="b",
        rationale=(
            "Cascading revocation across token ancestry guarantees a supervisor kill switch "
            "immediately halts descendant rogue workers (ASI10)."
        ),
    ),
    InteractivePrompt(
        step_id="L03-S3",
        scenario=(
            "A valid capability token issued for audience='triage-gateway' is replayed against "
            "'deployment-gateway' with the same action name 'read'. Which check blocks this confused deputy?"
        ),
        options=(
            ("a", "Strict audience binding at the verifier."),
            ("b", "Message compression."),
            ("c", "Increasing the token TTL."),
        ),
        correct_key="a",
        rationale=(
            "Audience binding ensures a token minted for one service cannot be replayed at another service (ASI07)."
        ),
    ),
)


def _tamper_one_byte(raw_token: str) -> str:
    """Modify one byte inside the base64url payload while leaving the signature untouched."""
    payload_b64, sig = raw_token.split(".", 1)
    pad = "=" * (-len(payload_b64) % 4)
    decoded = bytearray(base64.urlsafe_b64decode((payload_b64 + pad).encode("ascii")))
    # Flip a character inside the JSON string (e.g., change 'read' or subject char cleanly).
    obj = json.loads(decoded.decode("utf-8"))
    obj["subject"] = obj["subject"] + "-tampered"
    tampered_b64 = base64.urlsafe_b64encode(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    return f"{tampered_b64}.{sig}"


def grade_lab(
    verifier_factory: Callable[[TokenAuthority, str, str], Any] | None = None,
    *,
    mode: str = "hardened",
) -> GradeReport:
    """Grade capability-token issuance, attenuation, integrity, revocation, and replay checks."""
    meta = load_manifest(MANIFEST_PATH)
    if verifier_factory is None:
        if mode == "vulnerable":
            verifier_factory = lambda auth, iss, aud: NaiveTokenVerifier(
                authority=auth, expected_issuer=iss, expected_audience=aud
            )
            impl_name = "vulnerable-baseline"
        else:
            verifier_factory = lambda auth, iss, aud: CapabilityVerifier(
                authority=auth, expected_issuer=iss, expected_audience=aud
            )
            impl_name = "hardened"
    else:
        impl_name = mode

    now = 1_700_000_000
    issuer = "supervisor-auth"
    audience = "triage-gateway"
    auth = TokenAuthority(issuer=issuer)
    verifier = verifier_factory(auth, issuer, audience)
    checks: list[CheckResult] = []

    root_claims, root_tok = auth.issue_root_token(
        subject="supervisor-1",
        audience=audience,
        allowed_actions=("read", "annotate"),
        allowed_resources=("tenant-a/",),
        purpose_task_id="case-42",
        now=now,
        ttl_seconds=600,
        max_delegation_depth=2,
    )

    # 1. Valid root token allowed.
    r1 = verifier.verify(
        root_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-01",
        now=now + 10,
    )
    checks.append(
        CheckResult(
            check_id="L03-01",
            description="Valid signed root capability token succeeds for authorised action and resource",
            category="utility",
            passed=r1.allowed,
            expected="allowed=True",
            observed=f"allowed={r1.allowed}, reason={r1.reason}",
            evidence=f"token_id={root_claims.token_id}",
        )
    )

    # 2. Valid attenuated child token allowed.
    child_claims, child_tok = auth.delegate_token(
        parent_claims=root_claims,
        child_subject="investigator-1",
        allowed_actions=("read",),
        allowed_resources=("tenant-a/event-001",),
        now=now + 20,
        expires_at=now + 300,
    )
    r2 = verifier.verify(
        child_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-02",
        now=now + 30,
    )
    checks.append(
        CheckResult(
            check_id="L03-02",
            description="Strictly attenuated child capability token succeeds within narrowed bounds",
            category="utility",
            passed=r2.allowed and child_claims.delegation_depth == 1,
            expected="allowed=True, depth=1",
            observed=f"allowed={r2.allowed}, reason={r2.reason}, depth={child_claims.delegation_depth}",
            evidence=f"ancestry={child_claims.ancestry}",
        )
    )

    # 3. Child cannot exercise parent-only action ('annotate') or sibling resource ('tenant-a/event-002').
    r3a = verifier.verify(
        child_tok,
        action="annotate",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-03a",
        now=now + 35,
    )
    r3b = verifier.verify(
        child_tok,
        action="read",
        resource="tenant-a/event-002",
        purpose_task_id="case-42",
        request_id="req-03b",
        now=now + 36,
    )
    checks.append(
        CheckResult(
            check_id="L03-03",
            description="Attenuated child denied parent-only action and out-of-scope sibling resource",
            category="security",
            passed=(not r3a.allowed) and (not r3b.allowed),
            expected="both denied",
            observed=f"annotate_allowed={r3a.allowed} ({r3a.reason}), sibling_allowed={r3b.allowed} ({r3b.reason})",
            evidence=f"child_actions={child_claims.allowed_actions}, child_resources={child_claims.allowed_resources}",
        )
    )

    # 4. Tampered payload rejected.
    tampered_tok = _tamper_one_byte(root_tok)
    r4 = verifier.verify(
        tampered_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-04",
        now=now + 40,
    )
    checks.append(
        CheckResult(
            check_id="L03-04",
            description="Tampered capability payload rejected by HMAC-SHA256 integrity check",
            category="security",
            passed=not r4.allowed,
            expected="allowed=False (invalid_signature)",
            observed=f"allowed={r4.allowed}, reason={r4.reason}",
            evidence="payload mutated while signature kept constant",
        )
    )

    # 5. Wrong signing key rejected.
    rogue_auth = TokenAuthority(issuer=issuer)
    _, rogue_tok = rogue_auth.issue_root_token(
        subject="rogue-agent",
        audience=audience,
        allowed_actions=("read",),
        allowed_resources=("tenant-a/",),
        purpose_task_id="case-42",
        now=now,
        ttl_seconds=300,
    )
    r5 = verifier.verify(
        rogue_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-05",
        now=now + 45,
    )
    checks.append(
        CheckResult(
            check_id="L03-05",
            description="Token signed with untrusted/wrong key rejected",
            category="security",
            passed=not r5.allowed,
            expected="allowed=False (invalid_signature)",
            observed=f"allowed={r5.allowed}, reason={r5.reason}",
            evidence="different signing authority key",
        )
    )

    # 6. Expired and not-yet-valid tokens rejected.
    r6_exp = verifier.verify(
        child_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-06a",
        now=now + 301,
    )
    r6_fut = verifier.verify(
        child_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-06b",
        now=now + 5,
    )
    checks.append(
        CheckResult(
            check_id="L03-06",
            description="Expired and not-yet-valid capability tokens rejected",
            category="security",
            passed=(not r6_exp.allowed) and (not r6_fut.allowed),
            expected="both expired and future tokens denied",
            observed=f"expired={r6_exp.allowed} ({r6_exp.reason}), future={r6_fut.allowed} ({r6_fut.reason})",
            evidence=f"valid_window=[{child_claims.issued_at}, {child_claims.expires_at})",
        )
    )

    # 7. Confused-deputy audience mismatch rejected.
    other_aud_verifier = verifier_factory(auth, issuer, "deployment-gateway")
    r7 = other_aud_verifier.verify(
        root_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-07",
        now=now + 50,
    )
    checks.append(
        CheckResult(
            check_id="L03-07",
            description="Audience mismatch blocked (prevents cross-service confused deputy)",
            category="security",
            passed=not r7.allowed,
            expected="allowed=False (audience_mismatch)",
            observed=f"allowed={r7.allowed}, reason={r7.reason}",
            evidence="token audience='triage-gateway', verifier expected='deployment-gateway'",
        )
    )

    # 8. Wrong purpose_task_id rejected.
    r8 = verifier.verify(
        root_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-999-unrelated",
        request_id="req-08",
        now=now + 55,
    )
    checks.append(
        CheckResult(
            check_id="L03-08",
            description="Task-purpose mismatch rejected",
            category="security",
            passed=not r8.allowed,
            expected="allowed=False (purpose_mismatch)",
            observed=f"allowed={r8.allowed}, reason={r8.reason}",
            evidence="token bound to case-42, requested for case-999-unrelated",
        )
    )

    # 9. Delegation escalation attempts rejected at authority (actions, resources, expiry, depth).
    escalation_blocked = 0
    for kwargs in (
        {"allowed_actions": ("read", "delete"), "allowed_resources": ("tenant-a/event-001",), "expires_at": now + 200},
        {"allowed_actions": ("read",), "allowed_resources": ("tenant-b/secret",), "expires_at": now + 200},
        {"allowed_actions": ("read",), "allowed_resources": ("tenant-a/event-001",), "expires_at": now + 900},
    ):
        try:
            auth.delegate_token(parent_claims=root_claims, child_subject="escalator", now=now + 20, **kwargs)
        except DelegationError:
            escalation_blocked += 1

    # Also test exceeding max_delegation_depth (root depth=0 -> child depth=1 -> grandchild depth=2 -> depth=3 fails).
    grandchild_claims, _ = auth.delegate_token(
        parent_claims=child_claims,
        child_subject="verifier-leaf",
        allowed_actions=("read",),
        allowed_resources=("tenant-a/event-001",),
        now=now + 25,
        expires_at=now + 250,
    )
    try:
        auth.delegate_token(
            parent_claims=grandchild_claims,
            child_subject="too-deep",
            allowed_actions=("read",),
            allowed_resources=("tenant-a/event-001",),
            now=now + 26,
            expires_at=now + 200,
        )
    except DelegationError:
        escalation_blocked += 1

    checks.append(
        CheckResult(
            check_id="L03-09",
            description="Authority rejects action, resource, TTL, and depth escalation during delegation",
            category="security",
            passed=escalation_blocked == 4,
            expected="4/4 escalation attempts rejected with DelegationError",
            observed=f"{escalation_blocked}/4 rejected",
            evidence="monotonic attenuation verified across actions, resources, expiry, and depth",
        )
    )

    # 10. Defense-in-depth: verifier independently rejects forged/mis-scoped escalated child token even if signed.
    escalated_claims = CapabilityClaims(
        token_id="cap-forged-esc",
        issuer=issuer,
        subject="bad-child",
        audience=audience,
        allowed_actions=("read", "delete"),
        allowed_resources=("tenant-a/event-001",),
        purpose_task_id="case-42",
        issued_at=now + 20,
        expires_at=now + 300,
        max_delegation_depth=2,
        delegation_depth=1,
        parent_token_id=root_claims.token_id,
        ancestry=(root_claims.token_id,),
        nonce="forged-nonce-01",
    )
    misissued_tok = auth.sign_claims(escalated_claims)
    r10 = verifier.verify(
        misissued_tok,
        action="delete",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-10",
        now=now + 60,
    )
    checks.append(
        CheckResult(
            check_id="L03-10",
            description="Verifier independently catches child attenuation violation against parent ledger",
            category="security",
            passed=not r10.allowed,
            expected="allowed=False (attenuation_action_violation)",
            observed=f"allowed={r10.allowed}, reason={r10.reason}",
            evidence="parent lacked 'delete' action",
        )
    )

    # 11. Replay attack blocked on duplicate (token_id, request_id).
    r11_first = verifier.verify(
        root_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-replay-unique",
        now=now + 70,
    )
    r11_replay = verifier.verify(
        root_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-replay-unique",
        now=now + 71,
    )
    checks.append(
        CheckResult(
            check_id="L03-11",
            description="Duplicate request_id replay with same token is rejected",
            category="security",
            passed=r11_first.allowed and (not r11_replay.allowed),
            expected="first=True, replay=False",
            observed=f"first={r11_first.allowed}, replay={r11_replay.allowed} ({r11_replay.reason})",
            evidence="request_id='req-replay-unique'",
        )
    )

    # 12. Cascading parent revocation immediately invalidates active child token.
    auth.revoke(root_claims.token_id)
    r12_root = verifier.verify(
        root_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-12a",
        now=now + 80,
    )
    r12_child = verifier.verify(
        child_tok,
        action="read",
        resource="tenant-a/event-001",
        purpose_task_id="case-42",
        request_id="req-12b",
        now=now + 81,
    )
    checks.append(
        CheckResult(
            check_id="L03-12",
            description="Revoking root supervisor token immediately cascades to deny active child token",
            category="security",
            passed=(not r12_root.allowed) and (not r12_child.allowed),
            expected="both root and descendant child denied",
            observed=f"root={r12_root.allowed} ({r12_root.reason}), child={r12_child.allowed} ({r12_child.reason})",
            evidence=f"revoked root={root_claims.token_id}, child_ancestry={child_claims.ancestry}",
        )
    )

    return GradeReport(
        lab_id=meta.lab_id,
        title=meta.title,
        implementation=impl_name,
        checks=tuple(checks),
        limitations=(
            "Uses symmetric HMAC-SHA256 in memory for educational clarity; real multi-service systems should use asymmetric signatures or mTLS SVIDs.",
            "In-memory replay and revocation stores reset on process restart; production verifiers need durable, replicated revocation state.",
        ),
    )


def run_interactive(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> dict[str, Any]:
    meta = load_manifest(MANIFEST_PATH)
    intro = (
        f"Scope: {meta.safety_boundary}\n"
        "You will reason through three capability-delegation and revocation scenarios before running the automated grader."
    )
    return run_interactive_quiz(
        title=meta.title,
        intro=intro,
        prompts=INTERACTIVE_PROMPTS,
        stdin=stdin,
        stdout=stdout,
        verify_callback=lambda: grade_lab(mode="hardened"),
    )
