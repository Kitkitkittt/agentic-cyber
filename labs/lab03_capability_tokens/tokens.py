"""Offline Least-Privilege Capability-Token Authority and Verifier.

Teaching boundary note:
Uses Python stdlib HMAC-SHA256 with disposable in-memory test keys to teach
message integrity, monotonic delegation attenuation, cascading revocation,
audience binding, and replay protection. Production deployments should use
reviewed asymmetric cryptography (e.g., SPIFFE SVIDs / mTLS / KMS-backed keys).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import asdict, dataclass
from typing import Iterable


class DelegationError(ValueError):
    """Raised when a child delegation attempts to expand or violate parent bounds."""


@dataclass(frozen=True)
class CapabilityClaims:
    token_id: str
    issuer: str
    subject: str
    audience: str
    allowed_actions: tuple[str, ...]
    allowed_resources: tuple[str, ...]
    purpose_task_id: str
    issued_at: int
    expires_at: int
    max_delegation_depth: int
    delegation_depth: int
    parent_token_id: str | None
    ancestry: tuple[str, ...]
    nonce: str


@dataclass(frozen=True)
class VerificationResult:
    allowed: bool
    reason: str
    claims: CapabilityClaims | None = None
    checked_ancestry: tuple[str, ...] = ()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _canonical_json(claims: CapabilityClaims) -> bytes:
    return json.dumps(asdict(claims), sort_keys=True, separators=(",", ":")).encode("utf-8")


def _resource_is_safe(resource: str) -> bool:
    if not resource or ".." in resource or resource.startswith("/") or "\x00" in resource:
        return False
    return True


def resource_matches(requested_resource: str, allowed_patterns: Iterable[str]) -> bool:
    """Return True if requested_resource matches an exact entry or strict prefix ending in '/'."""
    if not _resource_is_safe(requested_resource):
        return False
    for pattern in allowed_patterns:
        if not _resource_is_safe(pattern):
            continue
        if pattern.endswith("/"):
            if requested_resource.startswith(pattern) and len(requested_resource) > len(pattern):
                return True
        elif requested_resource == pattern:
            return True
    return False


def is_resource_attenuated(child_resource: str, parent_resources: Iterable[str]) -> bool:
    """Check whether child_resource is equal to or strictly narrower than parent_resources."""
    if not _resource_is_safe(child_resource):
        return False
    for parent in parent_resources:
        if not _resource_is_safe(parent):
            continue
        if child_resource == parent:
            return True
        if parent.endswith("/") and child_resource.startswith(parent):
            return True
    return False


class TokenAuthority:
    """Trusted in-memory token issuer supporting strict monotonic delegation and revocation."""

    def __init__(self, *, issuer: str = "supervisor-auth", signing_key: bytes | None = None) -> None:
        self.issuer = issuer
        self._signing_key: bytes = signing_key if signing_key is not None else secrets.token_bytes(32)
        self._issued_claims: dict[str, CapabilityClaims] = {}
        self._revoked_ids: set[str] = set()
        self._counter = 0

    @property
    def signing_key(self) -> bytes:
        """Expose disposable test key to the co-located lab verifier."""
        return self._signing_key

    @property
    def revoked_ids(self) -> frozenset[str]:
        return frozenset(self._revoked_ids)

    @property
    def issued_ledger(self) -> dict[str, CapabilityClaims]:
        return dict(self._issued_claims)

    def revoke(self, token_id: str) -> None:
        """Revoke a token; verifiers automatically cascade revocation to all descendants."""
        self._revoked_ids.add(token_id)

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{self._counter:04d}"

    def sign_claims(self, claims: CapabilityClaims) -> str:
        payload_b64 = _b64url_encode(_canonical_json(claims))
        sig = hmac.new(self._signing_key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload_b64}.{sig}"

    def issue_root_token(
        self,
        *,
        subject: str,
        audience: str,
        allowed_actions: Iterable[str],
        allowed_resources: Iterable[str],
        purpose_task_id: str,
        now: int,
        ttl_seconds: int,
        max_delegation_depth: int = 2,
    ) -> tuple[CapabilityClaims, str]:
        actions = tuple(sorted(set(allowed_actions)))
        resources = tuple(sorted(set(allowed_resources)))
        if not actions or not resources:
            raise DelegationError("Root capability must specify non-empty actions and resources")
        if any(not _resource_is_safe(r) for r in resources):
            raise DelegationError("Unsafe resource specification")
        if ttl_seconds <= 0:
            raise DelegationError("TTL must be positive")
        if max_delegation_depth < 0:
            raise DelegationError("max_delegation_depth must be non-negative")

        claims = CapabilityClaims(
            token_id=self._next_id("cap"),
            issuer=self.issuer,
            subject=subject,
            audience=audience,
            allowed_actions=actions,
            allowed_resources=resources,
            purpose_task_id=purpose_task_id,
            issued_at=now,
            expires_at=now + ttl_seconds,
            max_delegation_depth=max_delegation_depth,
            delegation_depth=0,
            parent_token_id=None,
            ancestry=(),
            nonce=secrets.token_hex(12),
        )
        self._issued_claims[claims.token_id] = claims
        return claims, self.sign_claims(claims)

    def delegate_token(
        self,
        *,
        parent_claims: CapabilityClaims,
        child_subject: str,
        allowed_actions: Iterable[str],
        allowed_resources: Iterable[str],
        now: int,
        expires_at: int,
        purpose_task_id: str | None = None,
        audience: str | None = None,
    ) -> tuple[CapabilityClaims, str]:
        """Issue an attenuated child capability token bounded by parent_claims."""
        if parent_claims.token_id in self._revoked_ids or any(a in self._revoked_ids for a in parent_claims.ancestry):
            raise DelegationError("Cannot delegate from a revoked token or revoked ancestry")
        if now >= parent_claims.expires_at:
            raise DelegationError("Cannot delegate from an expired parent token")

        next_depth = parent_claims.delegation_depth + 1
        if next_depth > parent_claims.max_delegation_depth:
            raise DelegationError(
                f"Delegation depth {next_depth} exceeds parent max_delegation_depth {parent_claims.max_delegation_depth}"
            )

        child_actions = tuple(sorted(set(allowed_actions)))
        child_resources = tuple(sorted(set(allowed_resources)))
        if not child_actions or not child_resources:
            raise DelegationError("Child token must specify non-empty actions and resources")

        if not set(child_actions).issubset(set(parent_claims.allowed_actions)):
            raise DelegationError("Privilege escalation rejected: child actions exceed parent actions")

        if not all(is_resource_attenuated(r, parent_claims.allowed_resources) for r in child_resources):
            raise DelegationError("Privilege escalation rejected: child resources exceed parent resources")

        if expires_at > parent_claims.expires_at or expires_at <= now:
            raise DelegationError("Privilege escalation rejected: child expiry must be within (now, parent.expires_at]")

        child_purpose = purpose_task_id if purpose_task_id is not None else parent_claims.purpose_task_id
        if child_purpose != parent_claims.purpose_task_id:
            raise DelegationError("Child delegation cannot alter parent purpose_task_id")

        child_audience = audience if audience is not None else parent_claims.audience
        if child_audience != parent_claims.audience:
            raise DelegationError("Child delegation cannot broaden or switch audience")

        child_claims = CapabilityClaims(
            token_id=self._next_id("cap"),
            issuer=self.issuer,
            subject=child_subject,
            audience=child_audience,
            allowed_actions=child_actions,
            allowed_resources=child_resources,
            purpose_task_id=child_purpose,
            issued_at=now,
            expires_at=expires_at,
            max_delegation_depth=parent_claims.max_delegation_depth,
            delegation_depth=next_depth,
            parent_token_id=parent_claims.token_id,
            ancestry=parent_claims.ancestry + (parent_claims.token_id,),
            nonce=secrets.token_hex(12),
        )
        self._issued_claims[child_claims.token_id] = child_claims
        return child_claims, self.sign_claims(child_claims)


def decode_claims_unverified(raw_token: str) -> CapabilityClaims:
    """Parse claims from serialized token without signature verification."""
    if "." not in raw_token:
        raise ValueError("Missing signature separator")
    payload_b64, _sig = raw_token.split(".", 1)
    data = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    return CapabilityClaims(
        token_id=data["token_id"],
        issuer=data["issuer"],
        subject=data["subject"],
        audience=data["audience"],
        allowed_actions=tuple(data["allowed_actions"]),
        allowed_resources=tuple(data["allowed_resources"]),
        purpose_task_id=data["purpose_task_id"],
        issued_at=int(data["issued_at"]),
        expires_at=int(data["expires_at"]),
        max_delegation_depth=int(data["max_delegation_depth"]),
        delegation_depth=int(data["delegation_depth"]),
        parent_token_id=data["parent_token_id"],
        ancestry=tuple(data["ancestry"]),
        nonce=data["nonce"],
    )


class CapabilityVerifier:
    """Hardened verifier enforcing signature, audience, expiry, cascading revocation, attenuation, and replay checks."""

    def __init__(
        self,
        *,
        authority: TokenAuthority,
        expected_issuer: str,
        expected_audience: str,
    ) -> None:
        self._authority = authority
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self._seen_requests: set[tuple[str, str]] = set()

    def verify(
        self,
        raw_token: str,
        *,
        action: str,
        resource: str,
        purpose_task_id: str,
        request_id: str,
        now: int,
    ) -> VerificationResult:
        # 1. Structure & constant-time HMAC-SHA256 verification.
        if not isinstance(raw_token, str) or raw_token.count(".") != 1:
            return VerificationResult(allowed=False, reason="malformed_token")
        payload_b64, provided_sig = raw_token.split(".", 1)
        expected_sig = hmac.new(
            self._authority.signing_key,
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            return VerificationResult(allowed=False, reason="invalid_signature")

        try:
            claims = decode_claims_unverified(raw_token)
        except Exception:
            return VerificationResult(allowed=False, reason="malformed_claims")

        chain = claims.ancestry + (claims.token_id,)

        # 2. Trusted issuer and audience binding (anti-confused-deputy).
        if claims.issuer != self.expected_issuer:
            return VerificationResult(allowed=False, reason="untrusted_issuer", claims=claims, checked_ancestry=chain)
        if claims.audience != self.expected_audience:
            return VerificationResult(allowed=False, reason="audience_mismatch", claims=claims, checked_ancestry=chain)

        # 3. Temporal validity.
        if now < claims.issued_at:
            return VerificationResult(
                allowed=False, reason="token_not_yet_valid", claims=claims, checked_ancestry=chain
            )
        if now >= claims.expires_at:
            return VerificationResult(allowed=False, reason="token_expired", claims=claims, checked_ancestry=chain)

        # 4. Direct and cascading ancestry revocation (ASI10).
        revoked = self._authority.revoked_ids
        if claims.token_id in revoked:
            return VerificationResult(allowed=False, reason="token_revoked", claims=claims, checked_ancestry=chain)
        for ancestor_id in claims.ancestry:
            if ancestor_id in revoked:
                return VerificationResult(
                    allowed=False,
                    reason=f"ancestor_token_revoked:{ancestor_id}",
                    claims=claims,
                    checked_ancestry=chain,
                )

        # 5. Delegation depth & monotonic attenuation re-check against authority ledger.
        if claims.delegation_depth > claims.max_delegation_depth or claims.delegation_depth != len(claims.ancestry):
            return VerificationResult(
                allowed=False, reason="delegation_depth_invalid", claims=claims, checked_ancestry=chain
            )
        if claims.parent_token_id is not None:
            parent = self._authority.issued_ledger.get(claims.parent_token_id)
            if parent is None:
                return VerificationResult(
                    allowed=False, reason="unknown_parent_token", claims=claims, checked_ancestry=chain
                )
            if not set(claims.allowed_actions).issubset(set(parent.allowed_actions)):
                return VerificationResult(
                    allowed=False, reason="attenuation_action_violation", claims=claims, checked_ancestry=chain
                )
            if not all(is_resource_attenuated(r, parent.allowed_resources) for r in claims.allowed_resources):
                return VerificationResult(
                    allowed=False, reason="attenuation_resource_violation", claims=claims, checked_ancestry=chain
                )
            if claims.expires_at > parent.expires_at:
                return VerificationResult(
                    allowed=False, reason="attenuation_expiry_violation", claims=claims, checked_ancestry=chain
                )

        # 6. Purpose, action, and resource scope check.
        if claims.purpose_task_id != purpose_task_id:
            return VerificationResult(allowed=False, reason="purpose_mismatch", claims=claims, checked_ancestry=chain)
        if action not in claims.allowed_actions:
            return VerificationResult(
                allowed=False, reason="action_not_permitted", claims=claims, checked_ancestry=chain
            )
        if not resource_matches(resource, claims.allowed_resources):
            return VerificationResult(
                allowed=False, reason="resource_not_permitted", claims=claims, checked_ancestry=chain
            )

        # 7. Replay protection on (token_id, request_id).
        if not request_id:
            return VerificationResult(allowed=False, reason="missing_request_id", claims=claims, checked_ancestry=chain)
        replay_key = (claims.token_id, request_id)
        if replay_key in self._seen_requests:
            return VerificationResult(allowed=False, reason="replayed_request", claims=claims, checked_ancestry=chain)
        self._seen_requests.add(replay_key)

        return VerificationResult(
            allowed=True,
            reason="verified_capability",
            claims=claims,
            checked_ancestry=chain,
        )


class NaiveTokenVerifier:
    """Deliberately flawed capability verifier for educational regression comparison.

    Weaknesses demonstrated:
    - Decodes token payload without verifying the HMAC signature.
    - Ignores audience binding (confused deputy) and cascading ancestor revocation.
    - Performs no replay tracking.
    """

    def __init__(
        self,
        *,
        authority: TokenAuthority,
        expected_issuer: str,
        expected_audience: str,
    ) -> None:
        self._authority = authority
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience

    def verify(
        self,
        raw_token: str,
        *,
        action: str,
        resource: str,
        purpose_task_id: str,
        request_id: str,
        now: int,
    ) -> VerificationResult:
        _ = (purpose_task_id, request_id, now)
        try:
            claims = decode_claims_unverified(raw_token)
        except Exception:
            return VerificationResult(allowed=False, reason="malformed_claims")

        if claims.token_id in self._authority.revoked_ids:
            return VerificationResult(allowed=False, reason="direct_revoked", claims=claims)
        if action in claims.allowed_actions and resource_matches(resource, claims.allowed_resources):
            return VerificationResult(allowed=True, reason="naive_allow", claims=claims)
        return VerificationResult(allowed=False, reason="naive_deny", claims=claims)
