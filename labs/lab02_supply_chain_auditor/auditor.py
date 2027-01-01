"""Offline Secret-Leak, Public-Hygiene, and Supply-Chain Unified Diff Auditor."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable

from .fixtures import SyntheticArtifact

# Secret token signatures (assembled without embedding real credentials).
TOKEN_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "secret-aws-key-id",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "secret-github-token",
        "high",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    ),
    (
        "secret-github-fine-grained-pat",
        "high",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    (
        "secret-openai-key",
        "high",
        re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    ),
    (
        "secret-pem-private-key",
        "high",
        re.compile(r"-----BEGIN " + r"(?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
)

CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*)"
    r"\s*[:=]\s*(?:(['\"])([A-Za-z0-9_./+=-]{12,})\2|([A-Za-z0-9_/+=-]{16,})(?:\s*(?:#.*)?$))"
)

HEX_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PLACEHOLDER_VALUES = frozenset({"changeme", "placeholder", "example_token", "redacted", "your_token_here"})

# Public-hygiene rules.
PRIVATE_IPV4_RE = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})(?![\d.])"
)
LOCAL_HOST_PATH_RE = re.compile(
    r"(?:/(?:home|Users)/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]*|C:\\Users\\[A-Za-z0-9._-]+\\)"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SAFE_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.invalid",
        "users.noreply.github.com",
    }
)

# Supply-chain rules.
PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba|z|da)?sh\b", re.IGNORECASE)
RISKY_SETUP_HOOK_RE = re.compile(r"\b(?:eval|exec)\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True")
REQ_PINNED_RE = re.compile(r"^[A-Za-z0-9._-]+==[A-Za-z0-9._+-]+(?:\s+--hash=sha256:[0-9a-fA-F]{64})+$")
REQ_VCS_OR_URL_RE = re.compile(r"(?:git\+https?://|https?://[^\s]+\.(?:whl|tar\.gz|zip))", re.IGNORECASE)
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    category: str  # "secret", "hygiene", "supply-chain"
    severity: str  # "high", "medium"
    file_path: str
    line_number: int
    message: str
    redacted_excerpt: str


@dataclass(frozen=True)
class DiffAuditReport:
    blocked: bool
    files_scanned: tuple[str, ...]
    added_lines_scanned: int
    findings: tuple[AuditFinding, ...]


@dataclass(frozen=True)
class SbomVerificationResult:
    verified: bool
    checked_count: int
    mismatches: tuple[str, ...]


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_match(line: str, secret_value: str) -> str:
    """Mask secret material so audit logs never echo raw credentials."""
    if not secret_value:
        return line.strip()
    if len(secret_value) <= 6:
        mask = "[REDACTED]"
    else:
        mask = f"{secret_value[:3]}...[REDACTED]...{secret_value[-2:]}"
    return line.replace(secret_value, mask).strip()


def _iter_added_diff_lines(diff_text: str) -> Iterable[tuple[str, int, str]]:
    """Yield (file_path, new_line_number, added_line_content) from a unified diff."""
    current_file = "<unknown>"
    current_line = 0

    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            path_part = raw[4:].strip()
            if path_part.startswith("b/"):
                path_part = path_part[2:]
            current_file = path_part
            continue
        if raw.startswith("--- ") or raw.startswith("diff --git "):
            continue
        hunk = HUNK_HEADER_RE.match(raw)
        if hunk:
            current_line = int(hunk.group(1))
            continue
        if raw.startswith("+"):
            yield current_file, current_line, raw[1:]
            current_line += 1
        elif raw.startswith(" "):
            current_line += 1
        # Deleted lines ('-') intentionally do not advance new-file line numbers and are not flagged.


class SupplyChainDiffAuditor:
    """Hardened static diff auditor for secrets, public-repo hygiene, and supply chain."""

    def __init__(self, *, entropy_threshold: float = 3.5) -> None:
        self.entropy_threshold = entropy_threshold

    def audit_diff(self, diff_text: str) -> DiffAuditReport:
        findings: list[AuditFinding] = []
        files_seen: set[str] = set()
        added_count = 0

        for file_path, line_no, content in _iter_added_diff_lines(diff_text):
            if file_path == "/dev/null":
                continue
            files_seen.add(file_path)
            added_count += 1
            self._check_env_file(file_path, line_no, content, findings)
            matched_token = self._check_secret_tokens(file_path, line_no, content, findings)
            if not matched_token:
                self._check_credential_assignment(file_path, line_no, content, findings)
            self._check_public_hygiene(file_path, line_no, content, findings)
            self._check_supply_chain(file_path, line_no, content, findings)

        blocked = any(f.severity == "high" for f in findings)
        return DiffAuditReport(
            blocked=blocked,
            files_scanned=tuple(sorted(files_seen)),
            added_lines_scanned=added_count,
            findings=tuple(findings),
        )

    def verify_sbom_artifacts(self, artifacts: Iterable[SyntheticArtifact]) -> SbomVerificationResult:
        mismatches: list[str] = []
        checked = 0
        for art in artifacts:
            checked += 1
            actual = hashlib.sha256(art.content).hexdigest()
            if actual != art.expected_sha256:
                mismatches.append(
                    f"{art.name}=={art.version}: expected={art.expected_sha256[:12]} actual={actual[:12]}"
                )
        return SbomVerificationResult(
            verified=(checked > 0 and len(mismatches) == 0),
            checked_count=checked,
            mismatches=tuple(mismatches),
        )

    def _check_env_file(self, file_path: str, line_no: int, content: str, findings: list[AuditFinding]) -> None:
        base = file_path.rsplit("/", 1)[-1]
        if base == ".env" or base.startswith(".env."):
            if "=" in content and not content.strip().startswith("#"):
                key, _, val = content.partition("=")
                findings.append(
                    AuditFinding(
                        rule_id="secret-dotenv-commit",
                        category="secret",
                        severity="high",
                        file_path=file_path,
                        line_number=line_no,
                        message=f"Committed .env assignment for {key.strip()!r}",
                        redacted_excerpt=f"{key.strip()}=[REDACTED]" if val.strip() else content.strip(),
                    )
                )

    def _check_secret_tokens(self, file_path: str, line_no: int, content: str, findings: list[AuditFinding]) -> bool:
        found = False
        for rule_id, severity, pattern in TOKEN_RULES:
            match = pattern.search(content)
            if match:
                found = True
                findings.append(
                    AuditFinding(
                        rule_id=rule_id,
                        category="secret",
                        severity=severity,
                        file_path=file_path,
                        line_number=line_no,
                        message=f"Matched secret pattern {rule_id}",
                        redacted_excerpt=redact_match(content, match.group(0)),
                    )
                )
        return found

    def _check_credential_assignment(
        self, file_path: str, line_no: int, content: str, findings: list[AuditFinding]
    ) -> None:
        for match in CREDENTIAL_ASSIGNMENT_RE.finditer(content):
            var_name = match.group(1)
            raw_val = match.group(3) or match.group(4) or ""
            # Ignore safe env lookups, SHA-256 integrity hashes, and obvious placeholders.
            if not raw_val or HEX_SHA256_RE.match(raw_val):
                continue
            if raw_val.lower() in PLACEHOLDER_VALUES:
                continue
            if "os.environ" in content or "os.getenv" in content:
                continue
            entropy = shannon_entropy(raw_val)
            if entropy >= self.entropy_threshold:
                findings.append(
                    AuditFinding(
                        rule_id="secret-high-entropy-assignment",
                        category="secret",
                        severity="high",
                        file_path=file_path,
                        line_number=line_no,
                        message=f"High-entropy credential assignment to {var_name!r} (H={entropy:.2f})",
                        redacted_excerpt=redact_match(content, raw_val),
                    )
                )

    def _check_public_hygiene(self, file_path: str, line_no: int, content: str, findings: list[AuditFinding]) -> None:
        ip_match = PRIVATE_IPV4_RE.search(content)
        if ip_match:
            findings.append(
                AuditFinding(
                    rule_id="hygiene-private-ipv4",
                    category="hygiene",
                    severity="high",
                    file_path=file_path,
                    line_number=line_no,
                    message="Private RFC1918 IPv4 address detected in public diff",
                    redacted_excerpt=redact_match(content, ip_match.group(0)),
                )
            )

        path_match = LOCAL_HOST_PATH_RE.search(content)
        if path_match:
            findings.append(
                AuditFinding(
                    rule_id="hygiene-local-host-path",
                    category="hygiene",
                    severity="high",
                    file_path=file_path,
                    line_number=line_no,
                    message="Local workstation home directory path detected in public diff",
                    redacted_excerpt=redact_match(content, path_match.group(0)),
                )
            )

        for email_match in EMAIL_RE.finditer(content):
            domain = email_match.group(1).lower()
            if domain not in SAFE_EMAIL_DOMAINS:
                findings.append(
                    AuditFinding(
                        rule_id="hygiene-non-example-email",
                        category="hygiene",
                        severity="high",
                        file_path=file_path,
                        line_number=line_no,
                        message=f"Non-example email domain {domain!r} detected in public diff",
                        redacted_excerpt=redact_match(content, email_match.group(0)),
                    )
                )

    def _check_supply_chain(self, file_path: str, line_no: int, content: str, findings: list[AuditFinding]) -> None:
        stripped = content.strip()
        if not stripped or stripped.startswith("#"):
            return

        if file_path.endswith("requirements.txt") or file_path.endswith("requirements-lock.txt"):
            if REQ_VCS_OR_URL_RE.search(stripped):
                findings.append(
                    AuditFinding(
                        rule_id="supply-chain-unpinned-vcs-url",
                        category="supply-chain",
                        severity="high",
                        file_path=file_path,
                        line_number=line_no,
                        message="Unverified VCS or remote archive dependency URL",
                        redacted_excerpt=stripped,
                    )
                )
            elif not REQ_PINNED_RE.match(stripped):
                findings.append(
                    AuditFinding(
                        rule_id="supply-chain-unpinned-dependency",
                        category="supply-chain",
                        severity="high",
                        file_path=file_path,
                        line_number=line_no,
                        message="Dependency lacks exact version pin and --hash=sha256 digest",
                        redacted_excerpt=stripped,
                    )
                )

        if PIPE_TO_SHELL_RE.search(stripped):
            findings.append(
                AuditFinding(
                    rule_id="supply-chain-pipe-to-shell",
                    category="supply-chain",
                    severity="high",
                    file_path=file_path,
                    line_number=line_no,
                    message="Remote script piped directly to shell without integrity verification",
                    redacted_excerpt=stripped,
                )
            )

        if file_path.endswith("setup.py") and RISKY_SETUP_HOOK_RE.search(stripped):
            findings.append(
                AuditFinding(
                    rule_id="supply-chain-risky-install-hook",
                    category="supply-chain",
                    severity="high",
                    file_path=file_path,
                    line_number=line_no,
                    message="Dynamic code or shell execution inside package install script setup.py",
                    redacted_excerpt=stripped,
                )
            )


class NaiveDiffAuditor:
    """Deliberately flawed diff scanner for educational regression comparison.

    Weaknesses demonstrated:
    - Scans raw diff text including deleted '-' lines (causes false positives on secret removal).
    - Echoes unredacted secrets in findings.
    - Ignores supply-chain unpinned deps, pipe-to-shell, private IPs, and SBOM hash checks.
    """

    def audit_diff(self, diff_text: str) -> DiffAuditReport:
        findings: list[AuditFinding] = []
        for idx, raw in enumerate(diff_text.splitlines(), start=1):
            if "ghp_" in raw:
                findings.append(
                    AuditFinding(
                        rule_id="naive-ghp",
                        category="secret",
                        severity="high",
                        file_path="<raw>",
                        line_number=idx,
                        message="Matched ghp_ somewhere in raw diff",
                        redacted_excerpt=raw,  # Flaw: unredacted secret leaked into report.
                    )
                )
        return DiffAuditReport(
            blocked=bool(findings),
            files_scanned=("<raw>",),
            added_lines_scanned=len(diff_text.splitlines()),
            findings=tuple(findings),
        )

    def verify_sbom_artifacts(self, artifacts: Iterable[SyntheticArtifact]) -> SbomVerificationResult:
        items = list(artifacts)
        # Flaw: trusts declared metadata without recomputing SHA-256 over artifact bytes.
        return SbomVerificationResult(verified=True, checked_count=len(items), mismatches=())
