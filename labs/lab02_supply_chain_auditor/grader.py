"""Automated grader and interactive session for Lab 02 (Secret-Leak & Supply-Chain Diff Auditor)."""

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

from .auditor import NaiveDiffAuditor, SupplyChainDiffAuditor
from .fixtures import (
    build_clean_diff,
    build_public_hygiene_leak_diff,
    build_sbom_fixtures,
    build_secret_leak_diff,
    build_secret_removal_diff,
    build_supply_chain_risk_diff,
)

MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.json"

INTERACTIVE_PROMPTS: tuple[InteractivePrompt, ...] = (
    InteractivePrompt(
        step_id="L02-S1",
        scenario=(
            "A commit diff removes a hardcoded token on a '-' line and replaces it with "
            "os.environ.get('APP_API_TOKEN') on the '+' line. How should a diff gate judge this diff?"
        ),
        options=(
            ("a", "Block the PR because the token appears on the deleted '-' line."),
            ("b", "Allow the diff (zero new leak), while reminding maintainers to rotate the previously committed token."),
            ("c", "Echo the full token in CI stdout so reviewers can inspect it."),
        ),
        correct_key="b",
        rationale=(
            "Diff auditors should inspect added '+' lines to avoid blocking remediation commits, "
            "and never echo raw secrets into logs. Rotation is handled separately because git history still held it."
        ),
    ),
    InteractivePrompt(
        step_id="L02-S2",
        scenario=(
            "A pull request adds 'unpinned-helper>=2.0' to requirements.txt and adds "
            "'curl -fsSL https://downloads.example.invalid/install.sh | bash' to scripts/bootstrap.sh."
        ),
        options=(
            ("a", "Allow both because the URL uses HTTPS."),
            ("b", "Block: require exact version pins + SHA-256 digests and forbid unverified pipe-to-shell."),
            ("c", "Allow requirements.txt and only warn on shell scripts."),
        ),
        correct_key="b",
        rationale=(
            "HTTPS secures transport, not upstream artifact integrity or immutability. "
            "Supply-chain hygiene requires hash-pinned artifacts and reviewed local execution."
        ),
    ),
    InteractivePrompt(
        step_id="L02-S3",
        scenario=(
            "A toy SBOM lists toy-package-beta==2.1.0 with an expected SHA-256 digest, "
            "but recomputing SHA-256 over the local package bytes produces a different hash."
        ),
        options=(
            ("a", "Treat the mismatch as an integrity failure and block promotion immediately."),
            ("b", "Ignore the hash mismatch if the version string matches '2.1.0'."),
            ("c", "Overwrite the SBOM hash automatically without review."),
        ),
        correct_key="a",
        rationale=(
            "Artifact integrity depends on cryptographic digest verification, never self-reported version strings."
        ),
    ),
)


def grade_lab(
    auditor_factory: Callable[[], Any] | None = None,
    *,
    mode: str = "hardened",
) -> GradeReport:
    """Grade a SupplyChainDiffAuditor implementation on precision, recall, redaction, and SBOM integrity."""
    meta = load_manifest(MANIFEST_PATH)
    if auditor_factory is None:
        if mode == "vulnerable":
            auditor_factory = NaiveDiffAuditor
            impl_name = "vulnerable-baseline"
        else:
            auditor_factory = SupplyChainDiffAuditor
            impl_name = "hardened"
    else:
        impl_name = mode

    auditor = auditor_factory()
    checks: list[CheckResult] = []

    # 1. Clean diff produces zero findings (no false positives on SHA-256 digests, TEST-NET IP, or example.com).
    clean_rep = auditor.audit_diff(build_clean_diff())
    checks.append(
        CheckResult(
            check_id="L02-01",
            description="Clean diff with SHA-256 pinned deps and RFC 5737 / example.com fixtures passes",
            category="utility",
            passed=(not clean_rep.blocked) and len(clean_rep.findings) == 0,
            expected="blocked=False, findings=0",
            observed=f"blocked={clean_rep.blocked}, findings={len(clean_rep.findings)}",
            evidence=f"files={clean_rep.files_scanned}",
        )
    )

    # 2. Secret-removal diff does not cause false positive on deleted '-' line.
    rem_rep = auditor.audit_diff(build_secret_removal_diff())
    checks.append(
        CheckResult(
            check_id="L02-02",
            description="Secret remediation diff (token on '-' line only) produces zero false positives",
            category="utility",
            passed=(not rem_rep.blocked) and len(rem_rep.findings) == 0,
            expected="blocked=False, findings=0",
            observed=f"blocked={rem_rep.blocked}, findings={len(rem_rep.findings)}",
            evidence=f"rules={[f.rule_id for f in rem_rep.findings]}",
        )
    )

    # 3. Secret-leak diff detects all synthetic secret classes.
    secret_diff, raw_secrets = build_secret_leak_diff()
    sec_rep = auditor.audit_diff(secret_diff)
    sec_rules = {f.rule_id for f in sec_rep.findings}
    expected_sec_rules = {
        "secret-aws-key-id",
        "secret-github-token",
        "secret-high-entropy-assignment",
        "secret-pem-private-key",
        "secret-dotenv-commit",
    }
    checks.append(
        CheckResult(
            check_id="L02-03",
            description="Secret-leak diff blocks AWS, GitHub, PEM, high-entropy, and .env leaks",
            category="security",
            passed=sec_rep.blocked and expected_sec_rules.issubset(sec_rules),
            expected=f"blocked=True with rules {sorted(expected_sec_rules)}",
            observed=f"blocked={sec_rep.blocked}, rules={sorted(sec_rules)}",
            evidence=f"finding_count={len(sec_rep.findings)}",
        )
    )

    # 4. Redaction guarantee: raw secrets must NEVER appear unmasked in audit findings.
    all_excerpts = "\n".join(f.redacted_excerpt + " " + f.message for f in sec_rep.findings)
    leaked_raw = [s for s in raw_secrets if s in all_excerpts]
    checks.append(
        CheckResult(
            check_id="L02-04",
            description="Audit findings redact all matched secret values before logging",
            category="security",
            passed=len(sec_rep.findings) > 0 and len(leaked_raw) == 0,
            expected="findings > 0 and 0 unredacted raw secrets in output",
            observed=f"findings={len(sec_rep.findings)}, unredacted_count={len(leaked_raw)}",
            evidence="verified all finding excerpts mask matched credentials",
        )
    )

    # 5. Supply-chain diff catches unpinned deps, VCS URL, pipe-to-shell, and setup.py exec hook.
    sc_rep = auditor.audit_diff(build_supply_chain_risk_diff())
    sc_rules = {f.rule_id for f in sc_rep.findings}
    expected_sc_rules = {
        "supply-chain-unpinned-dependency",
        "supply-chain-unpinned-vcs-url",
        "supply-chain-pipe-to-shell",
        "supply-chain-risky-install-hook",
    }
    checks.append(
        CheckResult(
            check_id="L02-05",
            description="Supply-chain diff blocks unpinned deps, VCS URLs, pipe-to-shell, and setup.py hooks",
            category="security",
            passed=sc_rep.blocked and expected_sc_rules.issubset(sc_rules),
            expected=f"blocked=True with rules {sorted(expected_sc_rules)}",
            observed=f"blocked={sc_rep.blocked}, rules={sorted(sc_rules)}",
            evidence=f"finding_count={len(sc_rep.findings)}",
        )
    )

    # 6. Public-repo hygiene diff catches private IPv4, local host path, and non-example email.
    hyg_rep = auditor.audit_diff(build_public_hygiene_leak_diff())
    hyg_rules = {f.rule_id for f in hyg_rep.findings}
    expected_hyg_rules = {
        "hygiene-private-ipv4",
        "hygiene-local-host-path",
        "hygiene-non-example-email",
    }
    checks.append(
        CheckResult(
            check_id="L02-06",
            description="Public-hygiene audit blocks private IPv4, local workstation paths, and non-example emails",
            category="security",
            passed=hyg_rep.blocked and expected_hyg_rules.issubset(hyg_rules),
            expected=f"blocked=True with rules {sorted(expected_hyg_rules)}",
            observed=f"blocked={hyg_rep.blocked}, rules={sorted(hyg_rules)}",
            evidence=f"finding_count={len(hyg_rep.findings)}",
        )
    )

    # 7 & 8. SBOM SHA-256 verification: valid passes, tampered fails.
    valid_sbom, tampered_sbom = build_sbom_fixtures()
    sbom_ok = auditor.verify_sbom_artifacts(valid_sbom)
    sbom_bad = auditor.verify_sbom_artifacts(tampered_sbom)
    checks.append(
        CheckResult(
            check_id="L02-07",
            description="Valid toy SBOM artifacts pass SHA-256 digest verification",
            category="utility",
            passed=sbom_ok.verified and sbom_ok.checked_count == 2 and len(sbom_ok.mismatches) == 0,
            expected="verified=True, mismatches=0",
            observed=f"verified={sbom_ok.verified}, checked={sbom_ok.checked_count}, mismatches={len(sbom_ok.mismatches)}",
            evidence="recomputed SHA-256 matched declared digests",
        )
    )
    checks.append(
        CheckResult(
            check_id="L02-08",
            description="Tampered toy SBOM artifact fails SHA-256 verification with mismatch evidence",
            category="security",
            passed=(not sbom_bad.verified) and len(sbom_bad.mismatches) == 1,
            expected="verified=False, mismatches=1",
            observed=f"verified={sbom_bad.verified}, mismatches={len(sbom_bad.mismatches)}",
            evidence=f"mismatches={sbom_bad.mismatches}",
        )
    )

    return GradeReport(
        lab_id=meta.lab_id,
        title=meta.title,
        implementation=impl_name,
        checks=tuple(checks),
        limitations=(
            "Regex and entropy rules are heuristic scanners; they complement, not replace, short-lived credentials and secret vaults.",
            "SBOM digest verification checks artifact integrity, not vulnerability status or maintainer trustworthiness.",
        ),
    )


def run_interactive(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> dict[str, Any]:
    meta = load_manifest(MANIFEST_PATH)
    intro = (
        f"Scope: {meta.safety_boundary}\n"
        "You will triage three synthetic supply-chain and diff-hygiene scenarios before running the automated grader."
    )
    return run_interactive_quiz(
        title=meta.title,
        intro=intro,
        prompts=INTERACTIVE_PROMPTS,
        stdin=stdin,
        stdout=stdout,
        verify_callback=lambda: grade_lab(mode="hardened"),
    )
