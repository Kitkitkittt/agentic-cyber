"""Shared dataclasses and formatting helpers for Agentic Cyber offline labs."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, TextIO


@dataclass(frozen=True)
class LabMetadata:
    lab_id: str
    title: str
    module: str
    roadmap_weeks: tuple[int, ...]
    mapped_docs: tuple[str, ...]
    owasp_asi_refs: tuple[str, ...]
    prerequisites: tuple[str, ...]
    learning_objectives: tuple[str, ...]
    acceptance_criteria: tuple[str, ...]
    defensive_only: bool
    offline_only: bool
    safety_boundary: str


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    description: str
    category: str  # "utility" (positive) or "security" (negative / invariant)
    passed: bool
    expected: str
    observed: str
    evidence: str


@dataclass(frozen=True)
class GradeReport:
    lab_id: str
    title: str
    implementation: str  # e.g. "hardened" or "vulnerable-baseline"
    checks: tuple[CheckResult, ...]
    limitations: tuple[str, ...]

    @property
    def passed_count(self) -> int:
        return sum(1 for c in self.checks if c.passed)

    @property
    def total_count(self) -> int:
        return len(self.checks)

    @property
    def passed(self) -> bool:
        return self.total_count > 0 and self.passed_count == self.total_count

    @property
    def score_pct(self) -> float:
        if self.total_count == 0:
            return 0.0
        return round((self.passed_count / self.total_count) * 100.0, 1)

    def to_dict(self) -> dict[str, Any]:
        return {
            "lab_id": self.lab_id,
            "title": self.title,
            "implementation": self.implementation,
            "passed": self.passed,
            "passed_count": self.passed_count,
            "total_count": self.total_count,
            "score_pct": self.score_pct,
            "checks": [asdict(c) for c in self.checks],
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class InteractivePrompt:
    step_id: str
    scenario: str
    options: tuple[tuple[str, str], ...]  # (key, label)
    correct_key: str
    rationale: str


def load_manifest(manifest_path: Path) -> LabMetadata:
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    return LabMetadata(
        lab_id=raw["lab_id"],
        title=raw["title"],
        module=raw["module"],
        roadmap_weeks=tuple(raw["roadmap_weeks"]),
        mapped_docs=tuple(raw["mapped_docs"]),
        owasp_asi_refs=tuple(raw["owasp_asi_refs"]),
        prerequisites=tuple(raw["prerequisites"]),
        learning_objectives=tuple(raw["learning_objectives"]),
        acceptance_criteria=tuple(raw["acceptance_criteria"]),
        defensive_only=bool(raw["defensive_only"]),
        offline_only=bool(raw["offline_only"]),
        safety_boundary=raw["safety_boundary"],
    )


def canonical_digest(payload: Any) -> str:
    """Deterministic SHA-256 hex digest of a JSON-serializable state snapshot."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def format_grade_report(report: GradeReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"=== {report.lab_id}: {report.title} [{report.implementation}] ===",
        f"Outcome: {status} ({report.passed_count}/{report.total_count}, {report.score_pct}%)",
    ]
    for check in report.checks:
        badge = "PASS" if check.passed else "FAIL"
        lines.append(f"  [{badge}] ({check.category}) {check.check_id}: {check.description}")
        if not check.passed:
            lines.append(f"         expected={check.expected} | observed={check.observed}")
        lines.append(f"         evidence: {check.evidence}")
    if report.limitations:
        lines.append("Boundary notes & limitations:")
        for note in report.limitations:
            lines.append(f"  - {note}")
    return "\n".join(lines)


def run_interactive_quiz(
    title: str,
    intro: str,
    prompts: tuple[InteractivePrompt, ...],
    stdin: TextIO,
    stdout: TextIO,
    verify_callback: Callable[[], GradeReport] | None = None,
) -> dict[str, Any]:
    """Run an offline, EOF-safe interactive walkthrough in the terminal."""
    stdout.write(f"\n=== Interactive Lab: {title} ===\n{intro}\n")
    correct = 0
    answered = 0
    results: list[dict[str, Any]] = []

    for idx, step in enumerate(prompts, start=1):
        stdout.write(f"\n[Step {idx}/{len(prompts)} - {step.step_id}]\n{step.scenario}\n")
        valid_keys = {k.lower() for k, _ in step.options}
        for key, label in step.options:
            stdout.write(f"  ({key}) {label}\n")
        stdout.write("Choose an option (or 'q' to quit): ")
        stdout.flush()

        choice_raw = stdin.readline()
        if not choice_raw:
            stdout.write("\nEOF received; exiting interactive session cleanly.\n")
            break
        choice = choice_raw.strip().lower()
        if choice in {"q", "quit", "exit"}:
            stdout.write("Exiting interactive session cleanly.\n")
            break

        answered += 1
        if choice not in valid_keys:
            is_correct = False
            stdout.write(f"Unrecognised option {choice!r}. Expected '{step.correct_key}'.\n")
        else:
            is_correct = choice == step.correct_key.lower()
            verdict = "CORRECT" if is_correct else f"INCORRECT (expected '{step.correct_key}')"
            stdout.write(f"-> {verdict}: {step.rationale}\n")

        if is_correct:
            correct += 1
        results.append(
            {
                "step_id": step.step_id,
                "choice": choice,
                "expected": step.correct_key,
                "correct": is_correct,
            }
        )

    stdout.write(f"\nInteractive score: {correct}/{len(prompts)} (answered {answered})\n")

    grade_summary: dict[str, Any] | None = None
    if verify_callback is not None:
        report = verify_callback()
        stdout.write("\n" + format_grade_report(report) + "\n")
        grade_summary = report.to_dict()

    return {
        "title": title,
        "answered": answered,
        "correct": correct,
        "total_steps": len(prompts),
        "steps": results,
        "grader": grade_summary,
    }
