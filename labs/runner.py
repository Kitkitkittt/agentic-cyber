#!/usr/bin/env python3
"""Unified offline CLI runner and grader for Agentic Cyber playable labs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, TextIO

from labs.common import GradeReport, LabMetadata, format_grade_report, load_manifest
from labs.lab01_tool_sandbox import grader as lab01_grader
from labs.lab02_supply_chain_auditor import grader as lab02_grader
from labs.lab03_capability_tokens import grader as lab03_grader

LABS_DIR = Path(__file__).resolve().parent

LAB_REGISTRY: dict[str, tuple[Path, Callable[..., GradeReport], Callable[..., dict[str, Any]]]] = {
    "lab01-tool-sandbox": (
        LABS_DIR / "lab01_tool_sandbox" / "manifest.json",
        lab01_grader.grade_lab,
        lab01_grader.run_interactive,
    ),
    "lab02-supply-chain-auditor": (
        LABS_DIR / "lab02_supply_chain_auditor" / "manifest.json",
        lab02_grader.grade_lab,
        lab02_grader.run_interactive,
    ),
    "lab03-capability-tokens": (
        LABS_DIR / "lab03_capability_tokens" / "manifest.json",
        lab03_grader.grade_lab,
        lab03_grader.run_interactive,
    ),
}


def list_labs() -> list[LabMetadata]:
    return [load_manifest(manifest_path) for manifest_path, _, _ in LAB_REGISTRY.values()]


def grade_one(lab_id: str, *, mode: str = "hardened") -> GradeReport:
    if lab_id not in LAB_REGISTRY:
        raise KeyError(f"Unknown lab_id {lab_id!r}. Available: {sorted(LAB_REGISTRY)}")
    _, grade_fn, _ = LAB_REGISTRY[lab_id]
    return grade_fn(mode=mode)


def grade_all(*, mode: str = "hardened") -> list[GradeReport]:
    return [grade_one(lab_id, mode=mode) for lab_id in LAB_REGISTRY]


def run_interactive_lab(lab_id: str, *, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> dict[str, Any]:
    if lab_id not in LAB_REGISTRY:
        raise KeyError(f"Unknown lab_id {lab_id!r}. Available: {sorted(LAB_REGISTRY)}")
    _, _, interactive_fn = LAB_REGISTRY[lab_id]
    return interactive_fn(stdin=stdin, stdout=stdout)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or grade Agentic Cyber 100%-offline defensive labs."
    )
    parser.add_argument("--list", action="store_true", help="List available offline labs and metadata.")
    parser.add_argument("--lab", choices=sorted(LAB_REGISTRY), help="Target lab ID.")
    parser.add_argument("--grade", action="store_true", help="Run the automated grader for --lab.")
    parser.add_argument("--grade-all", action="store_true", help="Run automated graders for all labs.")
    parser.add_argument("--interactive", action="store_true", help="Start the interactive CLI walkthrough for --lab.")
    parser.add_argument(
        "--mode",
        choices=("hardened", "vulnerable"),
        default="hardened",
        help="Target implementation to grade ('hardened' passes; 'vulnerable' demonstrates regression failure).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output for list/grade commands.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.list:
        labs = list_labs()
        if args.json:
            print(
                json.dumps(
                    [
                        {
                            "lab_id": m.lab_id,
                            "title": m.title,
                            "roadmap_weeks": list(m.roadmap_weeks),
                            "owasp_asi_refs": list(m.owasp_asi_refs),
                            "defensive_only": m.defensive_only,
                            "offline_only": m.offline_only,
                        }
                        for m in labs
                    ],
                    indent=2,
                )
            )
        else:
            print("Agentic Cyber Offline Defensive Labs:")
            for m in labs:
                weeks = ", ".join(str(w) for w in m.roadmap_weeks)
                asi = ", ".join(m.owasp_asi_refs)
                print(f"  - {m.lab_id}: {m.title}")
                print(f"      Weeks: [{weeks}] | OWASP ASI: [{asi}] | Offline: {m.offline_only}")
        return 0

    if args.grade_all:
        reports = grade_all(mode=args.mode)
        if args.json:
            print(json.dumps([r.to_dict() for r in reports], indent=2))
        else:
            for rep in reports:
                print(format_grade_report(rep))
                print()
        return 0 if all(r.passed for r in reports) else 1

    if args.lab and args.interactive:
        run_interactive_lab(args.lab)
        return 0

    if args.lab and args.grade:
        report = grade_one(args.lab, mode=args.mode)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(format_grade_report(report))
        return 0 if report.passed else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
