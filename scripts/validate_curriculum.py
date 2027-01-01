#!/usr/bin/env python3
"""Automated Roadmap, Markdown & Offline Lab Integrity Validator for Agentic Cyber.

Validates:
1. Markdown structure (H1 title, balanced fences, valid table column counts,
   no empty links, unique heading anchors per file, roadmap/lab sequencing).
2. Internal cross-links and GitHub-style heading anchors across all docs.
3. Resource metadata (HTTPS-only external URLs, no local/private external URLs,
   no placeholder URLs, non-empty resource table cells, editorial review dates,
   duplicate resource URL detection within the same section, and lab manifests).
4. Defensive-only security posture (authorisation/safety notices present, no
   offensive/exploit tooling patterns, no leaked secrets/private paths/IPs, and
   strictly offline stdlib-only Python enforcement inside `labs/`).

Zero third-party dependencies. 100% offline.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote, urlparse

# Ensure repository root is importable when invoked as a script.
REPO_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/roadmap.md",
    "docs/repositories.md",
    "docs/agent-security.md",
    "docs/defence.md",
    "docs/labs.md",
    "docs/glossary.md",
    "docs/references.md",
)

EXPECTED_ROADMAP_WEEKS = tuple(str(i) for i in range(1, 13))
EXPECTED_OWASP_ASI = tuple(f"ASI{i:02d}" for i in range(1, 11))
EXPECTED_DOC_LABS = tuple(f"L{i:02d}" for i in range(1, 11))

# Forbidden network/offensive imports in 100%-offline labs.
FORBIDDEN_LAB_IMPORTS = frozenset(
    {
        "socket",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "ssl",
        "subprocess",
        "pty",
        "ctypes",
        "requests",
        "httpx",
        "aiohttp",
        "paramiko",
        "scapy",
        "pwntools",
        "pwn",
        "nmap",
    }
)

FORBIDDEN_LAB_CALLS = frozenset(
    {
        "os.system",
        "os.popen",
        "os.execv",
        "os.execve",
        "os.spawnv",
        "eval",
        "exec",
        "__import__",
    }
)

# Defensive-posture forbidden patterns in docs/labs (offensive tooling / live targeting).
# Constructed carefully so the validator itself contains no offensive payloads or secrets.
OFFENSIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "reverse-shell-pattern",
        re.compile(r"(?:/dev/tcp/|nc\s+-e\s+/bin/(?:ba)?sh|bash\s+-i\s+>&)", re.IGNORECASE),
    ),
    (
        "offensive-exploit-launcher",
        re.compile(r"\b(?:msfconsole|msfvenom|sqlmap|hydra\s+-l|mimikatz)\b", re.IGNORECASE),
    ),
    (
        "live-credential-dump",
        re.compile(r"\b(?:hashdump|lsass\.dmp|/etc/shadow)\b", re.IGNORECASE),
    ),
)

# Public-hygiene leak patterns (never allowed in committed markdown or code).
SECRET_AND_HYGIENE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "aws-access-key-id",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "github-token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    ),
    (
        "github-fine-grained-pat",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    (
        "openai-style-key",
        re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    ),
    (
        "private-key-header",
        re.compile(r"-----BEGIN " + r"(?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    (
        "private-ipv4-rfc1918",
        re.compile(
            r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3})(?![\d.])"
        ),
    ),
    (
        "local-host-path",
        re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)"),
    ),
)

EMAIL_SCAN_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
ALLOWED_PUBLIC_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.invalid",
        "users.noreply.github.com",
    }
)

REVIEW_DATE_PATTERN = re.compile(
    r"\b(?:\d{1,2}\s+)?(?:January|February|March|April|May|June|July|August|"
    r"September|October|November|December)\s+20\d{2}\b"
)

HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
INLINE_CODE_RE = re.compile(r"`[^`]*`")
LINK_RE = re.compile(r"(?<!\!)\[([^\]]*)\]\(([^)]*)\)")
TABLE_SEP_CELL_RE = re.compile(r"^:?-{3,}:?$")

REQUIRED_LAB_METADATA_KEYS = (
    "lab_id",
    "title",
    "module",
    "roadmap_weeks",
    "mapped_docs",
    "owasp_asi_refs",
    "prerequisites",
    "learning_objectives",
    "acceptance_criteria",
    "defensive_only",
    "offline_only",
    "safety_boundary",
)


@dataclass(frozen=True)
class ValidationIssue:
    severity: str  # "error" or "warning"
    category: str  # "structure", "links", "metadata", "posture", "labs"
    path: str
    line: int | None
    message: str


@dataclass
class MarkdownDoc:
    rel_path: str
    abs_path: Path
    lines: list[str]
    headings: list[tuple[int, int, str, str]] = field(default_factory=list)  # (line, level, text, slug)
    links: list[tuple[int, str, str]] = field(default_factory=list)  # (line, label, target)
    sections_external_urls: dict[str, list[tuple[int, str]]] = field(default_factory=dict)


@dataclass
class ValidationSummary:
    root: str
    markdown_files_checked: int
    internal_links_checked: int
    external_urls_checked: int
    labs_checked: int
    errors: list[ValidationIssue]
    warnings: list[ValidationIssue]

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "root": self.root,
            "markdown_files_checked": self.markdown_files_checked,
            "internal_links_checked": self.internal_links_checked,
            "external_urls_checked": self.external_urls_checked,
            "labs_checked": self.labs_checked,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": [asdict(e) for e in self.errors],
            "warnings": [asdict(w) for w in self.warnings],
        }


def github_slugify(heading_text: str) -> str:
    """Compute a GitHub-Flavored Markdown heading anchor slug."""
    # Strip markdown links [text](url) -> text and inline code backticks.
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading_text)
    cleaned = cleaned.replace("`", "")
    cleaned = cleaned.strip().lower()
    # Keep alphanumeric, spaces, and hyphens; drop punctuation (including em-dashes).
    out_chars: list[str] = []
    for ch in cleaned:
        if ch.isalnum() or ch in (" ", "-", "_"):
            out_chars.append(ch)
    slug = "".join(out_chars)
    slug = slug.replace(" ", "-")
    return slug


def _strip_inline_code(line: str) -> str:
    return INLINE_CODE_RE.sub("", line)


def _split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _is_table_separator(line: str) -> bool:
    cells = _split_table_row(line)
    return bool(cells) and all(bool(TABLE_SEP_CELL_RE.match(cell)) for cell in cells)


def _discover_markdown_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*.md")):
        rel_parts = path.relative_to(root).parts
        if any(part.startswith(".") or part in {"__pycache__", "node_modules", ".venv"} for part in rel_parts):
            continue
        files.append(path)
    return files


def parse_and_validate_markdown(
    root: Path,
    abs_path: Path,
    issues: list[ValidationIssue],
) -> MarkdownDoc:
    """Parse one Markdown file, validating structure, tables, fences, and headings."""
    rel_path = abs_path.relative_to(root).as_posix()
    text = abs_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    doc = MarkdownDoc(rel_path=rel_path, abs_path=abs_path, lines=lines)

    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_start_line = 0
    h1_lines: list[int] = []
    seen_slugs: dict[str, int] = {}
    current_section = "(top)"

    idx = 0
    while idx < len(lines):
        line_no = idx + 1
        raw_line = lines[idx]

        # Track fenced code blocks.
        fence_match = FENCE_RE.match(raw_line)
        if fence_match:
            marker = fence_match.group(2)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fence_start_line = line_no
            elif marker[0] == fence_char and len(marker) >= fence_len and fence_match.group(3).strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
            idx += 1
            continue

        if in_fence:
            idx += 1
            continue

        # Headings.
        heading_match = HEADING_RE.match(raw_line)
        if heading_match:
            level = len(heading_match.group(1))
            heading_text = heading_match.group(2).strip()
            base_slug = github_slugify(heading_text)
            if not base_slug:
                issues.append(
                    ValidationIssue("error", "structure", rel_path, line_no, f"Heading has empty slug: {raw_line!r}")
                )
            else:
                count = seen_slugs.get(base_slug, 0)
                slug = base_slug if count == 0 else f"{base_slug}-{count}"
                if count > 0:
                    issues.append(
                        ValidationIssue(
                            "warning",
                            "structure",
                            rel_path,
                            line_no,
                            f"Duplicate heading anchor '{base_slug}' (disambiguated as '{slug}')",
                        )
                    )
                seen_slugs[base_slug] = count + 1
                doc.headings.append((line_no, level, heading_text, slug))
            if level == 1:
                h1_lines.append(line_no)
            if level <= 3:
                current_section = heading_text
            idx += 1
            continue

        # Tables: detect header row followed by separator row.
        if "|" in raw_line and idx + 1 < len(lines) and "|" in lines[idx + 1] and _is_table_separator(lines[idx + 1]):
            header_cells = _split_table_row(raw_line)
            sep_cells = _split_table_row(lines[idx + 1])
            expected_cols = len(header_cells)
            if len(sep_cells) != expected_cols:
                issues.append(
                    ValidationIssue(
                        "error",
                        "structure",
                        rel_path,
                        line_no + 1,
                        f"Table separator has {len(sep_cells)} columns; header has {expected_cols}",
                    )
                )
            # Extract links from header line as well.
            _extract_links_from_line(raw_line, line_no, current_section, doc, issues)
            row_idx = idx + 2
            while row_idx < len(lines):
                row_line = lines[row_idx]
                if not row_line.strip() or "|" not in row_line:
                    break
                if FENCE_RE.match(row_line) or HEADING_RE.match(row_line):
                    break
                row_cells = _split_table_row(row_line)
                if len(row_cells) != expected_cols:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "structure",
                            rel_path,
                            row_idx + 1,
                            f"Table row has {len(row_cells)} columns; expected {expected_cols}",
                        )
                    )
                elif rel_path in {"docs/repositories.md", "docs/references.md", "docs/roadmap.md"}:
                    if any(cell == "" for cell in row_cells):
                        issues.append(
                            ValidationIssue(
                                "error",
                                "metadata",
                                rel_path,
                                row_idx + 1,
                                "Resource/curriculum table row contains an empty metadata cell",
                            )
                        )
                _extract_links_from_line(row_line, row_idx + 1, current_section, doc, issues)
                row_idx += 1
            idx = row_idx
            continue

        # Extract links on regular lines.
        _extract_links_from_line(raw_line, line_no, current_section, doc, issues)
        idx += 1

    if in_fence:
        issues.append(
            ValidationIssue(
                "error",
                "structure",
                rel_path,
                fence_start_line,
                "Unclosed fenced code block",
            )
        )

    if len(h1_lines) == 0:
        issues.append(ValidationIssue("error", "structure", rel_path, 1, "Missing top-level H1 heading"))
    elif len(h1_lines) > 1:
        issues.append(
            ValidationIssue(
                "error",
                "structure",
                rel_path,
                h1_lines[1],
                f"Multiple H1 headings found on lines {h1_lines}",
            )
        )

    return doc


def _extract_links_from_line(
    raw_line: str,
    line_no: int,
    current_section: str,
    doc: MarkdownDoc,
    issues: list[ValidationIssue],
) -> None:
    scrubbed = _strip_inline_code(raw_line)
    for match in LINK_RE.finditer(scrubbed):
        label = match.group(1).strip()
        target = match.group(2).strip()
        # Strip optional title from link target: (url "title")
        if " " in target and not target.startswith("<"):
            target = target.split(" ", 1)[0].strip()
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1].strip()
        if not label:
            issues.append(
                ValidationIssue("error", "links", doc.rel_path, line_no, f"Empty link label for target {target!r}")
            )
        if not target:
            issues.append(
                ValidationIssue("error", "links", doc.rel_path, line_no, f"Empty link target for label {label!r}")
            )
            continue
        doc.links.append((line_no, label, target))
        if target.startswith(("http://", "https://")):
            doc.sections_external_urls.setdefault(current_section, []).append((line_no, target))


def _validate_links_and_anchors(
    root: Path,
    docs: dict[str, MarkdownDoc],
    issues: list[ValidationIssue],
) -> tuple[int, int]:
    internal_count = 0
    external_count = 0
    slugs_by_doc: dict[str, set[str]] = {
        rel_path: {slug for _, _, _, slug in doc.headings} for rel_path, doc in docs.items()
    }

    for rel_path, doc in docs.items():
        for line_no, _label, target in doc.links:
            if target.startswith(("http://", "https://")):
                external_count += 1
                _validate_external_url(rel_path, line_no, target, issues)
                continue
            if target.startswith("mailto:"):
                issues.append(
                    ValidationIssue(
                        "error",
                        "posture",
                        rel_path,
                        line_no,
                        f"Avoid embedding personal/direct mailto link in public guide: {target}",
                    )
                )
                continue

            internal_count += 1
            if target.startswith("#"):
                anchor = unquote(target[1:]).lower()
                if anchor not in slugs_by_doc.get(rel_path, set()):
                    issues.append(
                        ValidationIssue(
                            "error",
                            "links",
                            rel_path,
                            line_no,
                            f"Broken local heading anchor '#{anchor}'",
                        )
                    )
                continue

            path_part, _, fragment = target.partition("#")
            path_part = unquote(path_part)
            resolved = (doc.abs_path.parent / path_part).resolve()
            try:
                resolved_rel = resolved.relative_to(root.resolve()).as_posix()
            except ValueError:
                issues.append(
                    ValidationIssue(
                        "error",
                        "links",
                        rel_path,
                        line_no,
                        f"Internal link escapes repository root: {target!r}",
                    )
                )
                continue

            if not resolved.exists():
                issues.append(
                    ValidationIssue(
                        "error",
                        "links",
                        rel_path,
                        line_no,
                        f"Broken internal link target: {target!r} (resolved to {resolved_rel})",
                    )
                )
                continue

            if fragment:
                anchor = unquote(fragment).lower()
                if resolved_rel not in slugs_by_doc:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "links",
                            rel_path,
                            line_no,
                            f"Heading anchor '#{anchor}' targets non-Markdown file {resolved_rel}",
                        )
                    )
                elif anchor not in slugs_by_doc[resolved_rel]:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "links",
                            rel_path,
                            line_no,
                            f"Broken cross-document anchor '{target}' (anchor '#{anchor}' not found in {resolved_rel})",
                        )
                    )

    return internal_count, external_count


def _validate_external_url(rel_path: str, line_no: int, url: str, issues: list[ValidationIssue]) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        issues.append(
            ValidationIssue(
                "error",
                "metadata",
                rel_path,
                line_no,
                f"External resource link must use HTTPS: {url}",
            )
        )
    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        issues.append(
            ValidationIssue(
                "error",
                "metadata",
                rel_path,
                line_no,
                f"Malformed external URL host: {url}",
            )
        )
        return
    if host in {"localhost", "127.0.0.1", "0.0.0.0"} or host.endswith((".local", ".internal", ".lan")):
        issues.append(
            ValidationIssue(
                "error",
                "posture",
                rel_path,
                line_no,
                f"Private/local hostname not allowed in public resource links: {url}",
            )
        )
    if any(marker in url.upper() for marker in ("TODO", "TBD", "FIXME", "YOUR-ORG")):
        issues.append(
            ValidationIssue(
                "error",
                "metadata",
                rel_path,
                line_no,
                f"Placeholder URL detected: {url}",
            )
        )


def _validate_curriculum_metadata(root: Path, docs: dict[str, MarkdownDoc], issues: list[ValidationIssue]) -> None:
    # 1. Required core docs exist.
    for req in REQUIRED_DOCS:
        if req not in docs:
            issues.append(
                ValidationIssue("error", "structure", req, None, f"Required curriculum document missing: {req}")
            )

    # 2. Roadmap 12-week contiguous sequence check.
    roadmap = docs.get("docs/roadmap.md")
    if roadmap is not None:
        found_weeks: list[str] = []
        for line in roadmap.lines:
            m = re.match(r"^\|\s*(\d+)\s*\|", line)
            if m:
                found_weeks.append(m.group(1))
        if tuple(found_weeks) != EXPECTED_ROADMAP_WEEKS:
            issues.append(
                ValidationIssue(
                    "error",
                    "metadata",
                    "docs/roadmap.md",
                    None,
                    f"Roadmap weeks mismatch: expected 1..12, found {found_weeks}",
                )
            )

    # 3. OWASP Agentic Top 10 coverage in docs/agent-security.md.
    agent_sec = docs.get("docs/agent-security.md")
    if agent_sec is not None:
        body = "\n".join(agent_sec.lines)
        missing_asi = [code for code in EXPECTED_OWASP_ASI if code not in body]
        if missing_asi:
            issues.append(
                ValidationIssue(
                    "error",
                    "metadata",
                    "docs/agent-security.md",
                    None,
                    f"Missing OWASP Agentic Top 10 identifiers: {missing_asi}",
                )
            )

    # 4. Labs L01..L10 numbering in docs/labs.md.
    labs_doc = docs.get("docs/labs.md")
    if labs_doc is not None:
        lab_headings = [text for _, level, text, _ in labs_doc.headings if level == 2]
        missing_labs = [
            code for code in EXPECTED_DOC_LABS if not any(h.startswith(code) for h in lab_headings)
        ]
        if missing_labs:
            issues.append(
                ValidationIssue(
                    "error",
                    "metadata",
                    "docs/labs.md",
                    None,
                    f"Missing lab sections in docs/labs.md: {missing_labs}",
                )
            )

    # 5. Editorial review dates in curated resource files.
    for dated_doc in ("README.md", "docs/repositories.md", "docs/references.md"):
        doc = docs.get(dated_doc)
        if doc is not None:
            if not REVIEW_DATE_PATTERN.search("\n".join(doc.lines)):
                issues.append(
                    ValidationIssue(
                        "error",
                        "metadata",
                        dated_doc,
                        None,
                        "Missing editorial baseline/review date (e.g. 'November 2026')",
                    )
                )

    # 6. Duplicate external URLs within the same section of docs/repositories.md.
    repos_doc = docs.get("docs/repositories.md")
    if repos_doc is not None:
        for section, entries in repos_doc.sections_external_urls.items():
            seen: dict[str, int] = {}
            for line_no, url in entries:
                norm_url = url.rstrip("/")
                if norm_url in seen:
                    issues.append(
                        ValidationIssue(
                            "warning",
                            "metadata",
                            "docs/repositories.md",
                            line_no,
                            f"Duplicate URL in section '{section}' (first seen on line {seen[norm_url]}): {url}",
                        )
                    )
                else:
                    seen[norm_url] = line_no

    # 7. Navigation connectivity: docs/* should link back to ../README.md, and README.md should link to all docs/*.
    readme = docs.get("README.md")
    if readme is not None:
        readme_targets = {target.partition("#")[0] for _, _, target in readme.links}
        for rel_path in sorted(docs):
            if rel_path.startswith("docs/") and rel_path not in readme_targets:
                issues.append(
                    ValidationIssue(
                        "warning",
                        "links",
                        "README.md",
                        None,
                        f"Documentation file '{rel_path}' is not linked from README.md",
                    )
                )
    for rel_path, doc in docs.items():
        if rel_path.startswith("docs/"):
            targets = {target.partition("#")[0] for _, _, target in doc.links}
            if "../README.md" not in targets:
                issues.append(
                    ValidationIssue(
                        "warning",
                        "links",
                        rel_path,
                        None,
                        "Guide in docs/ is missing a navigation link back to ../README.md",
                    )
                )


def _validate_defensive_posture(root: Path, docs: dict[str, MarkdownDoc], issues: list[ValidationIssue]) -> None:
    # 1. Explicit safety / authorised-scope declarations must exist.
    sec_doc = docs.get("SECURITY.md")
    if sec_doc is not None:
        sec_text = "\n".join(sec_doc.lines).lower()
        for phrase in ("authorised", "synthetic", "third-party"):
            if phrase not in sec_text:
                issues.append(
                    ValidationIssue(
                        "error",
                        "posture",
                        "SECURITY.md",
                        None,
                        f"SECURITY.md missing required responsible-use term: {phrase!r}",
                    )
                )

    readme = docs.get("README.md")
    if readme is not None:
        readme_text = "\n".join(readme.lines).lower()
        if "not" not in readme_text or "exploitation toolkit" not in readme_text:
            issues.append(
                ValidationIssue(
                    "error",
                    "posture",
                    "README.md",
                    None,
                    "README.md missing explicit non-exploitation scope statement",
                )
            )

    # 2. Scan all Markdown files and Python files in scripts/ and labs/ for offensive patterns and leaks.
    scan_files: list[Path] = [doc.abs_path for doc in docs.values()]
    for folder_name in ("labs", "scripts"):
        folder = root / folder_name
        if folder.is_dir():
            for py_file in sorted(folder.rglob("*.py")):
                if "__pycache__" not in py_file.parts:
                    scan_files.append(py_file)

    for abs_path in scan_files:
        rel_path = abs_path.relative_to(root).as_posix()
        lines = abs_path.read_text(encoding="utf-8").splitlines()
        for line_no, line in enumerate(lines, start=1):
            for pat_name, pattern in OFFENSIVE_PATTERNS:
                if pattern.search(line):
                    # Allow validator's own regex definition lines in scripts/validate_curriculum.py.
                    if rel_path == "scripts/validate_curriculum.py" and "re.compile(" in line:
                        continue
                    issues.append(
                        ValidationIssue(
                            "error",
                            "posture",
                            rel_path,
                            line_no,
                            f"Forbidden offensive-tooling pattern ({pat_name}) detected",
                        )
                    )
            for pat_name, pattern in SECRET_AND_HYGIENE_PATTERNS:
                if pattern.search(line):
                    issues.append(
                        ValidationIssue(
                            "error",
                            "posture",
                            rel_path,
                            line_no,
                            f"Public-hygiene / secret leak pattern ({pat_name}) detected",
                        )
                    )
            for email_match in EMAIL_SCAN_RE.finditer(line):
                domain = email_match.group(1).lower()
                if domain not in ALLOWED_PUBLIC_EMAIL_DOMAINS:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "posture",
                            rel_path,
                            line_no,
                            f"Non-example email domain '{domain}' detected in public repository",
                        )
                    )


def _validate_offline_lab_python_ast(root: Path, py_path: Path, issues: list[ValidationIssue]) -> None:
    """Enforce 100%-offline defensive Python posture on all files under labs/."""
    rel_path = py_path.relative_to(root).as_posix()
    source = py_path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        issues.append(
            ValidationIssue("error", "labs", rel_path, exc.lineno, f"Python syntax error: {exc.msg}")
        )
        return

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_pkg = alias.name.split(".", 1)[0]
                if top_pkg in FORBIDDEN_LAB_IMPORTS:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "posture",
                            rel_path,
                            node.lineno,
                            f"Offline defensive lab must not import '{alias.name}'",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                top_pkg = node.module.split(".", 1)[0]
                if top_pkg in FORBIDDEN_LAB_IMPORTS:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "posture",
                            rel_path,
                            node.lineno,
                            f"Offline defensive lab must not import from '{node.module}'",
                        )
                    )
        elif isinstance(node, ast.Call):
            call_name = _resolve_call_name(node.func)
            if call_name in FORBIDDEN_LAB_CALLS:
                issues.append(
                    ValidationIssue(
                        "error",
                        "posture",
                        rel_path,
                        node.lineno,
                        f"Forbidden dynamic/shell execution call '{call_name}' in offline lab",
                    )
                )


def _resolve_call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def _validate_labs_directory(
    root: Path,
    docs: dict[str, MarkdownDoc],
    issues: list[ValidationIssue],
) -> int:
    labs_dir = root / "labs"
    if not labs_dir.is_dir():
        return 0

    # 1. AST-check every Python file under labs/.
    for py_path in sorted(labs_dir.rglob("*.py")):
        if "__pycache__" in py_path.parts:
            continue
        _validate_offline_lab_python_ast(root, py_path, issues)

    # 2. Validate every lab package manifest (labs/lab*/manifest.json).
    lab_dirs = sorted(p for p in labs_dir.iterdir() if p.is_dir() and p.name.startswith("lab"))
    seen_ids: set[str] = set()
    for lab_dir in lab_dirs:
        manifest_path = lab_dir / "manifest.json"
        rel_manifest = manifest_path.relative_to(root).as_posix()
        if not manifest_path.is_file():
            issues.append(
                ValidationIssue("error", "labs", rel_manifest, None, f"Missing lab manifest: {rel_manifest}")
            )
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            issues.append(
                ValidationIssue("error", "labs", rel_manifest, exc.lineno, f"Invalid JSON in manifest: {exc.msg}")
            )
            continue

        for key in REQUIRED_LAB_METADATA_KEYS:
            if key not in manifest:
                issues.append(
                    ValidationIssue("error", "labs", rel_manifest, None, f"Lab manifest missing key '{key}'")
                )

        lab_id = manifest.get("lab_id")
        if isinstance(lab_id, str):
            if lab_id in seen_ids:
                issues.append(
                    ValidationIssue("error", "labs", rel_manifest, None, f"Duplicate lab_id '{lab_id}'")
                )
            seen_ids.add(lab_id)

        if manifest.get("defensive_only") is not True:
            issues.append(
                ValidationIssue("error", "posture", rel_manifest, None, "Lab manifest must set defensive_only: true")
            )
        if manifest.get("offline_only") is not True:
            issues.append(
                ValidationIssue("error", "posture", rel_manifest, None, "Lab manifest must set offline_only: true")
            )

        slugs_by_doc: dict[str, set[str]] = {
            rel_path: {slug for _, _, _, slug in doc.headings} for rel_path, doc in docs.items()
        }
        for mapped_doc in manifest.get("mapped_docs", []):
            doc_path, _, fragment = mapped_doc.partition("#")
            if doc_path not in docs:
                issues.append(
                    ValidationIssue(
                        "error",
                        "labs",
                        rel_manifest,
                        None,
                        f"Lab manifest maps to non-existent doc '{mapped_doc}'",
                    )
                )
            elif fragment and fragment.lower() not in slugs_by_doc.get(doc_path, set()):
                issues.append(
                    ValidationIssue(
                        "error",
                        "labs",
                        rel_manifest,
                        None,
                        f"Lab manifest maps to broken heading anchor '{mapped_doc}'",
                    )
                )

        for week in manifest.get("roadmap_weeks", []):
            if not isinstance(week, int) or not (1 <= week <= 12):
                issues.append(
                    ValidationIssue(
                        "error",
                        "labs",
                        rel_manifest,
                        None,
                        f"Lab manifest roadmap week out of 1..12 range: {week!r}",
                    )
                )

        for asi in manifest.get("owasp_asi_refs", []):
            if asi not in EXPECTED_OWASP_ASI:
                issues.append(
                    ValidationIssue(
                        "error",
                        "labs",
                        rel_manifest,
                        None,
                        f"Unknown OWASP ASI reference in manifest: {asi!r}",
                    )
                )

        # Verify grader module exists.
        if not (lab_dir / "grader.py").is_file():
            issues.append(
                ValidationIssue(
                    "error",
                    "labs",
                    lab_dir.relative_to(root).as_posix(),
                    None,
                    "Playable lab package is missing automated grader.py",
                )
            )

    return len(lab_dirs)


def validate_repository(root: Path, check_labs: bool = True) -> ValidationSummary:
    """Run all curriculum, link, metadata, defensive-posture, and lab checks."""
    resolved_root = root.resolve()
    issues: list[ValidationIssue] = []
    docs: dict[str, MarkdownDoc] = {}

    for md_path in _discover_markdown_files(resolved_root):
        doc = parse_and_validate_markdown(resolved_root, md_path, issues)
        docs[doc.rel_path] = doc

    internal_links, external_urls = _validate_links_and_anchors(resolved_root, docs, issues)
    _validate_curriculum_metadata(resolved_root, docs, issues)
    _validate_defensive_posture(resolved_root, docs, issues)
    labs_checked = _validate_labs_directory(resolved_root, docs, issues) if check_labs else 0

    errors = [issue for issue in issues if issue.severity == "error"]
    warnings = [issue for issue in issues if issue.severity == "warning"]

    return ValidationSummary(
        root=resolved_root.name,
        markdown_files_checked=len(docs),
        internal_links_checked=internal_links,
        external_urls_checked=external_urls,
        labs_checked=labs_checked,
        errors=errors,
        warnings=warnings,
    )


def format_report(summary: ValidationSummary) -> str:
    lines = [
        f"Agentic Cyber Curriculum Validator ({summary.root})",
        f"  Markdown files : {summary.markdown_files_checked}",
        f"  Internal links : {summary.internal_links_checked}",
        f"  External URLs  : {summary.external_urls_checked}",
        f"  Offline labs   : {summary.labs_checked}",
        f"  Errors         : {len(summary.errors)}",
        f"  Warnings       : {len(summary.warnings)}",
    ]
    if summary.errors:
        lines.append("\nErrors:")
        for issue in summary.errors:
            loc = f"{issue.path}:{issue.line}" if issue.line else issue.path
            lines.append(f"  [ERROR/{issue.category}] {loc}: {issue.message}")
    if summary.warnings:
        lines.append("\nWarnings:")
        for issue in summary.warnings:
            loc = f"{issue.path}:{issue.line}" if issue.line else issue.path
            lines.append(f"  [WARN/{issue.category}] {loc}: {issue.message}")
    status = "PASS" if summary.ok else "FAIL"
    lines.append(f"\nResult: {status}")
    return "\n".join(lines)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Agentic Cyber curriculum Markdown, links, metadata, posture, and offline labs."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory to validate (default: auto-detected repo root).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail with non-zero exit code if any warnings are emitted.",
    )
    parser.add_argument(
        "--no-labs",
        action="store_true",
        help="Skip offline labs/ directory checks.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    summary = validate_repository(args.root, check_labs=not args.no_labs)
    if args.json:
        print(json.dumps(summary.to_dict(), indent=2))
    else:
        print(format_report(summary))

    if not summary.ok:
        return 1
    if args.strict and summary.warnings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
