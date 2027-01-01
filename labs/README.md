# Offline Defensive Security Labs

[Home](../README.md) · [Roadmap](../docs/roadmap.md) · [Lab exercises guide](../docs/labs.md) · [Secure agent engineering](../docs/agent-security.md)

This directory contains self-contained, 100%-offline defensive Python labs and automated graders. Every lab uses only the Python standard library and synthetic in-memory fixtures. No external targets, network calls, exploit payloads, or real credentials are used.

## Available playable labs

| Lab ID | Focus | Mapped roadmap & OWASP ASI | Teaching boundary |
| --- | --- | --- | --- |
| `lab01-tool-sandbox` | Prompt-Injection & Tool-Policy Sandbox Defense | Weeks 3, 5, 10, 11 · ASI01, ASI02, ASI06, ASI08, ASI10 | In-process Python reference monitor over synthetic fixtures (not OS/kernel isolation) |
| `lab02-supply-chain-auditor` | Secret-Leak & Supply-Chain Diff Auditor | Weeks 5, 7, 11 · ASI04, ASI05, ASI06 | Static diff & toy SBOM integrity verification over generated synthetic diffs |
| `lab03-capability-tokens` | Agentic Least-Privilege Capability-Token Verifier | Weeks 3, 4, 11 · ASI03, ASI07, ASI10 | Offline HMAC-SHA256 teaching model using disposable in-memory keys |

See each lab's `manifest.json` for prerequisites, mapped curriculum anchors, learning objectives, and acceptance criteria.

## Quick start

```bash
# List all playable offline labs
python3 -m labs.runner --list

# Run all automated graders against the hardened reference implementations
python3 -m labs.runner --grade-all

# Verify that deliberately vulnerable baselines fail the same security regressions
python3 -m labs.runner --lab lab01-tool-sandbox --grade --mode vulnerable
python3 -m labs.runner --lab lab02-supply-chain-auditor --grade --mode vulnerable
python3 -m labs.runner --lab lab03-capability-tokens --grade --mode vulnerable

# Run an interactive walkthrough in your terminal
python3 -m labs.runner --lab lab01-tool-sandbox --interactive
python3 -m labs.runner --lab lab02-supply-chain-auditor --interactive
python3 -m labs.runner --lab lab03-capability-tokens --interactive

# Validate curriculum Markdown, internal cross-links, heading anchors, metadata, and defensive posture
python3 scripts/validate_curriculum.py --strict
```

## Safety and limitations

- All labs are strictly defensive educational models operating on synthetic data.
- Passing an automated regression suite proves behaviour on the recorded fixture set; it does not prove universal security or production readiness.
- Treat in-process policy mediation and symmetric test keys as conceptual models. Production systems require independent OS/container isolation, asymmetric workload identities, and reviewed cryptographic libraries.
