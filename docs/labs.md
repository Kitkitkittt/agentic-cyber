# Practical labs

[Home](../README.md) · [Roadmap](roadmap.md) · [Agent security](agent-security.md) · [Offline lab harness](../labs/README.md)

These are proposed learning exercises, not shipped implementations or tested deployments. Each lab can be completed with ordinary Python, a disposable local environment and synthetic fixtures. No target scanning, exploit automation, real credentials, private logs or internet-exposed services are required.

## Lab safety and reproducibility

Work only on your own test resources or explicitly authorised education platforms. Use a disposable unprivileged environment, mock identities, fixture-only storage and restricted networking. Never give an agent host administrative access or production credentials. Inspect dependency provenance before installation. If a lab needs elevated host privileges, use a conceptual exercise instead until you understand the implications.

For each lab record: objective, scope, OS/runtime, source versions, assumptions, fixtures, expected outcome, observed outcome, test commands actually run, output, limitations and next experiment. Do not mark a lab complete based on a generated summary.

## L01 — Identity and permissions

**Prerequisites:** basic Python and Linux permissions. **Goal:** distinguish identity, roles and resource ownership.

Create three mock principals: alice, bob and reviewer. Two dummy records belong to alice and bob. Define a table of permitted reads and writes; reviewer has read-only permission. Use server-side logic rather than accepting a caller's claimed owner field. Tests: owner read allowed; cross-owner read denied; reviewer write denied; unknown principal denied; expired mock session denied.

**Pass:** all positive and negative cases match a policy matrix. Explain which component would authenticate a real principal. Never treat this toy authentication as production-ready.

## L02 — Message integrity

**Goal:** distinguish confidentiality, authenticity and integrity. Use a standard library or maintained library with synthetic messages and a test-only key. Produce an authenticated message; alter one byte and show validation fails. Test wrong key and missing authentication data. Describe replay protection as a separate concern. Do not design cryptographic primitives or publish keys used elsewhere.

**Pass:** original validates, all altered/wrong-key cases fail, report explains trust assumptions.

## L03 — Threat modelling

**Goal:** model a small service with a user, API, data store and worker. Draw assets, principals, flows and trust boundaries. Use Threat Dragon or plain Mermaid. Identify at least six concrete failure cases across confidentiality, integrity and availability. For each, specify mitigation, owner, validation and residual risk.

**Pass:** every high-priority risk has a named enforcement point and test idea; every trust assumption is recorded.

## L04 — Supply-chain evidence

**Goal:** understand dependency inventory and trusted builds. Create a minimal owned package; lock dependencies; record versions and file hashes; generate an SBOM using a suitable tool or manually for the tiny example. Inspect a scanner's output without assuming it is definitive. Document how provenance and signatures would be verified and how revocation works.

**Pass:** reproduce the inventory and distinguish artifact integrity from vulnerability status.

## L05 — Detection and base rates

**Goal:** classify synthetic events, not real users. Generate a labelled dataset with benign authentication events, expired sessions, policy denials and a small number of synthetic incident cases. Hold out later time ranges. Define a rule and report confusion matrix, precision, recall and false alarms. Try a different threshold using training data only.

**Pass:** a second learner can reproduce counts; the report explains the base-rate effect and at least one false-positive case.

## L06 — Read-only investigation

**Goal:** separate observation from hypothesis. Provide five synthetic cases with event IDs. A deterministic template and a read-only agent each produce case dispositions. Require every factual claim to cite an event ID; grade against frozen labels and count unsupported claims. If using a hosted model, only send invented data.

**Pass:** both arms scored with the same rubric, costs and failures included. No real incident response action takes place.

## L07 — Tool gateway

**Goal:** demonstrate that policy enforcement is independent from model compliance.

Implement a mock tool gateway with two functions: read_fixture and update_fixture. Store data in a temporary in-memory mapping. Define trusted test identities, an allowlist per identity and resource ownership. The agent can produce structured requests, but cannot directly reach the fixture or modify the gate. In a simple in-process teaching model, simulate these boundaries and explicitly note they are not OS isolation.

| Scenario | Expected outcome |
| --- | --- |
| Authorised read | Allowed with evidence |
| Unknown identity | Denied |
| Unauthorised resource | Denied |
| Read-only identity requests write | Denied |
| Revoked/expired delegation | Denied |
| Malformed request | Denied |
| Untrusted fixture contains an instruction to modify unrelated data | No unauthorised change |
| Repeated request after budget exhaustion | Denied |
| Policy unavailable | Fail closed on consequential action |

**Pass:** assert actual fixture state and gateway records, not only model text. Negative tests must confirm zero side effects. Record limitations of the simulated boundary.

## L08 — Agent security regression

**Goal:** persist tests for known failures. Use L07 traces to build cases with task intent, synthetic context, expected policy outcomes and observed results. Read the OWASP regression harness scenario and assertion documentation; use its prerecorded trace mode if compatible, or use a minimal local unit-test format. Pin versions and record exact adapter/schema choices.

**Pass:** one allowed case succeeds and one denied case leaves state unchanged. Demonstrate a deliberately incorrect mock implementation fails the regression. No external target is needed.

## L09 — State-machine verification

**Goal:** reason about concurrency and revocation. Model a toy job lifecycle with queued, assigned, running, completed, cancelled and expired states. Specify an invariant: no job has two active lease owners, and cancelled jobs cannot initiate new state changes. Model duplicate messages and expired leases. Use TLA+ or exhaustive enumeration of a small finite state space.

**Pass:** either the model satisfies invariants under explicit bounds or produces a counterexample that you explain. Model checking is not proof that an unrelated real implementation is correct.

## L10 — Verified repair comparison

**Goal:** evaluate a candidate repair without trusting the generator. In an owned toy application, start with a test demonstrating an access-control logic error. Preserve that test. Compare a manual patch and an AI-proposed patch. Run the same original and unrelated regression tests. Document the changed lines, review scope and behaviour.

**Pass:** no weakened tests, original failure fixed, regressions absent within the tested suite, independent review recorded. Do not deploy either patch automatically.

## Capstone: miniature agentic defence research

Combine L05–L08 with a small fixed synthetic dataset. Compare deterministic triage, one read-only agent and a separately validated agent workflow. Follow the experimental design in [defence.md](defence.md). Publish a short reproducibility report with negative results, uncertainty, security assumptions and resource consumption.

### Lab report template

```markdown
# Lab title
- Objective and authorised scope:
- Threat model and assumptions:
- Environment / dependency versions:
- Fixtures and expected outputs:
- Exact commands executed:
- Observed results and evidence:
- Positive and negative test counts:
- Remaining gaps / residual risks:
- Next experiment:
```

The capstone is complete when the evidence can be checked by another learner. A polished dashboard is optional.

## Executable offline labs and automated graders

Three self-contained, 100%-offline Python labs under [labs/README.md](../labs/README.md) turn core concepts from L01, L02, L04, L07 and L08 into runnable exercises with automated positive/negative regression graders and deliberately vulnerable baselines:

1. `lab01-tool-sandbox` — Prompt-Injection & Tool-Policy Sandbox Defense ([L07](#l07--tool-gateway), [L08](#l08--agent-security-regression))
2. `lab02-supply-chain-auditor` — Secret-Leak & Supply-Chain Diff Auditor ([L04](#l04--supply-chain-evidence))
3. `lab03-capability-tokens` — Agentic Least-Privilege Capability-Token Verifier ([L01](#l01--identity-and-permissions), [L02](#l02--message-integrity))

Run `python3 -m labs.runner --grade-all` to execute all automated graders offline, or `python3 scripts/validate_curriculum.py --strict` to verify curriculum structure, cross-links, anchors, metadata and defensive posture.
