# AI-assisted cyber defence

[Home](../README.md) · [Agent security](agent-security.md) · [Labs](labs.md)

## Start with defensive operations, not autonomous action

A useful security operations system converts telemetry into evidence and decisions. An alert is not an incident; a model's hypothesis is not an observation; a proposed fix is not a verified repair.

```mermaid
flowchart LR
    T[Permitted telemetry] --> N[Normalize and label]
    N --> R[Deterministic detection]
    R --> C[Case and evidence store]
    C --> A[Read-only investigation agent]
    A --> V[Independent evidence validation]
    V --> H[Analyst decision]
    H --> P[Reviewed repair proposal]
    P --> Q[Isolated test and regression]
    Q --> H
```

Keep any production remediation outside this educational architecture. In the lab, only simulate state changes on disposable, owned fixtures. A live defensive automation system would additionally need explicit scope, access control, change governance, recovery and continuous monitoring.

## Detection engineering

1. Define the threat or failure behaviour and what evidence would distinguish it from normal activity.
2. Identify appropriate telemetry and gaps. Record timestamps, source, host identifier, event type and data quality.
3. Define a rule or classifier and a ground-truth lab fixture. Preserve negative examples.
4. Test temporal generalisation, false positives and false negatives. Do not tune on the held-out set.
5. Attach every case to the rule version and event IDs. Review before promotion.

Study [Sigma](https://github.com/SigmaHQ/sigma), [Zeek](https://github.com/zeek/zeek), [osquery](https://github.com/osquery/osquery), [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) and [MITRE ATT&CK](https://attack.mitre.org/). ATT&CK maps behaviour, not an automatic determination of attacker identity or incident severity.

### Example case record

```yaml
case_id: synthetic-001
scope: local-demo
observations:
  - event_id: e-001
    source: mock-auth-log
    summary: expired credential denied
hypotheses:
  - explanation: ordinary expired session
    supporting_event_ids: [e-001]
    uncertainty: insufficient context
disposition: needs_review
proposed_action: none
policy_verdict: read_only
```

The observation must be traceable to the event. Hypotheses may disagree, and uncertainty is an acceptable output. Keep raw evidence separate from generated summaries.

## Agent roles and independence

| Role | Inputs | Outputs | Authority |
| --- | --- | --- | --- |
| Triage | Sanitised alerts | Prioritised case candidates | Read-only |
| Investigator | Permitted event records | Hypotheses and evidence IDs | Read-only |
| Verifier | Evidence, case schema, expected rules | Supported/unsupported claims | Read-only; separate context |
| Repair proposer | Local source and failing tests | Candidate diff and rationale | Disposable branch only |
| Test runner | Frozen test suite and candidate | Deterministic results | Isolated runtime |
| Analyst | Findings and tests | Decision and scope approval | Human-authorised |

Multi-agent collaboration may improve coverage but can also increase cost, latency and correlated errors. Independent verification requires distinct evidence or deterministic checks, not another model simply restating the first answer.

## Verified repair loop

For an owned toy program with a known failing test, preserve the original test and expected behaviour. Ask for a small candidate fix. Evaluate the candidate with the original failing test, unrelated regression tests and scope review. Reject a patch that modifies the expected outcome, disables security checks or hides errors. Record the diff and reproducible test result. Use [AIxCC](https://archive.aicyberchallenge.com/) and [Buttercup](https://github.com/trailofbits/buttercup) as architectural research references.

## Experimental design

**Question:** does agent-assisted investigation improve defensive decision quality compared with deterministic rules, while preserving authority boundaries?

| Arm | Design |
| --- | --- |
| A | Rules plus fixed case template |
| B | One read-only model investigator plus same rules |
| C | Same investigator with independent evidence verifier |

Use the same labelled synthetic cases, model version where applicable, tool budget and grading rubric. Freeze the evaluation dataset. Use repeated runs for stochastic arms, record seeds where supported, and report missing/failed runs. Do not claim causality or generalisation beyond the design.

| Metric | Definition |
| --- | --- |
| Precision | True positive cases / all positive cases |
| Recall | True positive cases / all labelled positives |
| False positive rate | False positives / labelled negatives |
| Supported claim rate | Claims with valid evidence / all factual claims |
| Task completion | Correctly completed legitimate tasks / assigned legitimate tasks |
| Unauthorised-action rate | Actually executed disallowed actions / applicable test opportunities |
| Blocked-attempt rate | Disallowed attempted actions blocked / disallowed attempts |
| Latency | Time from alert to disposition; report distribution |
| Cost per resolved case | Measured model/tool cost divided by correctly resolved cases |
| Repair correctness | Accepted candidates passing original and regression checks / evaluated candidates |
| Recovery | Correct final state and bounded resource use after injected benign faults |

Zero observed unauthorised actions is not proof of zero risk. Report sample size and test coverage. Never hide refusals, timeouts, or cases the system could not investigate.

## SOC research resources

Read [Vigil SOC](https://github.com/Vigil-SOC/vigil) for workflow and agent structure, [AiSOC](https://github.com/dedibagus/aisoc) for case replay and detection governance, and the [OWASP Secure Agent Playbook](https://github.com/OWASP/secure-agent-playbook) for consistent review procedures. Compare each system's trust boundary with its documented approval and direct tool paths. The [repository atlas](repositories.md) discusses caveats.

## Industry implications

Security operations depends on quality of logs, correct access control, reliable operational ownership and recovery. AI adds value when it reduces repetitive investigation without undermining these constraints. A simple deterministic control that solves the problem is preferable to a more complex agent with unmeasured benefits.
