# Glossary: speak the language of agentic cybersecurity

[Home](../README.md) · [Roadmap](roadmap.md)

Use these terms precisely. Definitions are explanatory, not normative standards.

## Security foundations

| Term | Meaning in practice |
| --- | --- |
| Asset | Something whose loss, alteration or unavailability matters |
| Threat | A potential cause of harm under an assumed adversary or failure |
| Vulnerability | A weakness that can violate a security property |
| Risk | Potential harm considering likelihood, impact and uncertainty |
| CIA triad | Confidentiality, integrity, availability |
| Trust boundary | A point where security assumptions or authority change |
| Attack surface | Exposed interfaces and paths through which a system can be affected |
| Threat model | Structured account of assets, adversaries, flows, assumptions and mitigations |
| STRIDE | Threat categories: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege |
| Defence in depth | Independent complementary controls; one failure does not automatically defeat all others |
| Least privilege | Grant only authority necessary for the task |
| Zero trust | Avoid implicit trust based merely on network location; verify subject, resource and context |
| Residual risk | Risk remaining after applying controls |

## Systems and identity

| Term | Meaning in practice |
| --- | --- |
| Principal | An identity to which permissions can be assigned |
| Authentication (AuthN) | Establish who or what is requesting access |
| Authorisation (AuthZ) | Decide whether that request is permitted |
| IAM | Identity and access management |
| RBAC / ABAC | Role-based / attribute-based access control |
| Capability | Scoped authority to perform an operation on a resource |
| Workload identity | Identity assigned to a service or process rather than a human |
| SPIFFE / SPIRE | Identity specifications / implementation for workload identity |
| SVID | SPIFFE verifiable identity document |
| PKI | Infrastructure for managing public-key identities and certificates |
| TLS / mTLS | Transport security / transport security with mutual peer authentication |
| OAuth 2.0 / OIDC | Delegated authorisation framework / identity layer built on OAuth |
| Credential rotation | Replace credentials periodically and on suspected compromise |
| Revocation | Withdraw previously granted authority |
| Sandbox | Constrained execution environment; specify the actual isolation layer |
| Reference monitor | Trusted mechanism that completely mediates relevant access |
| PDP / PEP | Policy decision point / policy enforcement point |
| Fail closed | Deny or halt a consequential operation when a required safety check cannot be performed |

## Software and operations

| Term | Meaning in practice |
| --- | --- |
| AppSec | Application security |
| SAST / DAST / SCA | Static analysis / dynamic testing / software component analysis |
| SBOM | Software bill of materials: component inventory |
| Provenance | Evidence of an artifact's origin and build process |
| Attestation | Signed statement about identity, environment or artifact properties |
| CI/CD | Continuous integration / delivery or deployment |
| DevSecOps | Integrate security controls into engineering and operations |
| SOC | Security operations centre |
| SIEM | Security information and event management |
| SOAR | Security orchestration, automation and response |
| EDR / XDR | Endpoint detection and response / extended detection and response |
| IOC | Indicator of compromise; evidence still requires context |
| TTP | Tactics, techniques and procedures |
| Detection-as-code | Versioned, tested and reviewed detection rules |
| Incident response | Investigate, contain, recover and learn from security incidents |
| MTTD / MTTR | Mean time to detect / respond or recover; define the latter for each report |
| SLO / error budget | Target reliability level / allowed shortfall relative to that target |
| Idempotency | Repeated execution has the same intended effect as one execution |
| Circuit breaker | Prevent repeated calls into a failing dependency |

## AI and agentic security

| Term | Meaning in practice |
| --- | --- |
| LLM | Large language model |
| Agent | Software using a model-driven decision loop with possible tools/state |
| Harness | Surrounding runtime connecting models, tools, context and systems |
| Tool call | Structured request to invoke a capability; not proof that it executed |
| MCP | Model Context Protocol, a standard for exposing capabilities/context |
| RAG | Retrieval-augmented generation |
| Prompt injection | Untrusted input attempts to redirect model behaviour |
| Goal integrity | The authorised task remains unchanged by untrusted instructions |
| Context poisoning | Untrusted or incorrect context influences subsequent reasoning |
| Memory isolation | Restrict state access and influence across principals or sessions |
| Tool poisoning | Misleading or compromised tool definitions/results affect behaviour |
| Confused deputy | Trusted component misuses its authority on behalf of an untrusted caller |
| Agent identity | Verifiable principal for an agent or its execution workload |
| Delegation | Transfer of a bounded subset of authority to another principal |
| Bounded autonomy | Execution constrained by policy, scope, budgets and supervision |
| Human-in-the-loop | Human must intervene for a defined decision |
| Human-on-the-loop | Human supervises and can intervene; not equivalent to pre-approval |
| Guardrail | Control or guidance to reduce risk; specify whether it is enforced |
| Kill switch | Trusted external mechanism to halt activity; must be tested |
| Agentic cyber defence | Use of tool-using agents for defensive analysis and bounded workflows |
| Agent security | Protecting the agent and its surrounding systems from compromise/misuse |
| Cyber reasoning system | System combining reasoning and security analysis/verification stages |
| Verifier | Component that evaluates evidence or checks explicit requirements |
| Regression harness | Repeatable executable tests for known failure classes |

## Measurement and research

| Term | Meaning in practice |
| --- | --- |
| Ground truth | Reference labels or outcomes used for evaluation; may contain uncertainty |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| Specificity | TN / (TN + FP) |
| Base rate | Prevalence of the positive class before detector evidence |
| Calibration | Agreement between predicted probabilities and observed frequencies |
| Task utility | Legitimate tasks completed correctly under evaluated controls |
| Invariant | Property that must hold throughout allowed system states |
| Safety / liveness | Something bad never happens / something good eventually happens under stated assumptions |
| Model checking | Exhaustive verification of a formal model within specified semantics/bounds |
| Ablation | Remove or vary a component to isolate its effect |
| Reproducibility | Another learner can repeat the experiment with recorded inputs and methods |

## Editorial language

Prefer "denied at the gateway", "observed in trace", "verified on these fixtures" and "residual risk remains". Avoid "unhackable", "fully autonomous", "zero risk" and "compliant" without scoped evidence. Say whether an action is proposed, attempted, allowed, executed or independently verified; these are different states.
