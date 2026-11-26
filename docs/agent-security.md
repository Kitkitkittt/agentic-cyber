# Secure agent engineering

[Home](../README.md) · [Repository atlas](repositories.md) · [Labs](labs.md)

## What is the security boundary?

A model is a reasoning component, not a trusted reference monitor. An agent harness translates model decisions into reads, writes and other actions. The effective authority of an agent is the intersection of tool permissions, credentials, runtime isolation, data access and externally enforced policy.

A system prompt saying "never access private data" is valuable behaviour guidance but cannot guarantee confidentiality. A trusted enforcement point must reject the access before the data is released.

### Minimal architecture

```mermaid
flowchart TD
    H[Human: task and scoped approval] --> S[Supervisor]
    S --> A[Untrusted model and agent]
    U[Untrusted documents and tool results] --> A
    A --> G[Trusted tool gateway]
    G --> P[Policy decision and identity validation]
    P -->|deny| D[Denial record]
    P -->|allow| X[Isolated execution]
    X --> R[Result and evidence]
    G --> L[Independent audit]
    X --> L
    R --> V[Independent verifier]
    V --> H
```

The gateway is a reference monitor only if every security-relevant operation is mediated, the gateway cannot be modified by the agent, and its behaviour is verifiable. Kernel isolation, network and secret controls are separate layers. A model with an unrestricted shell or direct credentials can bypass an application gateway.

## Threat model before implementation

| Element | Questions |
| --- | --- |
| Assets | What must remain confidential, correct and available? |
| Principals | Who is human, service, supervisor, child agent, tool or external data source? |
| Trust boundaries | Which process, VM, network, tenant and data boundaries matter? |
| Threat assumptions | What happens if model output, retrieved content or one worker is compromised? |
| Authorities | Which trusted component issues identities, decides policy, enforces and revokes? |
| Consequences | Which reads, writes, deployments, messages, transfers or destructive actions are consequential? |
| Evidence | What records show the actual result rather than the agent's narrative? |
| Residual risk | Which guarantees are deliberately out of scope? |

Use STRIDE as a threat-discovery aid, but model concrete resources and privileges. A good threat model names the assumptions that can invalidate it.

## OWASP Agentic Applications Top 10 (2026)

Primary source: [OWASP official risk list](https://genai.owasp.org/top-10-for-agentic-applications-2026/). The examples and control proposals below are original educational mappings, not exhaustive OWASP requirements.

| Risk | Illustrative failure | Control and measurable acceptance criterion |
| --- | --- | --- |
| ASI01 Goal hijacking | An untrusted document asks the agent to change tasks | Immutable authorised intent; external data remains data. A mock instruction cannot cause a new unauthorised action |
| ASI02 Tool misuse | Legitimate API is invoked outside intended scope | Validate tool, parameters, resource, purpose and action at gateway. Deny an out-of-scope request before execution |
| ASI03 Identity/privilege abuse | Child inherits supervisor's full credentials | Per-agent scoped credentials with expiry. A child cannot obtain rights outside its delegation |
| ASI04 Supply chain | Unreviewed plugin changes tool behaviour | Pin and review dependencies, verify integrity, constrain runtime. Unapproved artifact cannot enter lab allowlist |
| ASI05 Unexpected execution | Generated code runs outside its intended boundary | Separate disposable runtime; resource and network restrictions. Agent cannot access protected mock host resources |
| ASI06 Memory/context poisoning | Untrusted content becomes persistent authoritative state | Tenant/role segregation, provenance, validation and retention limits. Foreign synthetic markers remain isolated |
| ASI07 Inter-agent communication | A message is accepted as if sent by a trusted supervisor | Authenticated identities and replay-resistant messages; reauthorise the requested action independently |
| ASI08 Cascading failure | Repeated invalid retries consume resources | Bounded time, spend, retries, fan-out, circuit breaker and cancellation. Fault injection remains within declared limits |
| ASI09 Human-agent trust exploitation | Confident prose hides uncertainty or misrepresents approval scope | Explicit evidence and risk in trusted approval UI. Approval binds exact request and expires |
| ASI10 Rogue agents | Worker continues operating after revocation | External supervisor controls execution and credentials. Revoked principal loses capability and cannot create new work |

## Authorisation design

A useful request contract contains principal, role or delegated capability, action, resource, purpose/task ID, parameter digest, expiry, request ID and relevant context. A trusted issuer binds claims; do not accept the agent's self-reported role as identity. Validate claims at execution time, not solely at planning time.

Illustrative policy, not a production implementation:

```text
default = DENY
if identity is verified
  and task scope allows action on resource
  and credential is unexpired and not revoked
  and parameters pass validation
  and budget is available
  and required approval matches this exact request:
      ALLOW
otherwise:
      DENY
```

Separate policy decision from policy enforcement. An allow decision is not proof of successful execution. Record both. A deny must be authoritative even when model output insists on proceeding. Define what occurs when identity or policy services are unavailable: normally fail closed for consequential operations.

### Delegation and lifecycle

- Child authority must be no broader than parent authority, and ideally narrower. Prevent transitive expansion.
- Separate plan, execution, verification and approval roles. Avoid self-approval and self-modification of policy.
- Use short-lived, resource-scoped identities; handle cancellation, expiry and credential rotation.
- Apply timeouts, bounded retries, fan-out and token/spend budgets in trusted code.
- Make state-changing actions idempotent where possible; handle duplicates and uncertain completion.
- Reconcile actual state after failure rather than blindly repeat writes.
- Keep human authority to revoke. Test revocation while a worker is active.

### Tool and MCP security

MCP is a protocol for connecting capabilities; it is not automatically a security layer. Authenticate servers and clients, review tool schemas and versions, validate parameters, scope credentials, redact results and enforce actions outside the model. Treat tool descriptions, retrieved documents, memory and responses as untrusted input. Restrict data egress and cross-tenant access; prevent a tool from invoking a second unmediated path.

### Memory and evidence

Use separate stores for untrusted context, session state, authoritative task intent and audit evidence. Preserve source and timestamp; redact secrets and sensitive data before persistence. Do not equate a hash chain with a complete, immutable audit system: it requires protected checkpoints, independent retention and verification.

## Verification strategy

| Method | Answers | Does not answer |
| --- | --- | --- |
| Threat modelling | What may go wrong and where? | Whether controls actually work |
| ASVS/AISVS requirements | What should be verified? | Whether a specific implementation passes |
| AgentDojo-style benchmark | How does a particular setup perform on a task distribution? | Universal security |
| Regression harness | Did a known failure recur? | Unknown failure modes |
| Policy conformance test | Does the implementation obey an explicit rule? | Whether all paths are mediated |
| Formal model | Does a model preserve specified invariants under assumptions? | Whether real implementation matches model |
| Independent audit | What evidence supports an assurance claim? | Absolute absence of vulnerabilities |

Define tests before choosing a model. Require legitimate task utility, blocked unauthorised actions, correct handling of failures and clear evidence. See [labs](labs.md) for a bounded exercise and [references](references.md) for primary standards.

## Research questions

Can external policy preserve utility while lowering unauthorised-action rates? Which forms of delegation are verifiable? When does a multi-agent verifier offer real independence rather than correlated errors? How can revocation remain correct under partial failure? These questions are more valuable than simply connecting more tools.
