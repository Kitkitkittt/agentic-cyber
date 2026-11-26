# Learning roadmap: zero to agentic cybersecurity

[Home](../README.md) · [Repository atlas](repositories.md) · [Labs](labs.md)

This is a first-principles roadmap for an aspiring security engineer. The 12-week sprint is a starting point, not a claim of professional competence. At 8–10 hours per week, budget approximately 96–120 hours. Extend each phase until you can explain and demonstrate its mastery gate.

## Learning loop

For every topic: **read → explain → implement a small model → measure → review**. A finished chapter means an observable learning artifact, not merely a watched lecture. Keep a notebook with the mechanism, threat, boundary, assumption, evidence and remaining uncertainty.

## Curriculum

| Week | Theory and concrete learning goals | Primary reading | Artifact / mastery gate |
| --- | --- | --- | --- |
| 1 | Linux: users/groups, process lifecycle, syscalls, virtual memory, files, namespaces and permissions | [OSTEP](https://pages.cs.wisc.edu/~remzi/OSTEP/), [pwn.college Linux](https://github.com/pwncollege/linux-luminarium) | Draw process, filesystem and privilege boundaries; explain why a process cannot necessarily access another process's resources |
| 2 | Networking: Ethernet/IP, TCP, UDP, DNS, routing, NAT, HTTP, TLS, certificate validation | [OSSU](https://github.com/ossu/computer-science), [Wireshark docs](https://www.wireshark.org/docs/) | Trace an authorised local request from client to server; distinguish IP, port, application identity and TLS identity |
| 3 | Identity: authentication vs authorisation, sessions, RBAC, ABAC, OAuth 2.0/OIDC, workload identity, short-lived credentials | [SPIFFE](https://spiffe.io/), [OPA](https://www.openpolicyagent.org/docs/) | Build a toy resource-access matrix; demonstrate cross-tenant denial and expired credential denial |
| 4 | Crypto: entropy, hash, MAC, encryption, signatures, key agreement, AEAD and PKI | [Cryptopals](https://cryptopals.com/), [Stanford CS255](https://crypto.stanford.edu/~dabo/courses/OnlineCrypto/) | Explain confidentiality vs authenticity; use a maintained library to verify signed dummy messages and reject tampering |
| 5 | AppSec: trust boundaries, input validation, server-side access control, session security and dependency risk | [Stanford CS155](https://cs155.stanford.edu/), [PortSwigger Academy](https://portswigger.net/web-security), [OWASP ASVS](https://github.com/OWASP/ASVS) | Model a toy API; demonstrate that two users cannot read each other's records and unauthorised writes fail |
| 6 | Security architecture: assets, attacker model, CIA, STRIDE, data flows, risk, least privilege, reference monitors | [Saltzer & Schroeder](https://www.mit.edu/~Saltzer/publications/protection/index.html), [Threat Dragon](https://github.com/OWASP/threat-dragon) | Threat model with assets, trust boundaries, controls, residual risks and assumptions |
| 7 | Supply chain: source integrity, lockfiles, SBOM, SAST/SCA, artifact signatures, provenance, CI permissions | [Trivy](https://github.com/aquasecurity/trivy), [Cosign](https://github.com/sigstore/cosign), [SLSA](https://slsa.dev/) | Record a toy build's artifact hash, component inventory, provenance and policy verdict |
| 8 | Blue team: logs, SIEM, endpoint/network telemetry, detection rules, event time, incident lifecycle | [Sigma](https://github.com/SigmaHQ/sigma), [Security-Datasets](https://github.com/OTRF/Security-Datasets), [MITRE ATT&CK](https://attack.mitre.org/) | Replay labelled benign and suspicious synthetic events; produce evidence-backed cases |
| 9 | Security data science: base rates, precision/recall, calibration, temporal split, anomaly detection, graph relations | [scikit-learn model evaluation](https://scikit-learn.org/stable/modules/model_evaluation.html) | Notebook with confusion matrix, PR curve, false alarms and time-based holdout |
| 10 | AI security: prompt injection, retrieval trust, model/data integrity, agent memory, output validation | [OWASP GenAI](https://genai.owasp.org/), [AgentDojo](https://github.com/ethz-spylab/agentdojo) | Evaluate benign task completion and refusal of unauthorised mock requests separately |
| 11 | Agent runtime: capabilities, deterministic authorisation, delegation, sandboxing, audit, revocation, MCP trust | [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit), [OWASP AISVS](https://github.com/OWASP/AISVS) | Toy tool gateway; prove every state-changing path is mediated by policy |
| 12 | Verified defence: regression scenarios, independent review, bounded action, failure recovery and reproducibility | [OWASP regression harness](https://github.com/OWASP/Agent-Security-Regression-Harness), [AIxCC archive](https://archive.aicyberchallenge.com/) | Compare deterministic vs agent-assisted triage on fixed synthetic cases; publish a reproducible report |

If the fundamentals are unfamiliar, treat weeks 1–5 as a longer semester. For programming basics, start with OSSU and pwn.college computing modules before tackling specialist security courses.

## Core mental models

- A **process** runs with an identity and access to resources. Isolation is enforced below the application, not by a polite instruction.
- A **network** provides connectivity, not trust. An authenticated connection may still carry malicious or unauthorised requests.
- **Authentication** establishes who or what is making a request. **Authorisation** decides what that principal may do to which resource.
- **Cryptography** provides specific guarantees under assumptions. It does not fix stolen credentials, insecure endpoints or bad key management.
- **Telemetry** is partial evidence. Missing events, timestamp skew and sampling can change a conclusion.
- An **agent** is software with a model-driven decision loop. Its tools and credentials determine actual consequences.

## Mathematics for security

| Topic | Application | Practice |
| --- | --- | --- |
| Logic and set theory | Access rules, safety invariants | Translate allow/deny conditions into truth tables |
| Discrete mathematics and graphs | Identity relationships, reachable privileges, data flow | Draw resource/principal graph and check reachability |
| Number theory and algebra | Public-key cryptography | Explain modular arithmetic and why real crypto needs reviewed implementations |
| Probability and Bayes | Alert reliability | Calculate posterior probability given a detector alert |
| Statistics and ML | Detection and calibration | Compare PR curves and operating thresholds on time-separated samples |
| Information theory | Entropy and leakage | Compare uniform and nonuniform toy distributions |
| Optimisation and decision theory | Security cost and triage | Choose controls under a constrained budget and expected-loss assumptions |
| Automata and temporal logic | Protocol state and distributed leases | Model a small job lifecycle and invariant using [TLA+ examples](https://github.com/tlaplus/Examples) |

### Worked example: why 99% accuracy is not enough

In a hypothetical 10,000 events, 100 are genuine incidents. A detector has 90% sensitivity and 99% specificity. It flags 90 true incidents and 99 false alarms. Precision = 90 / (90 + 99) = 47.6%. Thus fewer than half the alerts are true incidents, despite high overall accuracy. Report the base rate, confusion matrix and operating threshold, not accuracy alone.

## Specialisation paths

| Track | Emphasis | Portfolio |
| --- | --- | --- |
| AppSec / product security | Web APIs, IAM, secure SDLC | Threat model + negative authorisation tests + verified fix |
| Cloud / DevSecOps | Workload identity, policy, supply chain, runtime | Signed build and policy-gated deployment in a disposable lab |
| Detection / SOC | Telemetry, Sigma, case management, incident response | Labelled replay and measured alert quality |
| AI security | Model trust, RAG, tool permissions, AI-specific verification | Agent security regression suite with task-utility baseline |
| Agentic cyber defence | Investigation, evidence, reproducibility, constrained remediation | Three-way baseline comparison and reviewed repair proposals |
| Research / advanced systems | Formal methods, security economics, privacy, confidential computing, post-quantum agility | Scoped research question and falsifiable experiment |

For students targeting industry, develop a common software engineering foundation first. Security engineering roles often require operational experience. Agentic security is a specialisation, not a substitute for networking, systems or software fundamentals.

## Further study

Read [references](references.md) for standards and local industry context. Progress to advanced systems security, reverse engineering, hardware trust, formal verification and post-quantum migration only after the core prerequisites. Always practise in explicitly authorised environments.
