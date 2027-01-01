# Agentic Cyber

**From computer science fundamentals to trustworthy autonomous cyber defence.**

[Start here](docs/roadmap.md) · [Repository atlas](docs/repositories.md) · [Agent security](docs/agent-security.md) · [Cyber defence](docs/defence.md) · [Labs](docs/labs.md) · [Glossary](docs/glossary.md)

Cybersecurity is not a collection of tools. It is the engineering of trust under adversarial conditions. Agentic cybersecurity adds a new problem: software that reasons, delegates, remembers and acts on our behalf must itself remain secure.

**Learn the system. Model the threat. Bound the agent. Verify the action.**

Agentic Cyber is a community-oriented study guide and research map for students, software engineers, infrastructure builders, security practitioners and AI researchers. It connects first-principles systems security with modern AI security, secure agent runtimes and evidence-driven defensive automation.

> Build security into the execution path, not just the prompt.

## What is agentic cybersecurity?

| Field | Question |
| --- | --- |
| Cybersecurity foundations | How do computer systems fail, and which mechanisms protect them? |
| Security of agents | How do we protect an AI application's goals, data, identities, tools and execution boundaries? |
| Agentic cyber defence | How can tool-using AI improve detection, investigation and verified remediation? |

An agent is not automatically a security boundary. Models are probabilistic; authorisation, isolation and verification should be independently enforced.

## Learning map

```mermaid
flowchart TD
    A[Computer science: Linux, networks, programming] --> B[Security: identity, crypto, threat models]
    B --> C[AppSec and software supply chain]
    B --> D[Cloud, platform and runtime security]
    C --> E[Detection, response and forensics]
    D --> E
    B --> F[AI and LLM security]
    F --> G[Agent identity, policy and isolation]
    E --> H[Agentic cyber defence]
    G --> H
    H --> I[Reproducible evaluation and research]
```

## Start here

| Guide | What you will learn |
| --- | --- |
| [Roadmap](docs/roadmap.md) | 12-week plan, prerequisites, mastery gates, mathematics and career tracks |
| [Repository atlas](docs/repositories.md) | Curated open-source projects, reading targets, limitations and useful exercises |
| [Secure agent engineering](docs/agent-security.md) | Threat models, OWASP Agentic Top 10, policy enforcement, trust and audit |
| [AI-assisted defence](docs/defence.md) | Detection engineering, SOC workflows, secure repair and evaluation |
| [Practical labs](docs/labs.md) | Small, local, safe learning exercises with measurable acceptance criteria |
| [Offline lab harness](labs/README.md) | Playable 100%-offline defensive Python labs, automated graders and curriculum validator |
| [Glossary](docs/glossary.md) | Security and agentic engineering terminology, with examples |
| [Standards and research](docs/references.md) | Primary sources, frameworks, academic work and Australian context |
| [Contributing](CONTRIBUTING.md) | How to add resources, reproducible results and corrections |

### Choose a path

- **New to security?** Begin with operating systems, networks, authentication and cryptography; do not skip the foundations.
- **Software or platform engineer?** Start with the trust model and supply chain, then study runtime enforcement.
- **Data scientist or ML engineer?** Work through detection metrics, adversarial ML and agent evaluation.
- **Security practitioner?** Compare conventional SOC playbooks with bounded agent-assisted investigation.

## Projects to explore first

| Project | Why it matters |
| --- | --- |
| [OSSU Computer Science](https://github.com/ossu/computer-science) | Broad computing prerequisites |
| [pwn.college](https://github.com/pwncollege/official-dojos) | Hands-on systems security curriculum |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Policy separated from application reasoning |
| [SPIRE](https://github.com/spiffe/spire) | Workload identity |
| [Sigma](https://github.com/SigmaHQ/sigma) | Detection-as-code |
| [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Agent runtime governance and its limits |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) | Agent utility and prompt-injection evaluation |
| [OWASP Agent Security Regression Harness](https://github.com/OWASP/Agent-Security-Regression-Harness) | Executable security regression scenarios |
| [AIxCC archive](https://archive.aicyberchallenge.com/) | Research systems for software security and repair |
| [OWASP AISVS](https://github.com/OWASP/AISVS) | Testable AI security requirements |

See the [full repository atlas](docs/repositories.md) for the rationale and study exercises. These are independent upstream projects, not dependencies, endorsements or affiliations.

## Engineering principles

1. **Deterministic controls, probabilistic reasoning.** The model proposes; trusted code enforces.
2. **Least authority by construction.** Bind identity, capability, resource, purpose and lifetime to delegated work.
3. **Evidence before confidence.** Preserve provenance and distinguish observations from inference.
4. **Bounded autonomy.** Define action budgets, approval boundaries, revocation and safe failure modes.
5. **Verification before remediation.** Reproduce, test, review and recover; do not trust a generated patch by default.
6. **Measure against a baseline.** More agents do not necessarily mean better defence.

## Scope and safety

This is a study and research guide, not a production security platform or an exploitation toolkit. Use only your own isolated lab, explicitly authorised training environments and synthetic or permitted data. Do not run active tests against third-party infrastructure. No real credentials, private incident logs, uncontrolled agent privileges or autonomous actions on production systems belong in learning exercises.

Project descriptions are summaries of upstream documentation and proposed study exercises. They are not independent code audits, test reports or guarantees. Initial editorial baseline: November 2026; verify upstream releases and licensing before use.

## Make this useful

If this guide saves you time, **star the repository** so you can find it again, share it with a study group, or contribute one high-quality resource or reproducible lab. Star and support the upstream projects too.

Open an issue for a broken link, missing prerequisite or correction. See [CONTRIBUTING.md](CONTRIBUTING.md).

**Learn from scratch. Defend by design. Verify before trusting.**
