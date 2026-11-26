# Standards, research and reading list

[Home](../README.md) · [Repository atlas](repositories.md)

Use primary sources. Standards evolve; pin the edition and requirement identifier used in any report. This index is not a claim of legal or regulatory compliance. Key agentic-security sources checked 26 November 2026; other references are reading pointers.

## First principles

| Source | Why read it |
| --- | --- |
| [Saltzer & Schroeder, The Protection of Information in Computer Systems](https://www.mit.edu/~Saltzer/publications/protection/index.html) | Design principles: economy of mechanism, complete mediation and least privilege |
| [Operating Systems: Three Easy Pieces](https://pages.cs.wisc.edu/~remzi/OSTEP/) | Virtualisation, concurrency and persistence |
| [Stanford CS155](https://cs155.stanford.edu/) | Computer and network security |
| [Cryptopals](https://cryptopals.com/) | Authorised educational cryptography exercises |
| [OSSU CS](https://github.com/ossu/computer-science) | Prerequisite map |
| [TLA+](https://lamport.azurewebsites.net/tla/tla.html) | Formal modelling of distributed systems |

## Security, software and AI standards

| Source | Use |
| --- | --- |
| [OWASP ASVS](https://github.com/OWASP/ASVS) | Testable web application security requirements |
| [OWASP AI Security Verification Standard](https://github.com/OWASP/AISVS) | AI application lifecycle verification |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | Agent-specific risk taxonomy |
| [OWASP GenAI Security Project](https://genai.owasp.org/) | Broader LLM and AI application guidance |
| [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) | Governance, mapping, measurement and management of AI risks |
| [NIST CSF](https://www.nist.gov/cyberframework) | Organisational security risk and lifecycle |
| [NIST SSDF](https://csrc.nist.gov/Projects/ssdf) | Secure software development practices |
| [SLSA](https://slsa.dev/) | Build integrity and provenance |
| [SPIFFE](https://spiffe.io/) | Workload identity |
| [MITRE ATT&CK](https://attack.mitre.org/) | Behaviour-based defensive coverage |
| [MITRE ATLAS](https://atlas.mitre.org/) | AI threat knowledge base |
| [CWE](https://cwe.mitre.org/) | Software weakness taxonomy |
| [MCP specification](https://modelcontextprotocol.io/) | Tool and context protocol; consult security guidance |
| [NIST post-quantum cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography) | Cryptographic agility and future migration |

OWASP Top 10 documents are risk-awareness resources; ASVS/AISVS supply verification requirements. A threat taxonomy does not substitute for a system-specific threat model.

## Research and benchmark reading

| Source | Question to ask |
| --- | --- |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) and linked paper | How do we measure legitimate task utility and injection resistance separately? |
| [DARPA AIxCC archive](https://archive.aicyberchallenge.com/) | How do independent automated tests and repair evaluation support cyber reasoning? |
| [Trail of Bits Buttercup](https://github.com/trailofbits/buttercup) | How are patch candidates verified and rejected? |
| [CyberSecEval](https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks) | Which defensive capabilities are measured, and how do benchmark conditions constrain conclusions? |
| [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Where do policy, identity, runtime isolation and audit intersect? |
| [OWASP Agent Security Regression Harness](https://github.com/OWASP/Agent-Security-Regression-Harness) | How can known agent security failures become regression tests? |
| [NVIDIA garak](https://github.com/NVIDIA/garak) | How do failure-mode detectors differ from ground truth? |

For a paper: record research question, threat model, dataset, assumptions, baselines, evaluation metrics, results, failure cases, reproduction conditions and limitations. Prefer original papers and released artifacts over promotional summaries.

## Australia: industry reading

| Source | Relevance |
| --- | --- |
| [ASD Agentic AI harnesses](https://www.cyber.gov.au/publication/agentic-ai-harnesses) | Published 11 September 2026; the harness connecting models to tools/data is a security and governance concern |
| [ASD Essential Eight maturity model](https://www.cyber.gov.au/publication/essential-eight-maturity-model) | Baseline mitigation strategy and maturity guidance |
| [ASD Information Security Manual](https://www.cyber.gov.au/resources-business-and-government/essential-cybersecurity/ism) | Detailed guidance for security controls |
| [Guidelines for secure AI system development](https://www.cyber.gov.au/publication/guidelines-for-secure-ai-system-development) | Secure design, development, deployment and operation |
| [APRA prudential standards](https://www.apra.gov.au/prudential-standards) | Locate CPS 234 information security and CPS 230 operational risk management for applicable regulated institutions |
| [Australian Signals Directorate](https://www.asd.gov.au/) | Local cyber security and national context |

Apply the correct standard to the organisation and scope. For a regulated deployment, confirm the applicable obligations and current version with qualified stakeholders. A lab mapping does not establish compliance.

## Advanced backlog

Formal methods for secure orchestration, security economics and Bayesian risk, hardware trust and attestation, confidential computing, privacy-preserving computation and post-quantum migration. Add these after completing the foundations rather than building infrastructure for its own sake.
