# Repository atlas

[Home](../README.md) · [Roadmap](roadmap.md) · [Research references](references.md)

A curated atlas, not a popularity leaderboard. Each project has a learning objective. Start with one project per category, read its architecture and tests, and produce an artifact before installing another platform.

**Reading status:** the highlighted agentic projects and AIxCC archive were checked against public upstream documentation on 26 November 2026. Other established projects are reference pointers; check the current upstream README, license, release and security advisories before use. No listed project has been independently audited or executed for this guide. A learning exercise below is a proposal, not an upstream feature claim.

## 1. Computing and security foundations

| Repository or resource | What to learn | Reading / exercise |
| --- | --- | --- |
| [ossu/computer-science](https://github.com/ossu/computer-science) | CS curriculum sequencing | Map missing prerequisites in programming, systems and algorithms |
| [pwncollege/official-dojos](https://github.com/pwncollege/official-dojos) | Structured security practice | Read curriculum ordering; use hosted authorised labs |
| [pwncollege/linux-luminarium](https://github.com/pwncollege/linux-luminarium) | Linux shell and permissions | Explain file access, streams and privilege boundaries |
| [pwncollege/computing-101](https://github.com/pwncollege/computing-101) | Representation and computing basics | Explain how programs represent and transform data |
| [pwncollege/fundamentals-dojo](https://github.com/pwncollege/fundamentals-dojo) | Program fundamentals | Identify what the operating system provides to applications |
| [pwncollege/intro-to-cybersecurity-dojo](https://github.com/pwncollege/intro-to-cybersecurity-dojo) | Intro security concepts | Summarise each module's defensive lesson |
| [pwncollege/program-security-dojo](https://github.com/pwncollege/program-security-dojo) | Program security | Understand memory safety and mitigations within the official lab |
| [pwncollege/system-security-dojo](https://github.com/pwncollege/system-security-dojo) | Systems security | Map isolation and privilege transitions in the official lab |
| [pwncollege/software-exploitation-dojo](https://github.com/pwncollege/software-exploitation-dojo) | Advanced software security (later) | Study vulnerability classes and mitigations in authorised training only |
| [tlaplus/Examples](https://github.com/tlaplus/Examples) | Formal models of state and concurrency | Model a job lease; verify at most one active owner |
| [PortSwigger Academy](https://portswigger.net/web-security) | Web/API vulnerabilities and mitigations | Complete authorised beginner labs; write secure-design notes |

Complement repositories with [OSTEP](https://pages.cs.wisc.edu/~remzi/OSTEP/), [CS155](https://cs155.stanford.edu/), [Cryptopals](https://cryptopals.com/) and the [security principles paper](https://www.mit.edu/~Saltzer/publications/protection/index.html).

## 2. Infrastructure, application and supply-chain security

| Repository | Role / key concept | Suggested reading and deliverable |
| --- | --- | --- |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa) | General policy engine; policy decision vs enforcement | Read Rego, input/data and evaluation docs; authorise a mock tool invocation; show every caller is mediated |
| [spiffe/spire](https://github.com/spiffe/spire) | Workload identity issuance and attestation | Read SPIFFE ID, SVID, trust domain, registration and rotation docs; diagram identity lifecycle |
| [sigstore/cosign](https://github.com/sigstore/cosign) | Artifact signing and verification | Read signing and verification trust assumptions; document what signature and provenance do and do not prove |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | Software/configuration vulnerability scanning | Compare findings for a local toy artifact before and after dependency update |
| [semgrep/semgrep](https://github.com/semgrep/semgrep) | Static analysis and rule matching | Write a defensive coding rule; add positive and negative fixtures; note engine/edition licensing distinctions |
| [falcosecurity/falco](https://github.com/falcosecurity/falco) | Runtime security events and rules | Study rule evaluation and event sources; distinguish a detection from an enforced denial |
| [OWASP/ASVS](https://github.com/OWASP/ASVS) | Web security verification requirements | Select applicable requirements for a toy API; link tests to requirement IDs |
| [OWASP/threat-dragon](https://github.com/OWASP/threat-dragon) | Visual threat modelling | Draw assets, processes, data flows and trust boundaries; assign controls and residual risks |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | Secret detection | Scan synthetic fixtures, never publish real secrets; test false positives |
| [anchore/syft](https://github.com/anchore/syft) | Software bills of materials | Produce a component inventory for a local toy package |
| [ossf/scorecard](https://github.com/ossf/scorecard) | Supply-chain hygiene heuristics | Compare checks with the actual repository threat model; do not equate score with security |

**Design lesson:** scanners find candidate issues, identity proves a principal under assumptions, policy decides, a trusted enforcement point blocks or allows, and signatures authenticate artifacts. None replaces the others.

## 3. Defensive security operations and data science

| Repository | Role | Study exercise |
| --- | --- | --- |
| [wazuh/wazuh](https://github.com/wazuh/wazuh) | Endpoint monitoring and security analytics | Trace collection → normalisation → detection → analyst case |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Portable detection rule language and rules | Read rule structure; use labelled synthetic positive/negative events |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Security-event datasets | Select a small permitted subset; record source, license, labels and splits |
| [zeek/zeek](https://github.com/zeek/zeek) | Network telemetry and protocol analysis | Compare local synthetic event records with application logs |
| [osquery/osquery](https://github.com/osquery/osquery) | Structured endpoint state queries | Design a read-only inventory and document coverage gaps |
| [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | Endpoint investigation and forensics | Study evidence lifecycle, artifact provenance and access controls |
| [MISP/MISP](https://github.com/MISP/MISP) | Threat intelligence sharing | Model confidence, time validity, source and distribution policy for a synthetic indicator |
| [apache/caldera](https://github.com/apache/caldera) | Adversary simulation for security validation | Later-stage reference: study defensive exercise design and isolation, not live targeting |
| [mitre/cti](https://github.com/mitre/cti) | Machine-readable threat behaviour knowledge | Map a synthetic finding to ATT&CK only when the evidence supports it |

Use prerecorded or synthetic events rather than deploy a large SOC just to learn.

## 4. Agent runtime and governance

### Microsoft Agent Governance Toolkit — reference architecture

[Repository](https://github.com/microsoft/agent-governance-toolkit) · [Documentation](https://microsoft.github.io/agent-governance-toolkit/)

**Why study it:** it brings policy, identity, execution constraints, reliability and audit into one architecture.

| Component (upstream naming) | Read for |
| --- | --- |
| Agent OS / Agent Control Specification | Deterministic governance decisions and fail-closed behaviour |
| Agent Mesh | Agent identity, peer trust, routing and delegation |
| Agent Runtime / Hypervisor | Execution mediation, lifecycle and termination |
| Agent SRE | SLOs, budgets and circuit breaking |
| Agent Compliance | Requirement-to-evidence mapping |
| Agent Marketplace | Plugin trust and supply chain |
| Agent Lightning | Governance in training workflows |

Study the architecture, threat model, specifications, conformance tests and recent security fixes before the quickstart. Draw the call path and identify where a tool is actually blocked. Upstream explicitly distinguishes middleware from kernel-level isolation: a same-process policy layer is not an OS sandbox. Its feature and standards mapping claims are not independent certification.

**Exercise:** compare a pure prompt constraint with a separately enforced allowlist in a mock gateway. Test the same synthetic inputs on both. Never grant real administrative credentials to the experiment.

### OWASP Secure Agent Playbook

[Repository](https://github.com/OWASP/secure-agent-playbook)

Study reusable security review procedures, structured findings and evidence requirements. A playbook is guidance for reasoning, not a mandatory enforcement mechanism. Compare a generic review prompt with a structured review of a toy app, using the same known defects and independent grading.

### OWASP Agent Security Regression Harness

[Repository](https://github.com/OWASP/Agent-Security-Regression-Harness)

Early Incubator project at the review date. Read the scenario format, trace assertions, adapters and output schemas. Its role is regression testing known failure modes, not general benchmark scoring or proof of security. First use a prerecorded synthetic trace, then consider a local mock target. Store expected outcomes and actual assertions separately.

### OWASP AISVS

[Repository](https://github.com/OWASP/AISVS)

A catalogue of verifiable AI application security requirements. Read the stable release and chapters for identity, memory, agentic orchestration, MCP and monitoring. Select requirements applicable to a toy system, map each to owner, enforcement point and test. Record exclusions and why. Upstream uses CC BY-SA 4.0 for its standard; link rather than copy large sections.

## 5. Agent-assisted security operations

| Repository | Architecture to study | Caveat / learning experiment |
| --- | --- | --- |
| [Vigil-SOC/vigil](https://github.com/Vigil-SOC/vigil) | Specialist agents, Markdown workflows and MCP integration | Trace read-only investigation and approval paths. Upstream docs distinguish proposed containment from direct EDR tool calls; independently check mediation before enabling any connector |
| [dedibagus/aisoc](https://github.com/dedibagus/aisoc) | Event fusion, investigation ledger, detection-as-code review | Inspect how evidence and evaluation are recorded. A replayable ledger can be incomplete if sources or actions are not captured; use synthetic data only |
| [OWASP Secure Agent Playbook](https://github.com/OWASP/secure-agent-playbook) | Repeatable analyst procedure and structured review | Compare evidence quality with a conventional human-authored case template |

These are research candidates and independent upstream projects. Do not infer production readiness, operational security, or comparative performance from the README.

## 6. Cyber reasoning systems and verified repair

[DARPA AIxCC competition archive](https://archive.aicyberchallenge.com/) is the authoritative index for the seven finalist releases, challenge material and infrastructure. Use the archive's final-release links rather than relying on guessed repository paths. The systems are research references; focus on patch verification, engineering architecture and evaluation, not reproducing offensive automation.

| CRS | Team | Study question |
| --- | --- | --- |
| Atlantis | Team Atlanta | How are independent analysis stages coordinated and scored? |
| [Buttercup](https://github.com/trailofbits/buttercup) | Trail of Bits | How are repair candidates evaluated against reproducible tests? |
| RoboDuck | Theori | How are intermediate results and candidate repairs represented? |
| Artiphishell | Shellphish | How does a distributed system manage work and resources? |
| Fuzzing Brain | AIxCC finalist | How can testing evidence guide candidate repair? |
| Bug Buster | 42 b3yond 6ug | How does verification distinguish candidates from accepted results? |
| Lacrosse | SIFT | How do orchestration and independent checks affect throughput? |

Use a small, intentionally defective **local toy program** with an existing failing unit test. Compare human repair, deterministic testing and AI-proposed repair. Reject fixes that weaken tests, alter unrelated behaviour or fail regression checks. Do not connect these systems to external targets or uncontrolled deployment pipelines.

## 7. AI and agent security evaluation

| Repository | Scope | First study |
| --- | --- | --- |
| [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo) | Agent task utility and prompt-injection resistance | Read paper and task environment; compare utility and policy outcomes in synthetic tasks |
| [NVIDIA/garak](https://github.com/NVIDIA/garak) | LLM application failure-mode probing | Study probes, detectors and evaluators; distinguish detector evidence from ground truth |
| [meta-llama/PurpleLlama](https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks) | CyberSecEval; includes defensive SOC reasoning and patch evaluation | Read defensive benchmark design, scoring and limitations; use only permitted defensive tasks |
| [OWASP Agent Security Regression Harness](https://github.com/OWASP/Agent-Security-Regression-Harness) | Known security regression scenarios | Test one denial and one legitimate success from prerecorded traces |
| [OWASP/AISVS](https://github.com/OWASP/AISVS) | Security verification checklist | Link requirement to test and review evidence |

**Distinction:** a vulnerability scanner, benchmark, regression harness, policy engine and verification standard solve different problems. Read the [agent security chapter](agent-security.md) for how they fit together.

## Selection and evaluation checklist

Before adding a project, examine its latest maintained release, license (including models/data/enterprise features), dependency footprint, threat model, scope of enforcement, tests, disclosure process, and actual isolation mechanism. Run only in a disposable authorised lab. Record the commit or version, configuration, expected results, observed results, resource usage and known gaps. No star count substitutes for this work.

### Contribute

See [CONTRIBUTING.md](../CONTRIBUTING.md). Prefer a useful reading path and a reproducible learning exercise over a bare link. Credit and support upstream maintainers.
