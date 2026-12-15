<!-- Generated from curriculum/curriculum.yaml by `make curriculum`. Do not edit. -->

# Technology radar

The volatile layer of the program: every tool is reviewed by its date, and the quarterly
review (first week of March, June, September, December) opens an issue listing the overdue ones.

| Ring | Meaning |
|---|---|
| Adopt | Used in the program by default |
| Trial | Used in one lab; replaceable if a better option appears |
| Assess | Studied, not yet built on |
| Hold | Kept out for now, with the reason recorded |

## Adopt

| Tool | Category | Phases | Why | Reviewed | Review by |
|---|---|---|---|---|---|
| [Cedar](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows/) | Formal methods | 4 | Analyzable authorization language; Policy in Amazon Bedrock AgentCore uses it to authorize agent tool calls | 2026-12-15 | 2027-03-31 |
| [TLA+ and TLC](https://learntla.com) | Formal methods | 4 | Model checking of the coordination protocol | 2026-12-15 | 2027-06-30 |
| [Claude Code (CLI)](https://docs.claude.com) | Frameworks | 0, 1, 2, 3, 4, 5 | The harness the program is built with; CLAUDE.md and the slash commands in .claude/ drive each session | 2026-12-15 | 2027-03-31 |
| [Chinese open-weight models (Qwen, DeepSeek, Kimi, GLM)](https://toloka.ai/blog/deepseek-and-chinese-ai-models-explained/) | Models | 1, 5 | The other family every eval runs with; open weights allow local runs on sensitive code | 2026-12-15 | 2027-03-31 |
| [United States frontier models (Claude)](https://docs.claude.com) | Models | 1, 5 | One of the two model families every eval runs with; on Amazon Bedrock for the measured runs | 2026-12-15 | 2027-03-31 |
| [OpenTelemetry for generative AI](https://opentelemetry.io) | Observability | 1, 4 | Vendor-neutral traces; the runtime monitor of Phase 4 reads them | 2026-12-15 | 2027-03-31 |
| [Model Context Protocol (MCP)](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation) | Protocols | 1, 2 | Open standard to connect agents to tools; governed by the Agentic AI Foundation (Linux Foundation) since December 2025 | 2026-12-15 | 2027-03-31 |
| [Semgrep, gitleaks and osv-scanner (sec-mode)](https://github.com/mcorona/sec-mode) | Security gates | 1, 3 | Deterministic gates that no model can talk its way past | 2026-12-15 | 2027-03-31 |
| [MAST failure taxonomy](https://arxiv.org/abs/2503.13657) | Security references | 2 | 14 failure modes of multi-agent systems in three categories (UC Berkeley) | 2026-12-15 | 2027-03-31 |
| [MITRE ATLAS](https://atlas.mitre.org) | Security references | 3 | Adversary tactics and techniques against AI systems | 2026-12-15 | 2027-03-31 |
| [NIST CAISI AI Agent Standards Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative) | Security references | 3 | United States program on agent security, interoperability and identity, launched February 2026 | 2026-12-15 | 2027-03-31 |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/) | Security references | 3 | Common risk list for agentic systems, released December 2025 | 2026-12-15 | 2027-03-31 |
| [TC260 AI Safety Governance Framework 3.0](https://www.china-briefing.com/news/china-ai-regulation-2026-new-laws-rules/) | Security references | 3 | China's framework (September 2026) with a dedicated annex on agent risks | 2026-12-15 | 2027-03-31 |

## Trial

| Tool | Category | Phases | Why | Reviewed | Review by |
|---|---|---|---|---|---|
| [Dafny](https://dafny.org) | Formal methods | 4 | The verifier as an oracle inside the patching loop | 2026-12-15 | 2027-06-30 |
| [Z3](https://github.com/Z3Prover/z3) | Formal methods | 4 | SMT checks of tool-call constraints that Cedar does not express | 2026-12-15 | 2027-06-30 |
| [Claude Agent SDK](https://docs.claude.com) | Frameworks | 2 | Subagents and tool permissions for the orchestrator-workers lab | 2026-12-15 | 2027-03-31 |
| [LangGraph](https://github.com/langchain-ai/langgraph) | Frameworks | 2 | Stateful graphs with checkpoints, as the framework-neutral alternative | 2026-12-15 | 2027-03-31 |
| [Amazon Bedrock AgentCore (Gateway and Policy)](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows/) | Platforms | 4, 5 | Hosts the agents in the measured deployment; Policy enforces Cedar on every tool call at the gateway | 2026-12-15 | 2027-03-31 |
| [Agent2Agent (A2A)](https://www.infoq.com/news/2025/12/agentic-ai-foundation) | Protocols | 2 | Agent-to-agent delegation across processes; hosted by the Linux Foundation | 2026-12-15 | 2027-03-31 |
| [garak, PyRIT and promptfoo](https://genai.owasp.org) | Red teaming | 3 | Automated red teaming; the attack suite must stay reproducible whichever tool runs it | 2026-12-15 | 2027-03-31 |

## Assess

| Tool | Category | Phases | Why | Reviewed | Review by |
|---|---|---|---|---|---|
| [Lean 4](https://lean-lang.org) | Formal methods | 4 | Alternative to Dafny for proofs about generated code | 2026-12-15 | 2027-06-30 |
| [Automated reasoning in Amazon Bedrock Guardrails](https://aws.amazon.com/aws-startups/learn/prove-it-part-2-formal-logic-cedar-policies-and-the-economics-of-verification/) | Platforms | 4 | Checks model outputs against business rules translated into formal logic; compared with the project's own checks | 2026-12-15 | 2027-03-31 |
| [GB/Z 185-2026 agent interconnection](https://regulations.ai/regulations/RAI-CN-NA-GB18520-2026) | Protocols | 2 | China's national guiding documents for agent interoperability; relevant for systems deployed in China | 2026-12-15 | 2027-03-31 |
