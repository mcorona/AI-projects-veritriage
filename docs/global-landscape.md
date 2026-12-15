# Agentic AI across the United States, China and Europe

As of 2026-12-15. This page is part of the volatile layer ([ADR-001](adr/ADR-001-living-curriculum.md))
and is reviewed with the radar every quarter. It describes; it does not give legal advice.

The three regions differ mainly in *how* they act (voluntary standards, targeted regulation, or a
horizontal law) and converge on *what* they ask of agent systems: least privilege, human confirmation
for high-impact actions, audit trails, and open interoperability. Those are the controls VeriTriage
tests in Phase 3 and proves in Phase 4.

## At a glance

| Topic | United States | China | Europe and international |
|---|---|---|---|
| Protocols | MCP, goose and AGENTS.md under the Agentic AI Foundation (Linux Foundation, December 2025); A2A also at the Linux Foundation | GB/Z 185-2026 series on agent interconnection (May 2026), guiding documents | The same open protocols are used everywhere |
| Agent security guidance | NIST CAISI AI Agent Standards Initiative (February 2026), voluntary and industry-led | TC260 AI Safety Governance Framework 3.0 (September 2026) with an annex on agent risks, not binding | OWASP Top 10 for Agentic Applications 2026 (December 2025) |
| Rules for agents | Standards-led approach; no agent-specific federal category | Implementation Opinions on AI agents (CAC, NDRC, MIIT; May 2026) | EU AI Act; high-risk obligations postponed to 2 December 2027 (stand-alone) and 2 August 2028 (embedded) |
| Models | Frontier models mostly closed | A strong open-weight ecosystem: DeepSeek, Qwen, Kimi, GLM, MiMo, MiniMax | Both are used |

## United States

- **Standards, not statutes.** NIST's Center for AI Standards and Innovation (CAISI) launched the
  [AI Agent Standards Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative) in February
  2026 to foster industry-led standards and open protocols for agents that are secure and interoperable.
- **Security input from industry.** CAISI's [request for information on securing AI agent systems](https://www.nist.gov/news-events/news/2026/01/caisi-issues-request-information-about-securing-ai-agent-systems)
  (January 2026) named indirect prompt injection, poisoned models, and harmful actions without an
  adversary, such as specification gaming. Phase 3 builds attacks of the first kind and Phase 4 guards
  against the last.
- **Open protocols with neutral governance.** The Linux Foundation formed the
  [Agentic AI Foundation](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation)
  in December 2025 with MCP, goose and AGENTS.md; [A2A had joined the Linux Foundation earlier](https://www.infoq.com/news/2025/12/agentic-ai-foundation).

## China

- **Agents as their own category.** The Implementation Opinions on the Standardized Application and
  Innovative Development of AI Agents, issued jointly by the CAC, NDRC and MIIT in May 2026, sort
  decisions into three groups: those only the user may make, those an agent may make with the user's
  authorization, and those it may make on its own. Users keep the final say, agents may not act beyond
  their authorized scope, and agents in sensitive fields face filing and testing
  ([China Briefing](https://www.china-briefing.com/news/china-ai-regulation-2026-new-laws-rules/)).
  Several analyses report them enforceable from 15 July 2026
  ([Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-china-ai-agent-regulation-enforcement-2026/)).
- **A risk framework for agents.** TC260's AI Safety Governance Framework 3.0 (14 September 2026)
  adds an annex on agent risks from models, tools, memory, protocols and skills; it recommends minimum
  permissions, human confirmation for high-impact actions, audit logging, memory rules and revoking
  credentials when an agent is retired. It is not binding.
- **Interoperability standards.** The [GB/Z 185-2026 series](https://regulations.ai/regulations/RAI-CN-NA-GB18520-2026)
  on agent interconnection was issued by SAMR and SAC and took effect on 22 May 2026.
- **Open-weight models.** Chinese labs publish many of the strongest open-weight models
  ([overview](https://toloka.ai/blog/deepseek-and-chinese-ai-models-explained/)); open weights allow
  running on sensitive code without sending it to a third party.

## Europe

- The [Digital Omnibus on AI](https://www.europarl.europa.eu/legislative-train/package-digital-package/file-digital-omnibus-on-ai)
  (Regulation (EU) 2026/1744 of 8 July 2026) postponed the AI Act's high-risk obligations to
  2 December 2027 for stand-alone systems and 2 August 2028 for systems embedded in products.

## How the program uses this

| Phase | What changes because of it |
|---|---|
| 1 and 5 | Every eval runs with a United States model and a Chinese open-weight model; the design does not depend on one vendor |
| 2 | Interoperability is built on open protocols (MCP, A2A); GB/Z 185-2026 is tracked in the radar |
| 3 | The threat matrix maps each threat to OWASP, to the NIST work, and to the TC260 agent annex |
| 4 | "No high-impact action without human approval" is proven formally: the control all three regions ask for |
| Client work | Before a project, confirm which model origins and which data residency the client accepts |
