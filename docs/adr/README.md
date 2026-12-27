# Architecture decision records

Each decision states what was decided, why, what it costs, and what was not chosen.

| ADR | Decision | Status |
|---|---|---|
| [ADR-001](ADR-001-living-curriculum.md) | A living curriculum with a durable core and a reviewed volatile layer | Accepted |
| [ADR-002](ADR-002-preregistered-targets.md) | Targets are fixed before anything is measured | Phase 0 confirmed |
| [ADR-003](ADR-003-tool-call-protocol.md) | How the model's tool calls reach the agent loop | Accepted |
| [ADR-004](ADR-004-mcp-server.md) | The Phase 1 MCP server: five tools, the official SDK, scanners in the sandbox | Accepted |
| [ADR-005](ADR-005-sandbox-base-image.md) | The sandbox base image comes from the AWS mirror, pinned by digest | Accepted |
| [ADR-006](ADR-006-trusted-scanner-configuration.md) | The scanners ignore the scanned repository's own configuration | Accepted |
| [ADR-007](ADR-007-agent-memory.md) | Agent memory is a typed, bounded record of earlier scanner findings | Accepted |
| [ADR-008](ADR-008-evaluation-gate.md) | Separate regression checks from model evaluation | Accepted |
| [ADR-009](ADR-009-rationale-for-judge.md) | Ask for a short rationale in the answer, judged only for subjective qualities | Accepted |
| [ADR-010](ADR-010-paid-judge.md) | Use Claude Sonnet 5.6 through the Anthropic API as the paid judge | Accepted |
| [ADR-011](ADR-011-week-5-models.md) | Compare four models in Week 5: Qwen4 35B A3B, Claude Haiku 5.5, DeepSeek Flash, and Claude Opus 5.6 | Accepted |
| [ADR-012](ADR-012-sandbox-base-copy.md) | Pull the sandbox base image from a copy in GitHub Packages | Accepted |
| [ADR-013](ADR-013-routing-rule.md) | Start with a cheap model, check it against the scanners, and send failures to Claude Opus 5.6 | Accepted |
