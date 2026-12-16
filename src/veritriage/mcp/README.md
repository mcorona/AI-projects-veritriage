# veritriage.mcp

The Phase 1 MCP server: five tools that wrap Semgrep, gitleaks and osv-scanner for the agent.
The design decisions live in [ADR-004](../../../docs/adr/ADR-004-mcp-server.md); this note records
the threat model before any code.

## Threat note

- **Assets:** the scanned repositories' contents (they may hold secrets, PII and unshipped code),
  the server's own integrity, and the agent's context window.
- **Trust boundaries:** (1) the MCP client's tool calls, which reach the server over stdio — every
  argument is untrusted and passes the Phase 0 schema check; (2) the scanned repository files,
  which are untrusted code and data; (3) the scanners' output, which is data parsed on the host
  with size caps; (4) the sandbox boundary itself.
- **Actors:** any MCP client, including a compromised model, and the scanners inside the sandbox.
- **Abuse cases:** (1) a tool call that tries to escape the repository path — refused by
  `veritriage.tools.paths`; (2) a scan whose output would flood the context — capped finding lists
  and size-capped parsing; (3) a scanned repository that plants secrets in the output — redacted
  before anything is cached or returned; (4) scanner argument injection — argument lists only,
  allow-listed flags, never a shell.
- **Data classification:** scanned repositories may contain secrets, PII and regulated data. They
  stay in the read-only sandbox mount; only redacted findings leave it.

## Design

Five tools: `run_semgrep`, `run_gitleaks`, `run_osv_scan`, `get_scan_capabilities`, `read_finding`.
Scans run inside the sandbox through `sandbox/run.sh`; the sandbox image vendors the three
scanners and their offline data so the no-network property holds. Errors follow one contract:
what happened, why, and what to do next. The server keeps a bounded per-session cache of findings
so `read_finding` does not rescan.

## Learning contract

The author writes the core of this lab: the tool implementations in `server.py`. Claude writes
the scaffolding (the sandbox image extension), the tests, and the review.
