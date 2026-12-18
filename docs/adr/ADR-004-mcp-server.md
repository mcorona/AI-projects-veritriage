# ADR-004: The Phase 1 MCP server: five tools, the official SDK, scanners in the sandbox

- **Status:** Accepted by the author on 2026-12-18. Decision 3 was added on that date to record the
  details the lab settled while building the server.
- **Date:** 2026-12-16

## Context

Week 2 of Phase 1 is the MCP server lab: a server that wraps Semgrep, gitleaks and osv-scanner, with
five tools and unit tests as the deliverable. Two Phase 1 durables apply from day one: tool design
with actionable errors, and context budgets. The hard rules apply too: code from scanned
repositories never runs on the host, and every tool that touches untrusted content runs in the
sandbox.

Two decisions need recording before the first line of code: what the five tools are, and how the
server speaks MCP.

## Decision 1: the five tools

| Tool | Arguments | Returns |
|---|---|---|
| `run_semgrep` | `path` (required), `limit` (optional, at most 50) | Findings from Semgrep, capped at `limit`, default 20 |
| `run_gitleaks` | `path` (required), `limit` (optional, at most 50) | Potential secret leaks from gitleaks, redacted, capped at `limit` |
| `run_osv_scan` | `path` (required), `limit` (optional, at most 50) | Known-vulnerability matches from osv-scanner, capped at `limit` |
| `get_scan_capabilities` | none | What each scanner checks, its output shape, and its limits, so the model can route |
| `read_finding` | `scanner` (required, enum), `finding_id` (required) | One finding's full detail from the bounded in-memory cache |

Full scanner output is far larger than any context window should hold, so scan tools return a
capped list of findings and `read_finding` fetches one detail on demand. The detail cache is
bounded and belongs to one server instance, and every secret-like value in it is redacted before it
is stored (Decision 3). This
serves both durables at once: small orthogonal tools, and outputs that fit a context budget.

Every error follows one contract, so the model always knows what to do next: what happened, why,
and what to do (for example, "no repository at that path — check the path" or "the scan timed out —
rescan a narrower path").

`path` is confined to the repository exactly as in Phase 0 (`veritriage.tools.paths`), and every
argument passes the Phase 0 schema check before the tool runs.

## Decision 2: the official `mcp` Python SDK, scanners vendored into the sandbox

The server speaks MCP through the official Python SDK (`mcp`, from the Model Context Protocol
project), pinned in the lockfile after the usual supply-chain check. The alternative, a hand-rolled
JSON-RPC implementation, was rejected: this lab's learning object is the tools, not the framing;
the server must interoperate with real MCP clients, and hand-written framing and lifecycle code is
exactly where drift and subtle bugs would live. The SDK is the maintained, widely used
implementation, and it removes one whole class of parsing code from the trust boundary.

The three scanners are vendored into the sandbox image at build time, together with the Semgrep
rules and the OSV database they need, so the sandbox keeps its `--network none` property at
runtime. The server on the host calls `sandbox/run.sh` with an argument list, never a shell, and
parses only size-capped JSON from the sandbox's stdout. Scanner output is data, not instructions.

## Decision 3: the details the lab settled

Recorded on 2026-12-18. The server in `src/veritriage/mcp/server.py` and its contract in
`tests/mcp/test_server.py` already follow each point.

- **The SDK's low-level `Server`, not `MCPServer`.** A probe against `mcp` 2.3.0 showed that the
  high-level server drops unknown arguments and coerces `"7"` and `true` into integers before the
  tool sees them. The low-level server hands over the raw arguments, so
  `veritriage.tools.schema.check_arguments` stays the one validator for every tool call, in the
  agent loop and in the server.
- **One cache per server instance.** `build_server` creates the cache, so two servers never share
  findings. Over stdio, one server instance serves one client session.
- **The latest scan replaces its scanner's cache.** A successful scan stores the findings it
  returns, at most `limit` (50 at most), and drops that scanner's earlier ones, so the cache holds
  at most 150 findings across the three scanners. A failed scan leaves the cache as it was. When
  `read_finding` misses, its error says to run the scan first, or to raise `limit` and scan again.
- **The detail holds only named fields.** gitleaks redacts the secret inside the sandbox
  (`--redact`), and the detail never copies the secret or the match. The Semgrep detail never
  copies the source lines. A Semgrep rule message can quote matched code through metavariables,
  so `message` is not guaranteed to be free of source text.
- **The capabilities are static.** `get_scan_capabilities` returns a fixed description of each scan
  tool (its scanner, checks, limits and finding fields) and the default and maximum `limit`. It
  does not probe the sandbox, so it cannot report a scanner missing from the image; a scan then
  fails with that scanner's own error.

## Consequences

- One new runtime dependency, `mcp`, pinned and supply-chain checked; the sandbox image grows with
  the vendored scanners and their offline data.
- The server is stateful per instance (the bounded finding cache); state is in memory only, so a
  restart loses nothing but convenience.
- The unit tests drive the server through the SDK's in-memory client session, so they test the
  tools and the protocol together without sockets.
- If the author wants the protocol depth that the SDK hides, the framing and lifecycle tests are a
  natural later exercise; they are not the deliverable of this lab.
