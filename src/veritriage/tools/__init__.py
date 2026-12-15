"""Tools the agents can call.

Every tool that touches untrusted repository content runs inside the sandbox (`sandbox/`), never
on the host. Phase 0 adds three: read a file, search the code, and run a command. Phase 1 wraps the
security scanners (Semgrep, gitleaks, osv-scanner) in an MCP server.
"""
